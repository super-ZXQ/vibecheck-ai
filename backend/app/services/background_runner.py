"""Background task dispatcher with a shared PostgreSQL concurrency limit.

Concurrency model:
- Dispatcher loop continuously fills free execution slots (max_running_tasks).
- Claiming awaits claim_next_pending_async(), which locks the row with
  SELECT ... FOR UPDATE SKIP LOCKED on PostgreSQL.
- Status, lease and cancel writes are awaited on the event loop; they never
  hop to a throwaway event loop, which would hand the production connection
  pool a connection bound to a closed loop.
- CPU/IO-bound work (extract, scan, cleanup) still runs via asyncio.to_thread.
- Heartbeat extends task leases while work is in flight.
- Cancel is cooperative: workers check cancellation between stages.
- Crash recovery: recover_expired_tasks_async() re-queues expired leases.

The database serializes slot allocation across dispatcher instances.
The per-claim token fences status transitions and report transactions.

Pipeline stages:
  download → extract → scan → persist → assess → repair → llm → completed

Security:
- error_message always desensitized; logs never contain secrets/keys/paths.
- Temp files cleaned in finally; cancel populates BYOK memory credentials.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.core.error_codes import (
    ASSESSMENT_INTERNAL_ERROR,
    ASSESSMENT_PERSIST_FAILED,
    ASSESSMENT_RESULT_TOO_LARGE,
    ASSESSMENT_TIMEOUT,
    DOWNLOAD_FAILED,
    DOWNLOAD_TIMEOUT,
    DOWNLOAD_TOO_LARGE,
    EXTRACT_TIMEOUT,
    EXTRACTION_LIMIT_EXCEEDED,
    GITHUB_RATE_LIMITED,
    INTERNAL_ERROR,
    PRIVATE_REPOSITORY,
    REPAIR_PLAN_INTERNAL_ERROR,
    REPAIR_PLAN_PERSIST_FAILED,
    REPAIR_PLAN_TIMEOUT,
    REPAIR_PLAN_TOO_LARGE,
    REPOSITORY_NOT_FOUND,
    SCAN_INTERNAL_ERROR,
    SCAN_RESULT_PERSIST_FAILED,
    SCAN_RESULT_TOO_LARGE,
    SCAN_TIMEOUT,
    TASK_HANDOFF_UNAVAILABLE,
    TEMP_STORAGE_EXHAUSTED,
    UNSAFE_ARCHIVE,
    UPLOAD_INPUT_EXPIRED,
    get_error_message,
)
from app.core.github import (
    DownloadResult,
    GitHubDownloadError,
    cleanup_download,
    download_tarball,
)
from app.core.safe_extract import (
    ExtractionError,
    ExtractionResult,
    cleanup_temp_dir,
    prepare_extract_dest,
    safe_extract_to_temp,
)
from app.core.task_handoff import upload_root
from app.scanner.sensitive import scan_directory
from app.services import metrics as metrics_mod
from app.services.assessment_service import (
    AssessmentInternalError,
    AssessmentPersistError,
    AssessmentResultTooLargeError,
    run_assessment,
)
from app.services.cleanup_service import (
    TEMP_ARTIFACT_PREFIXES,
    cleanup_expired_tasks_async,
    cleanup_stale_temp_files_async,
)
from app.services.llm_service import generate_and_save_llm_analysis
from app.services.llm_user_config import pop_user_config
from app.services.quality_service import run_quality_checks
from app.services.repair_service import (
    RepairPlanInternalError,
    RepairPlanPersistError,
    RepairPlanTooLargeError,
    generate_and_save_repair_plan,
)
from app.services.result_repository import ResultClaimLost, publish_for_attempt
from app.services.scan_result_service import ScanResultTooLargeError, save_scan_result
from app.services.task_errors import (
    DOWNLOAD_TIMEOUT as CAT_DOWNLOAD_TIMEOUT,
)
from app.services.task_errors import (
    GITHUB_RATE_LIMITED as CAT_GITHUB_RATE_LIMITED,
)
from app.services.task_errors import (
    GITHUB_TEMPORARY_ERROR,
    category_for_error_code,
)
from app.services.task_errors import (
    TEMP_STORAGE_EXHAUSTED as CAT_TEMP_STORAGE,
)
from app.services.task_input_service import (
    TaskInputError,
    load_task_credentials,
    restore_task_upload,
)
from app.services.task_manager import (
    STAGE_ANALYZING,
    STAGE_ASSESSING,
    STAGE_DOWNLOADING,
    STAGE_EXTRACTING,
    STAGE_QUALITY_CHECKS,
    STAGE_REPAIRING,
    STAGE_SCANNING,
    STATUS_PENDING,
    STATUS_RUNNING,
    TaskRecord,
    claim_next_pending_async,
    fail_or_retry_async,
    find_completed_by_repo_sha_async,
    get_task_async,
    has_claimable_pending_async,
    is_cancel_requested_async,
    make_worker_id,
    mark_cancelled_async,
    mark_completed_async,
    mark_running_async,
    recover_expired_tasks_async,
    refresh_queue_metrics_async,
    set_resolved_commit_sha_async,
    touch_heartbeat_async,
)
from app.services.upload_service import LOCAL_UPLOAD_PREFIX, upload_source_dir

logger = logging.getLogger(__name__)

# --- Dispatcher state ---
_lock = asyncio.Lock()
_is_processing = False  # legacy flag (kept for reset_runner_state compatibility)
_dispatcher_task: asyncio.Task | None = None
_active: set[asyncio.Task] = set()
_background_tasks: set[asyncio.Task] = set()
_stopping = False
_worker_id: str | None = None
_cancel_events: dict[str, asyncio.Event] = {}
_MAINTENANCE_INTERVAL_SECONDS = 300

@dataclass
class _AttemptArtifacts:
    archive: Path | None = None
    extracted: Path | None = None


class OwnershipLost(Exception):
    """Claim token no longer owns the task (cancel / recover / re-claim)."""


def _get_worker_id() -> str:
    global _worker_id
    if _worker_id is None:
        _worker_id = make_worker_id()
    return _worker_id


def _get_cancel_event(task_id: str) -> asyncio.Event:
    if task_id not in _cancel_events:
        _cancel_events[task_id] = asyncio.Event()
    return _cancel_events[task_id]


def _map_download_error(error: GitHubDownloadError) -> tuple[str, str, str]:
    """Map GitHubDownloadError → (error_code, safe_message, failure_category)."""
    code = getattr(error, "code", None)
    known = {
        REPOSITORY_NOT_FOUND,
        PRIVATE_REPOSITORY,
        GITHUB_RATE_LIMITED,
        DOWNLOAD_TOO_LARGE,
        DOWNLOAD_FAILED,
        DOWNLOAD_TIMEOUT,
        TEMP_STORAGE_EXHAUSTED,
        "INVALID_REPOSITORY",
        "DOWNLOAD_TIMEOUT",
    }
    if code in known:
        category = {
            GITHUB_RATE_LIMITED: CAT_GITHUB_RATE_LIMITED,
            DOWNLOAD_TIMEOUT: CAT_DOWNLOAD_TIMEOUT,
            "DOWNLOAD_TIMEOUT": CAT_DOWNLOAD_TIMEOUT,
        }.get(code, category_for_error_code(code))
        return code, get_error_message(code), category

    msg = str(error).lower()
    if "not found" in msg or "does not exist" in msg:
        return REPOSITORY_NOT_FOUND, get_error_message(REPOSITORY_NOT_FOUND), "INVALID_REPOSITORY"
    if "private" in msg:
        return PRIVATE_REPOSITORY, get_error_message(PRIVATE_REPOSITORY), "INVALID_REPOSITORY"
    if "rate limit" in msg or "429" in msg or "403" in msg:
        return GITHUB_RATE_LIMITED, get_error_message(GITHUB_RATE_LIMITED), CAT_GITHUB_RATE_LIMITED
    if "too large" in msg or "content-length" in msg or "streaming" in msg:
        return DOWNLOAD_TOO_LARGE, get_error_message(DOWNLOAD_TOO_LARGE), "DOWNLOAD_TOO_LARGE"
    if "timed out" in msg or "timeout" in msg:
        return DOWNLOAD_TIMEOUT, get_error_message(DOWNLOAD_TIMEOUT), CAT_DOWNLOAD_TIMEOUT
    return (
        DOWNLOAD_FAILED,
        get_error_message(DOWNLOAD_FAILED),
        GITHUB_TEMPORARY_ERROR,
    )


def _map_extraction_error(error: ExtractionError) -> tuple[str, str, str]:
    msg = str(error).lower()
    if "too large" in msg or "exceeds limit" in msg or "too many files" in msg:
        return (
            EXTRACTION_LIMIT_EXCEEDED,
            get_error_message(EXTRACTION_LIMIT_EXCEEDED),
            "EXTRACTION_LIMIT_EXCEEDED",
        )
    return UNSAFE_ARCHIVE, get_error_message(UNSAFE_ARCHIVE), "INVALID_ARCHIVE"


def _stat_directory(path: Path) -> ExtractionResult:
    count = 0
    total = 0
    top_level: str | None = None
    try:
        for root, _dirs, files in os.walk(path):
            rel = Path(root).relative_to(path)
            parts = rel.parts
            if parts and top_level is None:
                top_level = parts[0]
            for name in files:
                count += 1
                try:
                    total += (Path(root) / name).stat().st_size
                except OSError:
                    pass
    except OSError:
        pass
    return ExtractionResult(
        dest_dir=str(path),
        file_count=count,
        total_size=total,
        top_level_dir=top_level,
    )


def _cleanup_task_dir(task_id: str, path: str | Path | None, *, root: Path | None = None) -> bool:
    """Delete a task-scoped temp path only under its configured root.

    Production policy:
    - target must resolve strictly under the configured root
    - directory name must match a VibeCheck-created prefix
    - filesystem roots and system-temp trees are always rejected
    """
    if path is None:
        return True
    try:
        target = Path(path).resolve()
        tmp_root = (root or Path(settings.tmp_dir)).resolve()
        if target == tmp_root or target.parent == target:
            logger.error("Refusing to clean unsafe temp path for task")
            metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
            return False
        try:
            rel = target.relative_to(tmp_root)
        except ValueError:
            logger.error("Refusing to clean path outside settings.tmp_dir")
            metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
            return False
        name = rel.parts[0] if rel.parts else target.name
        allowed_name = name.startswith(TEMP_ARTIFACT_PREFIXES) or any(
            part.startswith(TEMP_ARTIFACT_PREFIXES) for part in rel.parts
        )
        if not allowed_name:
            logger.error("Refusing to clean non-VibeCheck temp directory")
            metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
            return False
    except (ValueError, OSError, RuntimeError):
        logger.error("Refusing to clean unsafe temp path for task")
        metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
        return False
    try:
        cleanup_temp_dir(str(target))
        return True
    except Exception:
        logger.error("Failed to clean temp dir for task")
        metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
        return False


async def cleanup_terminal_task_resources(task_id: str, *, is_upload: bool) -> bool:
    """Release credentials and source files after a terminal transition."""
    pop_user_config(task_id)
    if not is_upload:
        return True
    return await asyncio.shield(
        asyncio.to_thread(_cleanup_task_dir, task_id, upload_source_dir(task_id), root=upload_root())
    )


async def _heartbeat_loop(
    task_id: str, stop_event: asyncio.Event, claim_token: str | None
) -> None:
    """Periodically extend the task lease for this claim token only."""
    interval = max(1, settings.task_heartbeat_seconds)
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            return
        except TimeoutError:
            pass
        try:
            ok = await touch_heartbeat_async(task_id, claim_token)
            if not ok and claim_token is not None:
                if await is_cancel_requested_async(task_id):
                    _get_cancel_event(task_id).set()
                return
        except Exception:
            logger.warning("Heartbeat update failed for task %s", task_id)


async def _check_cancelled(task_id: str) -> bool:
    cancel_event = _get_cancel_event(task_id)
    if cancel_event.is_set():
        return True
    try:
        return await is_cancel_requested_async(task_id)
    except Exception:
        return False


async def _ensure_owned(task_id: str, claim_token: str | None) -> None:
    """Raise OwnershipLost when the claim token no longer owns the task."""
    if claim_token is None:
        return
    task = await get_task_async(task_id)
    if task is None:
        raise OwnershipLost("task missing")
    if task.is_terminal or task.worker_id != claim_token:
        raise OwnershipLost("claim token fenced")


async def _mark_running_owned(
    task_id: str, stage: str, progress: int, claim_token: str | None
) -> None:
    ok = await mark_running_async(task_id, stage, progress, worker_id=claim_token)
    if not ok:
        raise OwnershipLost("mark_running fenced")


async def _continue_task(task_id: str, claim_token: str | None) -> bool:
    if await _check_cancelled(task_id):
        await mark_cancelled_async(task_id, worker_id=claim_token)
        return False
    await _ensure_owned(task_id, claim_token)
    return True


async def _download_repo(task_id: str, repo_url: str, claim_token: str | None) -> DownloadResult | None:
    try:
        # HTTP read timeouts reset on each chunk. Bound the complete stage too.
        async with asyncio.timeout(settings.download_timeout):
            return await download_tarball(repo_url)
    except GitHubDownloadError as error:
        code, message, category = _map_download_error(error)
    except TimeoutError:
        code, message, category = DOWNLOAD_TIMEOUT, get_error_message(DOWNLOAD_TIMEOUT), CAT_DOWNLOAD_TIMEOUT
    except OSError as error:
        if error.errno == 28:  # ENOSPC
            code, category = TEMP_STORAGE_EXHAUSTED, CAT_TEMP_STORAGE
        else:
            code, category = DOWNLOAD_FAILED, GITHUB_TEMPORARY_ERROR
        message = get_error_message(code)
    await fail_or_retry_async(
        task_id, code, message, failure_category=category, worker_id=claim_token,
    )
    return None


async def _reuse_completed_report(task_id: str, commit_sha: str | None, claim_token: str | None) -> bool:
    if not commit_sha:
        return False
    task = await get_task_async(task_id)
    if task is None or not task.allow_result_reuse:
        return False
    existing = await find_completed_by_repo_sha_async(task.repo_url, commit_sha, task.scanner_version)
    if existing is None or existing.id == task_id:
        return False

    from app.services.task_manager import complete_as_reused_async

    reused = await complete_as_reused_async(task_id, existing, worker_id=claim_token)
    if reused:
        logger.info("Task deduplicated to completed result")
    return reused


async def _extract_archive(tarball_bytes: bytes, dest: Path) -> ExtractionResult:
    stop = threading.Event()
    worker = asyncio.create_task(asyncio.to_thread(
        safe_extract_to_temp, tarball_bytes, settings.tmp_dir, dest_dir=dest, cancel_event=stop,
    ))
    try:
        return await asyncio.wait_for(asyncio.shield(worker), timeout=settings.extract_timeout)
    except (TimeoutError, asyncio.CancelledError):
        # Cancelling the await does not stop a thread. Drain cooperative
        # extraction before the attempt removes its destination.
        stop.set()
        with suppress(Exception):
            await asyncio.shield(worker)
        raise


async def _extract_download(
    task_id: str, archive: Path, artifacts: _AttemptArtifacts, claim_token: str | None,
) -> ExtractionResult | None:
    try:
        tarball_bytes = await asyncio.to_thread(archive.read_bytes)
    except Exception as error:
        logger.warning("Could not read downloaded archive for task %s: %s", task_id, type(error).__name__)
        await fail_or_retry_async(
            task_id,
            DOWNLOAD_FAILED,
            get_error_message(DOWNLOAD_FAILED),
            failure_category=GITHUB_TEMPORARY_ERROR,
            worker_id=claim_token,
        )
        return None

    try:
        artifacts.extracted = prepare_extract_dest(settings.tmp_dir)
        result = await _extract_archive(tarball_bytes, artifacts.extracted)
        artifacts.extracted = Path(result.dest_dir)
        return result
    except TimeoutError:
        code, message, category = EXTRACT_TIMEOUT, get_error_message(EXTRACT_TIMEOUT), "INTERNAL_TRANSIENT"
    except ExtractionError as error:
        code, message, category = _map_extraction_error(error)
    except Exception as error:
        logger.warning("Extraction failed for task %s: %s", task_id, type(error).__name__)
        if isinstance(error, OSError) and error.errno == 28:  # ENOSPC
            code, category = TEMP_STORAGE_EXHAUSTED, CAT_TEMP_STORAGE
        else:
            code, category = INTERNAL_ERROR, "INTERNAL_TRANSIENT"
        message = get_error_message(code)
    await fail_or_retry_async(
        task_id, code, message, failure_category=category, worker_id=claim_token,
    )
    return None


async def _download_and_extract(
    task_id: str, repo_url: str, artifacts: _AttemptArtifacts, claim_token: str | None,
) -> ExtractionResult | None:
    await _mark_running_owned(task_id, STAGE_DOWNLOADING, 10, claim_token)
    if not await _continue_task(task_id, claim_token):
        return None
    download = await _download_repo(task_id, repo_url, claim_token)
    if download is None:
        return None
    artifacts.archive = download.temp_file

    if download.commit_sha:
        await _ensure_owned(task_id, claim_token)
        try:
            await set_resolved_commit_sha_async(task_id, download.commit_sha, worker_id=claim_token)
        except Exception:
            logger.warning("Failed to persist commit SHA for task")
    if not await _continue_task(task_id, claim_token):
        return None
    if await _reuse_completed_report(task_id, download.commit_sha, claim_token):
        return None

    await _mark_running_owned(task_id, STAGE_EXTRACTING, 50, claim_token)
    return await _extract_download(task_id, download.temp_file, artifacts, claim_token)


async def _assess_task(task_id: str, claim_token: str | None) -> bool:
    await _mark_running_owned(task_id, STAGE_ASSESSING, 90, claim_token)
    assess_started = time.monotonic()
    try:
        await _ensure_owned(task_id, claim_token)
        await asyncio.wait_for(
            asyncio.to_thread(publish_for_attempt, task_id, claim_token, run_assessment),
            timeout=settings.assess_timeout,
        )
        metrics_mod.observe(
            "vibecheck_stage_duration_seconds",
            time.monotonic() - assess_started,
            {"stage": "assessing"},
        )
    except (OwnershipLost, ResultClaimLost):
        raise OwnershipLost("result attempt fenced") from None
    except TimeoutError:
        await fail_or_retry_async(
            task_id, ASSESSMENT_TIMEOUT,
            get_error_message(ASSESSMENT_TIMEOUT),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except AssessmentResultTooLargeError as e:
        logger.error(
            "Assessment result too large for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, ASSESSMENT_RESULT_TOO_LARGE,
            get_error_message(ASSESSMENT_RESULT_TOO_LARGE),
            failure_category="INTERNAL_PERMANENT",
            worker_id=claim_token,
        )
        return False
    except AssessmentInternalError as e:
        logger.error(
            "Assessment internal error for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, ASSESSMENT_INTERNAL_ERROR,
            get_error_message(ASSESSMENT_INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except AssessmentPersistError as e:
        logger.error(
            "Assessment persistence failed for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, ASSESSMENT_PERSIST_FAILED,
            get_error_message(ASSESSMENT_PERSIST_FAILED),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except Exception as e:
        logger.error(
            "Assessment failed for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, ASSESSMENT_INTERNAL_ERROR,
            get_error_message(ASSESSMENT_INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    return True


async def _repair_task(task_id: str, claim_token: str | None) -> bool:
    await _mark_running_owned(task_id, STAGE_REPAIRING, 95, claim_token)
    try:
        await _ensure_owned(task_id, claim_token)
        await asyncio.wait_for(
            asyncio.to_thread(publish_for_attempt, task_id, claim_token, generate_and_save_repair_plan),
            timeout=settings.repair_plan_timeout,
        )
    except (OwnershipLost, ResultClaimLost):
        raise OwnershipLost("result attempt fenced") from None
    except TimeoutError:
        await fail_or_retry_async(
            task_id, REPAIR_PLAN_TIMEOUT,
            get_error_message(REPAIR_PLAN_TIMEOUT),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except RepairPlanTooLargeError as e:
        logger.error(
            "Repair plan too large for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, REPAIR_PLAN_TOO_LARGE,
            get_error_message(REPAIR_PLAN_TOO_LARGE),
            failure_category="INTERNAL_PERMANENT",
            worker_id=claim_token,
        )
        return False
    except RepairPlanInternalError as e:
        logger.error(
            "Repair plan internal error for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, REPAIR_PLAN_INTERNAL_ERROR,
            get_error_message(REPAIR_PLAN_INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except RepairPlanPersistError as e:
        logger.error(
            "Repair plan persistence failed for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, REPAIR_PLAN_PERSIST_FAILED,
            get_error_message(REPAIR_PLAN_PERSIST_FAILED),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    except Exception as e:
        logger.error(
            "Repair plan failed for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, REPAIR_PLAN_INTERNAL_ERROR,
            get_error_message(REPAIR_PLAN_INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    return True


async def _prepare_source(
    task: TaskRecord, artifacts: _AttemptArtifacts, claim_token: str | None,
) -> ExtractionResult | None:
    if not task.repo_url.startswith(LOCAL_UPLOAD_PREFIX):
        return await _download_and_extract(task.id, task.repo_url, artifacts, claim_token)

    await _mark_running_owned(task.id, STAGE_EXTRACTING, 50, claim_token)
    if settings.task_handoff_key is not None:
        try:
            artifacts.extracted = prepare_extract_dest(settings.tmp_dir)
            async with asyncio.timeout(settings.extract_timeout):
                if await restore_task_upload(task.id, artifacts.extracted):
                    return await asyncio.to_thread(_stat_directory, artifacts.extracted)
        except (OSError, SQLAlchemyError, TaskInputError, TimeoutError) as error:
            logger.warning("Could not restore upload for task %s: %s", task.id, type(error).__name__)
            code = EXTRACT_TIMEOUT if isinstance(error, TimeoutError) else TASK_HANDOFF_UNAVAILABLE
            await fail_or_retry_async(
                task.id, code, get_error_message(code),
                failure_category="INTERNAL_TRANSIENT", worker_id=claim_token,
            )
            return None

    source = upload_source_dir(task.id)
    if not source.is_dir():
        logger.warning("Upload source directory missing for task %s", task.id)
        await fail_or_retry_async(
            task.id, UPLOAD_INPUT_EXPIRED, get_error_message(UPLOAD_INPUT_EXPIRED),
            worker_id=claim_token,
        )
        return None
    return await asyncio.to_thread(_stat_directory, source)


async def _scan_and_save(task_id: str, source_path: Path, claim_token: str | None) -> bool:
    # --- Stage 3: Scan ---
    await _mark_running_owned(task_id, STAGE_SCANNING, 80, claim_token)
    scan_started = time.monotonic()
    try:
        scan_result = await asyncio.wait_for(
            asyncio.to_thread(scan_directory, source_path),
            timeout=settings.scan_timeout,
        )
        metrics_mod.observe(
            "vibecheck_stage_duration_seconds",
            time.monotonic() - scan_started,
            {"stage": "scanning"},
        )
    except TimeoutError:
        logger.error("Scan timed out for task %s", task_id)
        await fail_or_retry_async(
            task_id, SCAN_TIMEOUT, get_error_message(SCAN_TIMEOUT),
            failure_category="SCAN_TIMEOUT",
            worker_id=claim_token,
        )
        return False
    except Exception as e:
        logger.error(
            "Scan failed for task %s: %s", task_id, type(e).__name__
        )
        await fail_or_retry_async(
            task_id, SCAN_INTERNAL_ERROR,
            get_error_message(SCAN_INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False

    if not await _continue_task(task_id, claim_token):
        return False

    # --- Stage 4: Persist scan result ---
    try:
        await asyncio.to_thread(
            publish_for_attempt, task_id, claim_token, save_scan_result, scan_result,
        )
    except (OwnershipLost, ResultClaimLost):
        return False
    except ScanResultTooLargeError as e:
        logger.error(
            "Scan result too large for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, SCAN_RESULT_TOO_LARGE,
            get_error_message(SCAN_RESULT_TOO_LARGE),
            failure_category="INTERNAL_PERMANENT",
            worker_id=claim_token,
        )
        return False
    except Exception as e:
        logger.error(
            "Scan result persistence failed for task %s: %s",
            task_id, type(e).__name__,
        )
        await fail_or_retry_async(
            task_id, SCAN_RESULT_PERSIST_FAILED,
            get_error_message(SCAN_RESULT_PERSIST_FAILED),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
        return False
    return True


async def _check_quality(task: TaskRecord, source_path: Path, claim_token: str | None) -> None:
    task_id = task.id
    # --- Stage 4b: Quality checks (default-on, non-scoring) ---
    await _mark_running_owned(task_id, STAGE_QUALITY_CHECKS, 85, claim_token)
    quality_started = time.monotonic()
    try:
        async with asyncio.timeout(settings.quality_check_timeout + 5):
            await run_quality_checks(
                task_id,
                source_path,
                cancel_check=_get_cancel_event(task_id).is_set,
                scanner_version=task.scanner_version,
                llm_user_config=await load_task_credentials(task_id),
                claim_token=claim_token,
            )
        metrics_mod.observe(
            "vibecheck_stage_duration_seconds",
            time.monotonic() - quality_started,
            {"stage": STAGE_QUALITY_CHECKS},
        )
    except Exception as e:
        # Quality findings never fail the task: a missing/partial report is
        # exposed explicitly through the quality-report API 409 state.
        logger.warning(
            "Quality checks failed for task %s: %s",
            task_id, type(e).__name__,
        )


async def _analyze_llm(task_id: str, claim_token: str | None) -> None:
    # --- Stage 7: LLM analysis (NON-BLOCKING) ---
    await _mark_running_owned(task_id, STAGE_ANALYZING, 97, claim_token)
    try:
        async with asyncio.timeout(settings.llm_analysis_timeout):
            user_llm_config = await load_task_credentials(task_id)
            await asyncio.to_thread(
                publish_for_attempt,
                task_id,
                claim_token,
                generate_and_save_llm_analysis,
                user_llm_config,
            )
    except TimeoutError:
        logger.warning(
            "LLM analysis timed out for task %s (non-blocking)", task_id
        )
    except Exception as e:
        logger.warning(
            "LLM analysis stage failed for task %s: %s (non-blocking)",
            task_id, type(e).__name__,
        )


def _discard_attempt_files(task_id: str, artifacts: _AttemptArtifacts) -> bool:
    cleaned = True
    if artifacts.archive is not None:
        try:
            cleanup_download(artifacts.archive)
        except Exception:
            logger.warning("Failed to clean up download file for task %s", task_id)
            metrics_mod.inc_counter("vibecheck_cleanup_failures_total")
            cleaned = False
    if artifacts.extracted is not None and not _cleanup_task_dir(task_id, artifacts.extracted):
        cleaned = False
    return cleaned


async def _finish_attempt(
    task_id: str, claim_token: str | None, artifacts: _AttemptArtifacts,
) -> None:
    try:
        latest = await get_task_async(task_id)
        if latest is not None:
            terminal = latest.is_terminal
            if latest.status == STATUS_RUNNING and latest.worker_id == claim_token and latest.is_cancel_requested:
                terminal = await mark_cancelled_async(task_id, worker_id=claim_token)
            if terminal:
                await cleanup_terminal_task_resources(
                    task_id, is_upload=latest.repo_url.startswith(LOCAL_UPLOAD_PREFIX),
                )
    except Exception as error:
        logger.warning("Could not confirm terminal task cleanup: %s", type(error).__name__)
    finally:
        _cancel_events.pop(task_id, None)
        if artifacts.archive is not None or artifacts.extracted is not None:
            cleanup = asyncio.to_thread(_discard_attempt_files, task_id, artifacts)
            if not await asyncio.shield(cleanup):
                logger.warning("Temporary files may remain for task %s", task_id)


async def _process_task(task_id: str, claim_token: str | None = None) -> None:
    """Execute one attempt and release its resources on every exit."""
    artifacts = _AttemptArtifacts()
    started = time.monotonic()
    try:
        task = await get_task_async(task_id)
        if task is None or task.status not in (STATUS_RUNNING, STATUS_PENDING):
            return
        if claim_token is None:
            claim_token = task.worker_id
        if not await _continue_task(task_id, claim_token):
            return

        extraction = await _prepare_source(task, artifacts, claim_token)
        if extraction is None or not await _continue_task(task_id, claim_token):
            return
        source_path = Path(extraction.dest_dir)
        if not await _scan_and_save(task_id, source_path, claim_token):
            return

        if not await _continue_task(task_id, claim_token):
            return
        await _check_quality(task, source_path, claim_token)

        if not await _continue_task(task_id, claim_token) or not await _assess_task(task_id, claim_token):
            return
        if not await _continue_task(task_id, claim_token) or not await _repair_task(task_id, claim_token):
            return
        if not await _continue_task(task_id, claim_token):
            return
        await _analyze_llm(task_id, claim_token)

        if not await _continue_task(task_id, claim_token):
            return
        default_root = "本地上传" if task.repo_url.startswith(LOCAL_UPLOAD_PREFIX) else "unknown"
        completed = await mark_completed_async(
            task_id,
            file_count=extraction.file_count,
            total_size=extraction.total_size,
            top_level_dir=extraction.top_level_dir or default_root,
            worker_id=claim_token,
        )
        if completed:
            metrics_mod.observe("vibecheck_task_duration_seconds", time.monotonic() - started)
    except OwnershipLost:
        logger.info("Worker lost ownership for task %s; stopping", task_id)
    except Exception as error:
        logger.error("Unexpected error in task %s: %s", task_id, type(error).__name__)
        await fail_or_retry_async(
            task_id, INTERNAL_ERROR, get_error_message(INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
    finally:
        await _finish_attempt(task_id, claim_token, artifacts)


async def _run_claimed_task(task_id: str, claim_token: str | None = None) -> None:
    stop_event = asyncio.Event()
    hb_task = asyncio.create_task(
        _heartbeat_loop(task_id, stop_event, claim_token)
    )
    try:
        await _process_task(task_id, claim_token)
    finally:
        stop_event.set()
        hb_task.cancel()
        try:
            await hb_task
        except asyncio.CancelledError:
            pass


async def _dispatcher_loop() -> None:
    """Continuously claim pending tasks into free execution slots."""
    global _is_processing
    _is_processing = True
    poll = settings.dispatcher_poll_seconds
    last_reaper = 0.0
    reaper_every = max(1.0, float(settings.lease_reaper_seconds))
    last_maintenance = time.monotonic()
    try:
        while not _stopping:
            try:
                await refresh_queue_metrics_async()
            except Exception:
                pass

            if _stopping:
                break

            # Runtime lease reaper — recover expired leases without restart.
            now_m = time.monotonic()
            if now_m - last_reaper >= reaper_every:
                last_reaper = now_m
                try:
                    await recover_expired_tasks_async()
                except Exception as e:
                    logger.error("Lease reaper failed: %s", type(e).__name__)

            if now_m - last_maintenance >= _MAINTENANCE_INTERVAL_SECONDS:
                last_maintenance = now_m
                try:
                    await cleanup_expired_tasks_async()
                    await cleanup_stale_temp_files_async()
                except Exception as error:
                    logger.warning("Task maintenance failed: %s", type(error).__name__)

            free = settings.max_running_tasks - len(_active)
            if free <= 0:
                await asyncio.sleep(poll)
                continue

            claimed = None
            claim_token = None
            try:
                if await has_claimable_pending_async():
                    # Unique claim token per claim — never reuse process id.
                    claim_token = make_worker_id("claim")
                    claimed = await claim_next_pending_async(claim_token)
                    if claimed is None:
                        claim_token = None
            except Exception as e:
                logger.warning("Queue probe or claim failed: %s", type(e).__name__)
                await asyncio.sleep(max(0.5, poll))
                continue

            if claimed is None:
                await asyncio.sleep(poll)
                continue

            worker = asyncio.create_task(
                _run_claimed_task(claimed.id, claim_token or claimed.worker_id)
            )
            _active.add(worker)

            def _done_cb(t: asyncio.Task, tid: str = claimed.id, tok: str | None = claim_token) -> None:
                _on_worker_done(t, tid, tok)

            worker.add_done_callback(_done_cb)
    finally:
        _is_processing = False


def _on_worker_done(
    task: asyncio.Task,
    task_id: str | None = None,
    claim_token: str | None = None,
) -> None:
    _active.discard(task)
    if task.cancelled():
        return
    try:
        exc = task.exception()
    except asyncio.CancelledError:
        return
    if exc is None:
        return
    logger.error(
        "Worker task raised for task_id=%s claim=%s: %s",
        task_id,
        claim_token,
        type(exc).__name__,
    )
    # Safe failure path when possible; otherwise lease reaper recovers.
    if task_id:
        # Done callbacks run on the event loop, so the safe-fail is scheduled
        # rather than awaited here.
        bg = asyncio.create_task(_safe_fail(task_id, claim_token))
        _background_tasks.add(bg)
        bg.add_done_callback(_background_tasks.discard)


async def _safe_fail(task_id: str, claim_token: str | None) -> None:
    try:
        await fail_or_retry_async(
            task_id,
            INTERNAL_ERROR,
            get_error_message(INTERNAL_ERROR),
            failure_category="INTERNAL_TRANSIENT",
            worker_id=claim_token,
        )
    except Exception:
        logger.error("Safe-fail after worker exception also failed")


async def start_dispatcher() -> None:
    """Start the bounded-concurrency dispatcher (idempotent)."""
    global _dispatcher_task, _stopping
    if settings.task_service_role == "api":
        raise RuntimeError("the API service cannot run the task dispatcher")
    if _dispatcher_task is not None and not _dispatcher_task.done():
        return
    _stopping = False
    _dispatcher_task = asyncio.create_task(_dispatcher_loop())


async def stop_dispatcher(grace_seconds: float | None = None) -> None:
    """Graceful shutdown: stop claiming, wait briefly for in-flight tasks."""
    global _dispatcher_task, _stopping
    _stopping = True
    if grace_seconds is None:
        grace_seconds = settings.shutdown_grace_seconds

    if _dispatcher_task is not None:
        _dispatcher_task.cancel()
        try:
            await _dispatcher_task
        except asyncio.CancelledError:
            pass
        _dispatcher_task = None

    if _active:
        done, pending = await asyncio.wait(
            list(_active), timeout=max(0.0, grace_seconds)
        )
        for t in pending:
            # Unfinished tasks rely on lease expiry for recovery after restart.
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)


async def trigger_queue_processing() -> None:
    """Ensure tasks are processed (API-compatible entrypoint).

    - app_env=test: drain the queue inline (deterministic unit tests).
    - otherwise: start the long-lived bounded-concurrency dispatcher.
    """
    global _is_processing
    if settings.task_service_role == "api":
        return
    if settings.app_env == "test":
        _is_processing = True
        try:
            while True:
                token = make_worker_id("inline")
                claimed = await claim_next_pending_async(token)
                if claimed is None:
                    break
                await _process_task(claimed.id, token)
        except Exception as e:
            logger.error("Inline queue processing error: %s", type(e).__name__)
        finally:
            _is_processing = False
            try:
                await refresh_queue_metrics_async()
            except Exception:
                pass
        return

    await start_dispatcher()
    _is_processing = True


async def drain_pending_tasks(max_tasks: int = 100) -> int:
    """Claim and process pending tasks inline until the queue is empty."""
    processed = 0
    while processed < max_tasks:
        token = make_worker_id("drain")
        claimed = await claim_next_pending_async(token)
        if claimed is None:
            break
        await _process_task(claimed.id, token)
        processed += 1
    return processed


def reset_runner_state() -> None:
    """Reset the runner state — for testing only."""
    global _is_processing, _stopping, _worker_id, _dispatcher_task
    _is_processing = False
    _stopping = False
    _worker_id = None
    _active.clear()
    _cancel_events.clear()
    if _dispatcher_task is not None and _dispatcher_task.done():
        _dispatcher_task = None


async def cancel_task_locally(task_id: str) -> None:
    """Signal cooperative cancel to a worker in this process."""
    _get_cancel_event(task_id).set()
    await mark_cancelled_async(task_id)


def signal_task_cancelled(task_id: str) -> None:
    """Notify a local worker after the cancellation has been persisted."""
    event = _cancel_events.get(task_id)
    if event is not None:
        event.set()


def active_task_count() -> int:
    return len(_active)


def dispatcher_running() -> bool:
    return _dispatcher_task is not None and not _dispatcher_task.done()


__all__ = [
    "OwnershipLost",
    "active_task_count",
    "cancel_task_locally",
    "dispatcher_running",
    "drain_pending_tasks",
    "reset_runner_state",
    "start_dispatcher",
    "stop_dispatcher",
    "trigger_queue_processing",
]
