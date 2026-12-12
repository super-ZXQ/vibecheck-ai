"""Task manager facade — async PostgreSQL repositories + sync test compatibility.

Public async APIs are preferred (FastAPI routes). Sync wrappers remain for
existing tests that call task_manager.create_task() without await.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
from collections.abc import Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from app.core.config import settings
from app.core.error_codes import get_error_message
from app.core.scanner_version import SCANNER_VERSION
from app.core.task_access import hash_submitter_key
from app.core.task_handoff import configured_handoff_key_id
from app.db.repositories import results as result_repo
from app.db.repositories import tasks as task_repo
from app.db.repositories.tasks import (
    STAGE_QUEUED,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_DEAD,
    STATUS_FAILED,
    STATUS_PENDING,
    STATUS_RUNNING,
    TERMINAL_STATUSES,
    IllegalStateTransitionError,  # noqa: F401
    QueueCapacityError,
    TaskRecord,
    _validate_transition,  # noqa: F401
    build_deduplication_key,
    make_worker_id,
    utc_now,
)
from app.db.session import get_session_factory
from app.services import metrics as metrics_mod
from app.services.task_input_service import add_task_credentials, store_task_upload

logger = logging.getLogger(__name__)

T = TypeVar("T")


async def admit_repo_task_async(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    scanner_version: str | None = None,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
    task_id: str | None = None,
    allow_result_reuse: bool = True,
    task_credentials: dict[str, str] | None = None,
) -> tuple[TaskRecord, bool]:
    """Async admission wrapper for API routes."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            task, created = await task_repo.admit_repo_task(
                session,
                repo_url,
                owner,
                repo_name,
                scanner_version=scanner_version,
                max_attempts=max_attempts,
                submitter_key=submitter_key,
                task_id=task_id,
                allow_result_reuse=allow_result_reuse,
                handoff_key_id=configured_handoff_key_id() if task_credentials is not None else None,
            )
            if created and task_credentials is not None:
                add_task_credentials(session, task.id, task_credentials)
            await session.commit()
            return task, created
        except QueueCapacityError:
            await session.rollback()
            raise


def admit_repo_task(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    scanner_version: str | None = None,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
) -> tuple[TaskRecord, bool]:
    """Sync facade for tests/scripts."""
    return _run_sync(
        admit_repo_task_async(
            repo_url,
            owner,
            repo_name,
            scanner_version=scanner_version,
            max_attempts=max_attempts,
            submitter_key=submitter_key,
        )
    )


async def admit_upload_task_async(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
    task_id: str | None = None,
    staged_source: Path | None = None,
    task_credentials: dict[str, str] | None = None,
) -> TaskRecord:
    factory = get_session_factory()
    async with factory() as session:
        try:
            key_id = configured_handoff_key_id() if staged_source is not None or task_credentials is not None else None
            if staged_source is not None:
                if task_id is None:
                    raise ValueError("Staged uploads require an assigned task ID")
                if await task_repo.get_pending_count(session) >= settings.max_pending_tasks:
                    raise QueueCapacityError("pending task queue is full")
                # The deferred foreign key permits streaming before the queue
                # capacity lock. The upload and its task still commit together.
                await store_task_upload(session, task_id, staged_source)
            task = await task_repo.admit_upload_task(
                session,
                repo_url,
                owner,
                repo_name,
                max_attempts=max_attempts,
                submitter_key=submitter_key,
                task_id=task_id,
                handoff_key_id=key_id,
            )
            if task_credentials is not None:
                add_task_credentials(session, task.id, task_credentials)
            await session.commit()
            return task
        except QueueCapacityError:
            await session.rollback()
            raise


def admit_upload_task(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
) -> TaskRecord:
    return _run_sync(
        admit_upload_task_async(
            repo_url,
            owner,
            repo_name,
            max_attempts=max_attempts,
            submitter_key=submitter_key,
        )
    )

# Stage constants preserved from the SQLite-era behavior contract.
STAGE_ANALYZING = "analyzing"
STAGE_ASSESSING = "assessing"
STAGE_DOWNLOADING = "downloading"
STAGE_EXTRACTING = "extracting"
STAGE_REPAIRING = "repairing"
STAGE_SCANNING = "scanning"
STAGE_QUALITY_CHECKS = "quality_checks"
STAGE_FINISHED = "finished"

# Re-export constants used across the codebase.
__all__ = [
    "STAGE_QUALITY_CHECKS",
    "STAGE_QUEUED",
    "STATUS_CANCELLED",
    "STATUS_COMPLETED",
    "STATUS_DEAD",
    "STATUS_FAILED",
    "STATUS_PENDING",
    "STATUS_RUNNING",
    "TERMINAL_STATUSES",
    "QueueCapacityError",
    "TaskRecord",
    "admit_repo_task",
    "admit_upload_task",
    "build_deduplication_key",
    "claim_next_pending",
    "create_task",
    "create_task_async",
    "fail_or_retry",
    "get_pending_count",
    "get_task",
    "is_queue_full",
    "is_queue_full_async",
    "make_worker_id",
    "mark_cancelled",
    "mark_completed",
    "mark_failed",
    "mark_running",
    "recover_expired_tasks",
    "request_cancel",
    "touch_heartbeat",
    "utc_now",
]


def _run_sync(coro: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine from sync test code without nested-loop errors."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)  # type: ignore[arg-type]
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()  # type: ignore[arg-type]


async def _with_session(fn, *args, **kwargs):
    factory = get_session_factory()
    async with factory() as session:
        try:
            result = await fn(session, *args, **kwargs)
            await session.commit()
            return result
        except Exception:
            await session.rollback()
            raise


# --- Async primary APIs ---


async def create_task_async(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    scanner_version: str | None = None,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
) -> TaskRecord:
    import uuid as _uuid

    from app.db.models import TaskRow
    from app.db.repositories.tasks import utc_now as _now

    factory = get_session_factory()
    async with factory() as session:
        now = _now()
        version = scanner_version or SCANNER_VERSION
        submitter_digest = (
            hash_submitter_key(submitter_key) if submitter_key else None
        )
        row = TaskRow(
            id=str(_uuid.uuid4()),
            repo_url=repo_url,
            owner=owner,
            repo_name=repo_name,
            status=STATUS_PENDING,
            stage=STAGE_QUEUED,
            progress=0,
            created_at=now,
            updated_at=now,
            attempt_count=0,
            max_attempts=max_attempts or settings.max_task_attempts,
            scanner_version=version,
            submitter_key=submitter_digest,
        )
        session.add(row)
        await session.commit()
        await session.refresh(row)
        try:
            from app.services.cleanup_service import maybe_trigger_cleanup
            maybe_trigger_cleanup()
        except Exception:
            pass
        return TaskRecord.from_row(row)


async def get_task_async(task_id: str) -> TaskRecord | None:
    return await _with_session(task_repo.get_task, task_id)


async def has_incompatible_task_inputs_async() -> bool:
    return await _with_session(task_repo.has_incompatible_task_inputs)


async def claim_next_pending_async(worker_id: str) -> TaskRecord | None:
    async with get_session_factory()() as session:
        task = await task_repo.claim_next_pending(session, worker_id)
        if task is not None and task.attempt_count > 1:
            await result_repo.clear_attempt_results(session, task.id)
        await session.commit()
        return task


async def mark_running_async(
    task_id: str, stage: str, progress: int, *, worker_id: str | None = None
) -> bool:
    return await _with_session(
        task_repo.mark_running, task_id, stage, progress, worker_id=worker_id
    )


async def mark_completed_async(
    task_id: str,
    file_count: int,
    total_size: int,
    top_level_dir: str,
    *,
    reused_from_task_id: str | None = None,
    worker_id: str | None = None,
) -> bool:
    return await _with_session(
        task_repo.mark_completed,
        task_id,
        file_count,
        total_size,
        top_level_dir,
        reused_from_task_id=reused_from_task_id,
        worker_id=worker_id,
    )


async def mark_failed_async(
    task_id: str,
    error_code: str,
    error_message: str | None = None,
    *,
    failure_category: str | None = None,
    worker_id: str | None = None,
) -> bool:
    return await _with_session(
        task_repo.mark_failed,
        task_id,
        error_code,
        error_message,
        failure_category=failure_category,
        worker_id=worker_id,
    )


async def fail_or_retry_async(
    task_id: str,
    error_code: str,
    error_message: str | None = None,
    *,
    failure_category: str | None = None,
    worker_id: str | None = None,
) -> str:
    return await _with_session(
        task_repo.fail_or_retry,
        task_id,
        error_code,
        error_message,
        failure_category=failure_category,
        worker_id=worker_id,
    )


async def recover_expired_tasks_async() -> dict[str, int]:
    return await _with_session(task_repo.recover_expired_tasks)


async def get_pending_count_async() -> int:
    return await _with_session(task_repo.get_pending_count)


async def get_running_count_async() -> int:
    return await _with_session(task_repo.get_running_count)


async def request_cancel_async(task_id: str) -> str:
    return await _with_session(task_repo.request_cancel, task_id)


async def touch_heartbeat_async(task_id: str, worker_id: str | None = None) -> bool:
    return await _with_session(task_repo.touch_heartbeat, task_id, worker_id)


async def mark_cancelled_async(task_id: str, *, worker_id: str | None = None) -> bool:
    return await _with_session(task_repo.mark_cancelled, task_id, worker_id=worker_id)


async def is_cancel_requested_async(task_id: str) -> bool:
    return await _with_session(task_repo.is_cancel_requested, task_id)


async def has_claimable_pending_async() -> bool:
    return await _with_session(task_repo.has_claimable_pending)


async def set_resolved_commit_sha_async(
    task_id: str, commit_sha: str | None, *, worker_id: str | None = None
) -> None:
    await _with_session(task_repo.set_resolved_commit_sha, task_id, commit_sha, worker_id=worker_id)


async def find_completed_by_repo_sha_async(
    repo_url: str, commit_sha: str | None, scanner_version: str | None = None
):
    return await _with_session(
        task_repo.find_completed_by_repo_sha, repo_url, commit_sha, scanner_version
    )


async def complete_as_reused_async(
    new_task_id: str, source_task: TaskRecord, *, worker_id: str | None = None
) -> bool:
    from sqlalchemy import select

    from app.db.models import ScanResultRow, TaskRow

    factory = get_session_factory()
    async with factory() as session:
        task = await session.get(TaskRow, new_task_id, with_for_update=True)
        if (
            task is None
            or not task.allow_result_reuse
            or task.cancelled_at is not None
            or task.status not in (STATUS_PENDING, STATUS_RUNNING)
            or (worker_id is not None and task.worker_id != worker_id)
        ):
            return False
        # Keep retention from removing a source report partway through the copy.
        source = await session.get(TaskRow, source_task.id, with_for_update={"read": True})
        require_commit = worker_id is not None or task.resolved_commit_sha is not None
        if (
            source is None
            or source.status != STATUS_COMPLETED
            or not source.allow_result_reuse
            or task_repo.normalize_repo_url(task.repo_url) != task_repo.normalize_repo_url(source.repo_url)
            or task.scanner_version != source.scanner_version
            or (require_commit and (
                not task.resolved_commit_sha or task.resolved_commit_sha != source.resolved_commit_sha
            ))
        ):
            return False
        existing_scan = await session.scalar(
            select(ScanResultRow.task_id).where(ScanResultRow.task_id == new_task_id)
        )
        if existing_scan is not None:
            return False
        if not await result_repo.copy_task_results(session, source.id, new_task_id):
            return False
        completed = await task_repo.mark_completed(
            session,
            new_task_id,
            file_count=source.file_count or 0,
            total_size=source.total_size or 0,
            top_level_dir=source.top_level_dir or "reused",
            reused_from_task_id=source.id,
            worker_id=worker_id,
        )
        if not completed:
            return False
        await session.commit()
    metrics_mod.inc_counter("vibecheck_deduplicated_tasks_total")
    return True


async def is_queue_full_async() -> bool:
    return await _with_session(task_repo.get_pending_count) >= settings.max_pending_tasks


async def refresh_queue_metrics_async() -> None:
    factory = get_session_factory()
    async with factory() as session:
        pending = await task_repo.get_pending_count(session)
        running = await task_repo.get_running_count(session)
    metrics_mod.set_gauge("vibecheck_queue_depth", float(pending))
    metrics_mod.set_gauge("vibecheck_active_tasks", float(running))


# --- Sync compatibility wrappers (existing tests / simple scripts) ---


def create_task(
    repo_url: str,
    owner: str,
    repo_name: str,
    *,
    scanner_version: str | None = None,
    max_attempts: int | None = None,
    submitter_key: str | None = None,
) -> TaskRecord:
    return _run_sync(
        create_task_async(
            repo_url,
            owner,
            repo_name,
            scanner_version=scanner_version,
            max_attempts=max_attempts,
            submitter_key=submitter_key,
        )
    )


def get_task(task_id: str) -> TaskRecord | None:
    return _run_sync(get_task_async(task_id))


def claim_next_pending(worker_id: str) -> TaskRecord | None:
    return _run_sync(claim_next_pending_async(worker_id))


def get_pending_count() -> int:
    return _run_sync(_with_session(task_repo.get_pending_count))


def get_running_count() -> int:
    return _run_sync(_with_session(task_repo.get_running_count))


def is_queue_full() -> bool:
    return get_pending_count() >= settings.max_pending_tasks


def mark_running(
    task_id: str, stage: str, progress: int, *, worker_id: str | None = None
) -> bool:
    return _run_sync(mark_running_async(task_id, stage, progress, worker_id=worker_id))


def mark_completed(
    task_id: str,
    file_count: int,
    total_size: int,
    top_level_dir: str,
    *,
    reused_from_task_id: str | None = None,
    worker_id: str | None = None,
) -> bool:
    return _run_sync(
        mark_completed_async(
            task_id,
            file_count,
            total_size,
            top_level_dir,
            reused_from_task_id=reused_from_task_id,
            worker_id=worker_id,
        )
    )


def mark_failed(
    task_id: str,
    error_code: str,
    error_message: str | None = None,
    *,
    failure_category: str | None = None,
    worker_id: str | None = None,
) -> bool:
    return _run_sync(
        mark_failed_async(
            task_id,
            error_code,
            error_message,
            failure_category=failure_category,
            worker_id=worker_id,
        )
    )


def mark_cancelled(task_id: str) -> bool:
    return _run_sync(_with_session(task_repo.mark_cancelled, task_id))


def mark_dead(
    task_id: str,
    error_code: str | None = None,
    *,
    failure_category: str | None = None,
    worker_id: str | None = None,
) -> bool:
    return _run_sync(
        _with_session(
            task_repo.mark_dead,
            task_id,
            error_code,
            failure_category=failure_category,
            worker_id=worker_id,
        )
    )


def fail_or_retry(
    task_id: str,
    error_code: str,
    error_message: str | None = None,
    *,
    failure_category: str | None = None,
    worker_id: str | None = None,
) -> str:
    return _run_sync(
        fail_or_retry_async(
            task_id,
            error_code,
            error_message,
            failure_category=failure_category,
            worker_id=worker_id,
        )
    )


def recover_expired_tasks() -> dict[str, int]:
    return _run_sync(recover_expired_tasks_async())


def request_cancel(task_id: str) -> str:
    return _run_sync(request_cancel_async(task_id))


def touch_heartbeat(task_id: str, worker_id: str | None = None) -> bool:
    return _run_sync(touch_heartbeat_async(task_id, worker_id))


def is_cancel_requested(task_id: str) -> bool:
    return _run_sync(_with_session(task_repo.is_cancel_requested, task_id))


def has_claimable_pending() -> bool:
    return _run_sync(_with_session(task_repo.has_claimable_pending))


def find_running_by_repo(repo_url: str, scanner_version: str | None = None):
    return _run_sync(
        _with_session(task_repo.find_running_by_repo, repo_url, scanner_version)
    )


def find_completed_by_repo_sha(
    repo_url: str, commit_sha: str | None, scanner_version: str | None = None
):
    return _run_sync(
        _with_session(
            task_repo.find_completed_by_repo_sha,
            repo_url,
            commit_sha,
            scanner_version,
        )
    )


def find_completed_by_dedup_key(dedup_key: str):
    return _run_sync(_with_session(task_repo.find_completed_by_dedup_key, dedup_key))


def set_resolved_commit_sha(task_id: str, commit_sha: str | None) -> None:
    _run_sync(_with_session(task_repo.set_resolved_commit_sha, task_id, commit_sha))


def complete_as_reused(new_task_id: str, source_task: TaskRecord) -> bool:
    return _run_sync(complete_as_reused_async(new_task_id, source_task))


def refresh_queue_metrics() -> None:
    _run_sync(refresh_queue_metrics_async())


def count_tasks_by_status() -> dict[str, int]:
    return _run_sync(_with_session(task_repo.count_tasks_by_status))


def get_task_status_counts() -> dict[str, int]:
    return count_tasks_by_status()


def reset_runner_state() -> None:
    """Compatibility no-op for older tests that reset SQLite runner globals."""
    return


def mark_stale_tasks_as_failed() -> int:
    stats = recover_expired_tasks()
    return int(stats.get("requeued", 0) + stats.get("dead", 0))


@dataclass
class TaskSummary:
    file_count: int
    total_size: int
    top_level_dir: str


# Keep error message helper available via task_manager for older tests.
_ = get_error_message
