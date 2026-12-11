"""API routes for project check.

POST /api/check:
- Validates repo URL via parse_repo_url.
- Creates a pending task in PostgreSQL.
- Triggers background processing (download + extract + scan).
- Returns task_id, status, and check_url.

GET /api/check/{task_id}:
- Returns current task status, stage, progress, and errors.
- Completed tasks with a persisted result include scan_summary and
  report_url (P0-5).
- Completed tasks with a persisted assessment include security_score,
  security_verdict, and assessment_url (P0-6).
- Completed tasks with a persisted LLM analysis include
  llm_analysis_available and llm_analysis_url (P1-4).
- Completed tasks with a persisted quality report include
  quality_report_available and quality_report_url.
- Completed tasks WITHOUT a persisted result (legacy) have
  scan_summary=None and report_url=None.
- Completed tasks WITHOUT a persisted assessment (legacy P0-5) have
  security_score=None, security_verdict=None, assessment_url=None.
- Does NOT inline full findings — use the result endpoint for that.
- Does NOT inline full assessment — use the assessment endpoint for that.
- Does NOT inline full LLM analysis — use the llm-analysis endpoint.
- UUID format errors return 422.
- Non-existent tasks return 404.
- Frontend can poll every 2 seconds.

GET /api/check/{task_id}/result (P0-5):
- Returns the full persisted scan result.
- Task not found: 404.
- pending/running, no result: 409 SCAN_RESULT_NOT_READY.
- failed, no result: fixed safe empty response (200).
- completed, result exists: full findings, notices, etc. (200).
- completed, result MISSING: 500 SCAN_RESULT_MISSING (legacy task
  without a persisted scan_results row).
- Never re-scans from temp directory.
- Never returns raw exceptions or absolute paths.

GET /api/check/{task_id}/llm-analysis (P1-4):
- Returns the full persisted LLM analysis for a completed task.
- Task not found: 404.
- pending/running: 409 LLM_ANALYSIS_NOT_READY.
- failed: fixed safe empty response (200).
- completed, analysis exists: 200 full analysis.
- completed, analysis MISSING: 200 safe empty (LLM analysis is
  non-blocking; a task can complete without it).
- Never returns raw secrets, temp paths, or internal exceptions.

GET /api/check/{task_id}/quality-report:
- Returns the default-on, non-scoring quality report for a completed task.
- Task not found / wrong submitter key: 404 (byte-identical bodies).
- pending/running: 409 QUALITY_REPORT_NOT_READY.
- failed/cancelled: 409 QUALITY_REPORT_NOT_AVAILABLE (residual rows are
  never returned).
- completed without a persisted report (legacy task): 409
  QUALITY_REPORT_NOT_AVAILABLE.
- unreadable/corrupted report: 500 QUALITY_REPORT_INTERNAL_ERROR.
- Quality conclusions never feed the security score or verdict.

Task ownership (all task-scoped routes above, plus /cancel):
- A browser sends X-Submitter-Key, an opaque value it generates and stores
  locally. The task records it, and every later read of that task requires
  the same value.
- A request with a different or missing key gets the same 404 as an unknown
  task id, so a wrong key never confirms the task exists.
- Submissions with no key record no owner and stay reachable by task id
  alone; the header is optional by design (API clients may opt out).
"""

import logging
import uuid

from fastapi import APIRouter, File, Form, Header, HTTPException, Request, UploadFile, status
from fastapi.routing import APIRoute
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from app.core.config import settings
from app.core.error_codes import (
    EXTRACTION_LIMIT_EXCEEDED,
    INTERNAL_ERROR,
    INVALID_UPLOAD,
    LLM_ANALYSIS_NOT_READY,
    QUALITY_REPORT_INTERNAL_ERROR,
    QUALITY_REPORT_NOT_AVAILABLE,
    QUALITY_REPORT_NOT_READY,
    QUEUE_FULL,
    SCAN_RESULT_MISSING,
    SCAN_RESULT_NOT_READY,
    UPLOAD_TOO_LARGE,
    get_error_message,
)
from app.core.github import GitHubDownloadError, parse_repo_url
from app.core.safe_extract import cleanup_temp_dir, prepare_extract_dest
from app.core.scanner_version import SCANNER_VERSION
from app.core.task_access import (
    SubmitterKeyHeader,
    ensure_task_access,
    submitter_key_for_create,
)
from app.services.background_runner import (
    cleanup_terminal_task_resources,
    signal_task_cancelled,
    trigger_queue_processing,
)
from app.services.llm_service import get_llm_analysis_async
from app.services.llm_user_config import pop_user_config, store_user_config
from app.services.quality_service import (
    QualityReportInternalError,
    get_quality_report_async,
)
from app.services.scan_result_service import (
    SCHEMA_VERSION,
    get_scan_result_async,
)
from app.services.task_manager import (
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_DEAD,
    STATUS_FAILED,
    STATUS_PENDING,
    STATUS_RUNNING,
    QueueCapacityError,
    admit_repo_task_async,
    admit_upload_task_async,
    get_task_async,
    request_cancel_async,
)
from app.services.upload_service import (
    LOCAL_UPLOAD_PREFIX,
    UploadError,
    store_archive_upload,
    store_folder_upload,
    upload_source_dir,
)

router = APIRouter()
logger = logging.getLogger(__name__)


# --- Request / Response models ---

class CheckRequest(BaseModel):
    repo_url: str


class CheckResponse(BaseModel):
    task_id: str
    status: str
    check_url: str


class TaskStatusResponse(BaseModel):
    task_id: str
    status: str
    stage: str
    progress: int
    owner: str | None = None
    repo_name: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    report_url: str | None = None
    file_count: int | None = None
    total_size: int | None = None
    top_level_dir: str | None = None
    scan_summary: dict | None = None
    security_score: int | None = None
    security_verdict: str | None = None
    assessment_url: str | None = None
    repair_plan_available: bool | None = None
    repair_plan_url: str | None = None
    llm_analysis_available: bool | None = None
    llm_analysis_url: str | None = None
    quality_report_available: bool | None = None
    quality_report_url: str | None = None


# --- Fixed safe empty response for failed tasks without results ---
# Includes all summary fields (total_* and returned_* / *_truncated)
# to maintain a consistent response structure.

_SAFE_EMPTY_RESULT: dict = {
    "schema_version": SCHEMA_VERSION,
    "findings": [],
    "notices": [],
    "skipped_files": [],
    "scan_errors": [],
    "summary": {
        "total_findings": 0,
        "blocking_findings": 0,
        "total_notices": 0,
        "total_skipped_files": 0,
        "total_scan_errors": 0,
        "total_files_scanned": 0,
        "total_lines_scanned": 0,
        "returned_findings": 0,
        "findings_truncated": False,
        "returned_notices": 0,
        "notices_truncated": False,
        "returned_skipped_files": 0,
        "skipped_files_truncated": False,
        "returned_scan_errors": 0,
        "scan_errors_truncated": False,
    },
}


# --- Routes ---

@router.post("/api/check", response_model=CheckResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_check(
    request: CheckRequest,
    x_llm_api_key: str | None = Header(default=None, alias="X-LLM-API-KEY"),
    x_llm_base_url: str | None = Header(default=None, alias="X-LLM-BASE-URL"),
    x_llm_model: str | None = Header(default=None, alias="X-LLM-MODEL"),
    x_submitter_key: SubmitterKeyHeader = None,
):
    """Create a new project check task.

    - Validates the repo URL.
    - Checks if the queue is full (429 QUEUE_FULL).
    - Running coalescing: same normalized repo + scanner_version that is
      already running/pending returns the existing task_id (no second scan) —
      but only within the same X-Submitter-Key, so one browser never inherits
      another visitor's task.
    - Creates a pending task and starts/ensures the bounded dispatcher.
    - Optional X-LLM-* headers bind in-memory credentials only.
    """
    try:
        repo_info = parse_repo_url(request.repo_url)
    except GitHubDownloadError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "INVALID_REPO_URL",
                "error_message": get_error_message("INVALID_REPO_URL"),
            },
        )

    submitter_key = submitter_key_for_create(x_submitter_key)
    task_id = str(uuid.uuid4())
    has_override = store_user_config(task_id, x_llm_api_key, x_llm_base_url, x_llm_model)

    created = False
    try:
        task, created = await admit_repo_task_async(
            repo_info.url,
            repo_info.owner,
            repo_info.repo,
            scanner_version=SCANNER_VERSION,
            submitter_key=submitter_key,
            task_id=task_id,
            allow_result_reuse=not has_override,
        )
    except QueueCapacityError:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error_code": QUEUE_FULL,
                "error_message": get_error_message(QUEUE_FULL),
            },
        )
    finally:
        if not created:
            pop_user_config(task_id)

    if not created:
        return CheckResponse(
            task_id=task.id,
            status=task.api_status,
            check_url=f"/api/check/{task.id}",
        )

    await trigger_queue_processing()

    return CheckResponse(
        task_id=task.id,
        status=task.status,
        check_url=f"/api/check/{task.id}",
    )


# --- Upload route ---
# Local uploads (archive / folder) go through the same queue, pipeline and
# result endpoints as GitHub submissions. Content is staged under
# settings.tmp_dir (tmpfs), never persisted, and removed after scanning.

def _upload_error_http_status(code: str) -> int:
    """Map an upload rejection code to an HTTP status."""
    if code in (UPLOAD_TOO_LARGE, EXTRACTION_LIMIT_EXCEEDED):
        return 413  # Request Entity Too Large (content too large)
    return status.HTTP_400_BAD_REQUEST


class _UploadRoute(APIRoute):
    """Use the project-wide file limit during multipart parsing."""

    def get_route_handler(self):
        handle = super().get_route_handler()

        async def handle_upload(request: Request) -> Response:
            try:
                # FastAPI reuses the parsed form and its declared field validation.
                async with request.form(max_files=settings.max_file_count):
                    return await handle(request)
            except StarletteHTTPException as error:
                if error.status_code == 400 and str(error.detail).startswith("Too many files."):
                    raise HTTPException(
                        status_code=413,
                        detail={
                            "error_code": UPLOAD_TOO_LARGE,
                            "error_message": get_error_message(UPLOAD_TOO_LARGE),
                        },
                    ) from error
                raise

        return handle_upload


upload_router = APIRouter(route_class=_UploadRoute)


@upload_router.post("/api/check/upload", response_model=CheckResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_upload_check(
    mode: str = Form(default="archive"),
    file: list[UploadFile] = File(...),
    x_llm_api_key: str | None = Header(default=None, alias="X-LLM-API-KEY"),
    x_llm_base_url: str | None = Header(default=None, alias="X-LLM-BASE-URL"),
    x_llm_model: str | None = Header(default=None, alias="X-LLM-MODEL"),
    x_submitter_key: SubmitterKeyHeader = None,
):
    """Create a new project check task from a local upload.

    Two modes (backend is authoritative):
    - ``archive``: a single .zip / .tar.gz / .tgz file, magic-sniffed and
      safely extracted.
    - ``folder``: multiple files whose filenames are relative paths
      (browser ``webkitRelativePath``); the tree is rebuilt on disk.

    Same queue capacity (5 pending) and limit set as URL submissions.
    Content is validated and staged BEFORE the task is created; a rejected
    upload never creates a task.

    Optional X-LLM-* headers work exactly as on POST /api/check.
    A valid X-Submitter-Key makes the task readable only by that browser;
    uploads always carry private source, so the key is recorded when given.
    """
    submitter_key = submitter_key_for_create(x_submitter_key)

    # Capacity is enforced atomically in admit_upload_task after staging.
    if not file:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": INVALID_UPLOAD,
                "error_message": get_error_message(INVALID_UPLOAD),
            },
        )

    # Stage into an isolated temp dir under tmpfs.
    dest_root = prepare_extract_dest(settings.tmp_dir)
    try:
        if mode == "archive":
            if len(file) != 1:
                raise UploadError(
                    INVALID_UPLOAD, "Archive mode accepts exactly one file"
                )
            await store_archive_upload(file[0], dest_root)
        elif mode == "folder":
            await store_folder_upload(file, dest_root)
        else:
            raise UploadError(INVALID_UPLOAD, f"Unknown upload mode: {mode!r}")
    except UploadError as e:
        cleanup_temp_dir(dest_root)
        raise HTTPException(
            status_code=_upload_error_http_status(e.code),
            detail={
                "error_code": e.code,
                "error_message": get_error_message(e.code),
            },
        )
    except Exception as e:
        cleanup_temp_dir(dest_root)
        logger.error("Unexpected upload failure: %s", type(e).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error_code": INTERNAL_ERROR,
                "error_message": get_error_message(INTERNAL_ERROR),
            },
        )

    # Publish the queue row after the input and per-task credentials are ready.
    task_id = str(uuid.uuid4())
    staged = upload_source_dir(task_id)
    ready = False
    try:
        dest_root.rename(staged)
        ready = True
        store_user_config(task_id, x_llm_api_key, x_llm_base_url, x_llm_model)
        task = await admit_upload_task_async(
            repo_url=f"{LOCAL_UPLOAD_PREFIX}{task_id}",
            owner="local",
            repo_name="上传项目",
            submitter_key=submitter_key,
            task_id=task_id,
        )
    except QueueCapacityError:
        pop_user_config(task_id)
        cleanup_temp_dir(staged)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error_code": QUEUE_FULL,
                "error_message": get_error_message(QUEUE_FULL),
            },
        )
    except Exception as e:
        pop_user_config(task_id)
        cleanup_temp_dir(staged if ready else dest_root)
        logger.error("Failed to create upload task: %s", type(e).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error_code": INTERNAL_ERROR,
                "error_message": get_error_message(INTERNAL_ERROR),
            },
        )

    await trigger_queue_processing()

    return CheckResponse(
        task_id=task.id,
        status=task.status,
        check_url=f"/api/check/{task.id}",
    )


router.include_router(upload_router)


class CancelResponse(BaseModel):
    task_id: str
    status: str
    cancelled: bool
    error_code: str | None = None


@router.post(
    "/api/check/{task_id}/cancel",
    response_model=CancelResponse,
    status_code=status.HTTP_200_OK,
)
async def cancel_check(task_id: str, x_submitter_key: SubmitterKeyHeader = None):
    """Cancel a queued or running task. Idempotent for terminal tasks.

    - queued/pending → cancelled (immediate)
    - running → cancel requested; worker stops between stages; terminal cancelled
    - completed/failed/dead/cancelled → returns current status (idempotent)
    - missing task → 404
    - task owned by another submitter key → 404 (same answer as missing)
    """
    try:
        uuid.UUID(task_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error_code": "INVALID_TASK_ID",
                "error_message": "任务ID格式无效。",
            },
        )

    task = await get_task_async(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "error_message": "任务不存在。",
            },
        )
    ensure_task_access(task, x_submitter_key)

    resulting = await request_cancel_async(task_id)
    if resulting == STATUS_RUNNING:
        signal_task_cancelled(task_id)
    final = await get_task_async(task_id)
    if resulting == STATUS_CANCELLED:
        await cleanup_terminal_task_resources(
            task_id, is_upload=task.repo_url.startswith(LOCAL_UPLOAD_PREFIX)
        )
    final_status = final.api_status if final else resulting
    cancelled = bool(
        final and final.status == "cancelled"
    ) or resulting == "cancelled"
    # Terminal non-cancel outcomes remain idempotent no-ops.
    if final and final.status in (STATUS_COMPLETED, STATUS_FAILED):
        cancelled = False

    return CancelResponse(
        task_id=task_id,
        status=final_status if final else resulting,
        cancelled=cancelled,
        error_code=(
            "TASK_CANCELLED"
            if cancelled
            else (final.error_code if final else None)
        ),
    )


@router.get("/api/check/{task_id}", response_model=TaskStatusResponse)
async def get_check_status(
    task_id: str, x_submitter_key: SubmitterKeyHeader = None
):
    """Get the status of a check task.

    - Invalid UUID format returns 422.
    - Non-existent task returns 404.
    - Task owned by another submitter key returns the same 404.
    - Completed tasks include scan_summary and report_url.
    - Does NOT inline full findings (use /result endpoint).
    """
    # Validate UUID format
    try:
        uuid.UUID(task_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error_code": "INVALID_TASK_ID",
                "error_message": "任务ID格式无效。",
            },
        )

    # Get task from database
    task = await get_task_async(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "error_message": "任务不存在。",
            },
        )
    ensure_task_access(task, x_submitter_key)

    response_data = await task.to_response_async()
    return TaskStatusResponse(**response_data)


@router.get("/api/check/{task_id}/result")
async def get_check_result(task_id: str, x_submitter_key: SubmitterKeyHeader = None):
    """Get the full persisted scan result for a completed task.

    Strict state-ordered branching:
    1. task not found → 404
    2. pending/running → 409 SCAN_RESULT_NOT_READY (does NOT read scan_results)
    3. failed → fixed safe empty response (does NOT read scan_results,
       even if a residual record exists from a partial pipeline)
    4. completed → get_scan_result_async()
       - result exists → 200 full result
       - result missing → 500 SCAN_RESULT_MISSING
    5. unknown status → 500 INTERNAL_ERROR (never returns success empty)

    The failed check MUST come before any scan_results read. This
    prevents leaking residual findings from a partial pipeline where
    save_scan_result succeeded but mark_completed threw an exception.

    Never re-scans from temp directory.
    Never returns raw exceptions or absolute paths.
    """
    # Validate UUID format
    try:
        uuid.UUID(task_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error_code": "INVALID_TASK_ID",
                "error_message": "任务ID格式无效。",
            },
        )

    # Get task from database
    task = await get_task_async(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "error_message": "任务不存在。",
            },
        )
    ensure_task_access(task, x_submitter_key)

    # --- Case 2: pending/running → 409 (does NOT read scan_results) ---
    if task.status in (STATUS_PENDING, STATUS_RUNNING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": SCAN_RESULT_NOT_READY,
                "error_message": get_error_message(SCAN_RESULT_NOT_READY),
            },
        )

    # --- Case 3: failed → fixed safe empty (does NOT read scan_results) ---
    # Even if scan_results has a residual record (e.g. save_scan_result
    # succeeded but mark_completed threw), must NOT return it.
    if task.status == STATUS_FAILED:
        return _SAFE_EMPTY_RESULT

    # --- Case 4: completed → read persisted result ---
    if task.status == STATUS_COMPLETED:
        result = await get_scan_result_async(task_id)
        if result is not None:
            return result
        # Result missing — legacy task or data integrity issue.
        # Must NOT return a success empty report.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error_code": SCAN_RESULT_MISSING,
                "error_message": get_error_message(SCAN_RESULT_MISSING),
            },
        )

    # --- Case 5: unknown status → internal error ---
    # Must NOT return a success empty report.
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail={
            "error_code": INTERNAL_ERROR,
            "error_message": get_error_message(INTERNAL_ERROR),
        },
    )


# --- LLM analysis safe empty response for failed/pending tasks ---

_SAFE_EMPTY_LLM_ANALYSIS: dict = {
    "schema_version": 1,
    "scope": "non_blocking_findings",
    "total_analyzed": 0,
    "total_llm": 0,
    "total_fallback": 0,
    "source": "none",
    "items": [],
}


@router.get("/api/check/{task_id}/llm-analysis")
async def get_llm_analysis_result(
    task_id: str, x_submitter_key: SubmitterKeyHeader = None
):
    """Get the full persisted LLM analysis for a completed task.

    State-ordered branching:
    1. task not found → 404
    2. pending/running → 409 LLM_ANALYSIS_NOT_READY
    3. failed → fixed safe empty response (200)
    4. completed → get_llm_analysis_async()
       - analysis exists → 200 full analysis
       - analysis MISSING → 200 safe empty (LLM analysis is non-blocking)
    5. unknown status → 500 INTERNAL_ERROR

    LLM analysis is NON-BLOCKING — a task can complete without it.
    Unlike scan_result and assessment, a missing LLM analysis does NOT
    return an error; it returns a safe empty response.
    """
    # Validate UUID format
    try:
        uuid.UUID(task_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error_code": "INVALID_TASK_ID",
                "error_message": "任务ID格式无效。",
            },
        )

    # Get task from database
    task = await get_task_async(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "error_message": "任务不存在。",
            },
        )
    ensure_task_access(task, x_submitter_key)

    # --- Case 2: pending/running → 409 ---
    if task.status in (STATUS_PENDING, STATUS_RUNNING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": LLM_ANALYSIS_NOT_READY,
                "error_message": get_error_message(LLM_ANALYSIS_NOT_READY),
            },
        )

    # --- Case 3: failed → fixed safe empty ---
    if task.status == STATUS_FAILED:
        return _SAFE_EMPTY_LLM_ANALYSIS

    # --- Case 4: completed → read analysis ---
    if task.status == STATUS_COMPLETED:
        analysis = await get_llm_analysis_async(task_id)
        if analysis is not None:
            return analysis
        # Analysis missing — non-blocking, return safe empty.
        return _SAFE_EMPTY_LLM_ANALYSIS

    # --- Case 5: unknown status → internal error ---
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail={
            "error_code": INTERNAL_ERROR,
            "error_message": get_error_message(INTERNAL_ERROR),
        },
    )


@router.get("/api/check/{task_id}/quality-report")
async def get_quality_report_result(
    task_id: str, x_submitter_key: SubmitterKeyHeader = None
):
    """Get the persisted default-on quality report for a completed task.

    State-ordered branching:
    1. invalid UUID → 422
    2. task not found / owned by another submitter key → 404
       (byte-identical bodies, so a wrong key never confirms existence)
    3. pending/running → 409 QUALITY_REPORT_NOT_READY
    4. failed/cancelled → 409 QUALITY_REPORT_NOT_AVAILABLE
       (a residual row from a partial pipeline is never returned)
    5. completed → get_quality_report_async()
       - report exists → 200 report
       - report missing (legacy task) → 409 QUALITY_REPORT_NOT_AVAILABLE
    6. unreadable/corrupted report → 500 QUALITY_REPORT_INTERNAL_ERROR
    7. unknown status → 500 QUALITY_REPORT_INTERNAL_ERROR

    The quality report is non-scoring: its conclusions never feed the
    security score or verdict. Missing reports are an explicit 409, never
    an empty success payload.
    """
    try:
        uuid.UUID(task_id)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error_code": "INVALID_TASK_ID",
                "error_message": "任务ID格式无效。",
            },
        )

    task = await get_task_async(task_id)
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "error_message": "任务不存在。",
            },
        )
    ensure_task_access(task, x_submitter_key)

    if task.status in (STATUS_PENDING, STATUS_RUNNING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": QUALITY_REPORT_NOT_READY,
                "error_message": get_error_message(QUALITY_REPORT_NOT_READY),
            },
        )

    if task.status in (STATUS_FAILED, STATUS_CANCELLED, STATUS_DEAD):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": QUALITY_REPORT_NOT_AVAILABLE,
                "error_message": get_error_message(QUALITY_REPORT_NOT_AVAILABLE),
            },
        )

    if task.status == STATUS_COMPLETED:
        try:
            report = await get_quality_report_async(task_id)
        except QualityReportInternalError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "error_code": QUALITY_REPORT_INTERNAL_ERROR,
                    "error_message": get_error_message(
                        QUALITY_REPORT_INTERNAL_ERROR
                    ),
                },
            )
        if report is not None:
            return report
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": QUALITY_REPORT_NOT_AVAILABLE,
                "error_message": get_error_message(QUALITY_REPORT_NOT_AVAILABLE),
            },
        )

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail={
            "error_code": QUALITY_REPORT_INTERNAL_ERROR,
            "error_message": get_error_message(QUALITY_REPORT_INTERNAL_ERROR),
        },
    )
