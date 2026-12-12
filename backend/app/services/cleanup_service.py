"""Cleanup service — residual temp file cleanup and expired report removal.

P2-3 Robustness:

1. Startup and periodic cleanup remove stale temp files left by crashed processes.

2. Expired report cleanup: deletes tasks (and all related rows) older
   than report_ttl_hours. Runs on startup and during dispatcher maintenance.

Security:
- Never follows symlinks during temp cleanup.
- Only deletes files/dirs under local scratch or the shared handoff.
- Expired task cleanup deletes rows from all tables atomically.
- Errors are logged but never raised to the caller.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
import shutil
import time
from collections.abc import Collection
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, select

from app.core.config import settings
from app.core.task_handoff import upload_root
from app.db.models import (
    AssessmentResultRow,
    LlmAnalysisResultRow,
    QualityCheckResultRow,
    RepairResultRow,
    ScanResultRow,
    TaskInputRow,
    TaskRow,
)
from app.db.repositories.tasks import STATUS_PENDING, STATUS_RUNNING, TERMINAL_STATUSES
from app.db.session import get_session_factory
from app.services.llm_user_config import prune_shared_credentials
from app.services.upload_service import LOCAL_UPLOAD_PREFIX

logger = logging.getLogger(__name__)
TEMP_ARTIFACT_PREFIXES = ("task-", "upload-", "download-", "extract-")

# Counter for periodic cleanup trigger.
_task_creation_counter: int = 0


def cleanup_residual_temp_files(protected_upload_ids: Collection[str] = ()) -> int:
    """Remove stale files from local scratch and shared upload staging."""
    roots = dict.fromkeys((Path(settings.tmp_dir), upload_root()))
    removed = sum(_cleanup_temp_root(root, protected_upload_ids) for root in roots)
    prune_shared_credentials()
    return removed


def _cleanup_temp_root(tmp_root: Path, protected_upload_ids: Collection[str]) -> int:
    """Remove stale temp files and directories from the selected root.

    Called on startup to clean up after process crashes. Removes:
    - Download files (download-*.tar.gz)
    - Extraction directories (task-*/)

    Only entries untouched for temp_file_ttl_seconds are removed. Submitted
    uploads are protected by their task state while workers share the root.

    Returns the number of items removed.
    """
    if not tmp_root.exists():
        return 0

    # Resolve the root to prevent symlink escapes.
    try:
        root_resolved = tmp_root.resolve()
    except (OSError, RuntimeError):
        logger.warning("Could not resolve tmp_dir: %s", settings.tmp_dir)
        return 0

    cutoff = time.time() - settings.temp_file_ttl_seconds
    removed = 0
    skipped = 0
    for entry in root_resolved.iterdir():
        if not entry.name.startswith(TEMP_ARTIFACT_PREFIXES):
            continue
        if entry.name.startswith("upload-") and entry.name[7:] in protected_upload_ids:
            skipped += 1
            continue
        try:
            entry_resolved = entry.resolve()
            # Ensure entry is within root.
            entry_resolved.relative_to(root_resolved)
        except (ValueError, OSError, RuntimeError):
            # Skip entries that escape the root or can't be resolved.
            logger.warning("Skipping temp entry outside root: %s", entry.name)
            continue

        # Skip symlinks — never follow them.
        if entry.is_symlink():
            logger.warning("Skipping symlink in tmp_dir: %s", entry.name)
            continue

        try:
            if entry.stat().st_mtime > cutoff:
                skipped += 1
                continue
        except OSError:
            # Unstatable entry — leave it alone rather than delete live data.
            skipped += 1
            continue

        try:
            if entry.is_dir():
                shutil.rmtree(entry, onerror=_onerror_log)
                removed += 1
            elif entry.is_file():
                entry.unlink()
                removed += 1
        except Exception:
            logger.warning("Failed to remove stale temp entry: %s", entry.name)

    if removed > 0:
        logger.info("Temp cleanup: removed %d stale temp item(s)", removed)
    if skipped > 0:
        logger.info("Temp cleanup: kept %d in-use temp item(s)", skipped)
    return removed


def _onerror_log(func, path, exc_info):
    """shutil.rmtree onerror callback — handle read-only files."""
    try:
        os.chmod(path, 0o700)
        func(path)
    except Exception:
        # If we still can't delete it, log and move on.
        logger.warning("Could not remove read-only temp file: %s", path)


async def cleanup_stale_temp_files_async() -> int:
    """Expire credentials and release old scratch files after checking tasks."""
    async with get_session_factory()() as session:
        active_upload_ids = await session.scalars(
            select(TaskRow.id).where(
                TaskRow.status.in_((STATUS_PENDING, STATUS_RUNNING)),
                TaskRow.repo_url.startswith(LOCAL_UPLOAD_PREFIX),
            )
        )
        protected = frozenset(active_upload_ids)
        await session.execute(delete(TaskInputRow).where(TaskInputRow.expires_at <= datetime.now(timezone.utc)))
        await session.commit()
    return await asyncio.to_thread(cleanup_residual_temp_files, protected)


async def cleanup_expired_tasks_async() -> int:
    """Delete expired terminal tasks and their reports in bounded batches."""
    if settings.report_ttl_hours <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.report_ttl_hours)
    batch_size = 500
    removed = 0
    async with get_session_factory()() as session:
        while True:
            batch = await session.scalars(
                select(TaskRow.id)
                .where(TaskRow.status.in_(TERMINAL_STATUSES), TaskRow.completed_at < cutoff)
                .order_by(TaskRow.completed_at, TaskRow.id)
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
            ids = list(batch)
            if not ids:
                return removed
            for model in (
                LlmAnalysisResultRow,
                QualityCheckResultRow,
                RepairResultRow,
                AssessmentResultRow,
                ScanResultRow,
            ):
                await session.execute(delete(model).where(model.task_id.in_(ids)))
            await session.execute(delete(TaskRow).where(TaskRow.id.in_(ids)))
            await session.commit()
            removed += len(ids)
            if len(ids) < batch_size:
                return removed


def cleanup_expired_tasks() -> int:
    """Sync facade for legacy script and test callers."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(cleanup_expired_tasks_async())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, cleanup_expired_tasks_async()).result()




def maybe_trigger_cleanup() -> None:
    """Check if periodic cleanup should run based on task creation count.

    Called after each new task creation. Runs cleanup_expired_tasks()
    when the counter reaches cleanup_interval_tasks.
    """
    global _task_creation_counter

    if settings.cleanup_interval_tasks <= 0:
        return

    _task_creation_counter += 1
    if _task_creation_counter >= settings.cleanup_interval_tasks:
        _task_creation_counter = 0
        try:
            cleanup_expired_tasks()
        except Exception:
            logger.warning("Periodic cleanup failed — non-blocking")


def reset_cleanup_counter() -> None:
    """Reset the cleanup counter — for testing only."""
    global _task_creation_counter
    _task_creation_counter = 0
