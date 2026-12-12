"""Lifecycle shared by embedded and independently deployed workers."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from app.core.config import settings
from app.services import background_runner
from app.services.cleanup_service import cleanup_expired_tasks_async, cleanup_stale_temp_files_async
from app.services.task_manager import recover_expired_tasks_async

logger = logging.getLogger(__name__)


@asynccontextmanager
async def task_execution() -> AsyncIterator[None]:
    """Recover expired leases and run the dispatcher for this process."""
    try:
        recovery = await recover_expired_tasks_async()
        if recovery.get("requeued") or recovery.get("dead"):
            logger.info("Recovered leases: requeued=%d dead=%d", recovery["requeued"], recovery["dead"])
    except Exception as error:
        logger.warning("Startup lease recovery failed: %s", type(error).__name__)

    try:
        await cleanup_stale_temp_files_async()
        await cleanup_expired_tasks_async()
    except Exception as error:
        logger.warning("Startup task maintenance failed: %s", type(error).__name__)

    if settings.task_service_role == "worker" or settings.app_env != "test":
        await background_runner.start_dispatcher()
    try:
        yield
    finally:
        await background_runner.stop_dispatcher()
