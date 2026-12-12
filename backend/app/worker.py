"""Worker service entry point with internal health and metrics endpoints."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse

from app.core.config import settings
from app.core.task_handoff import prepare_task_handoff
from app.db.database import init_db_async
from app.db.session import check_database_ready, dispose_engine
from app.services import metrics
from app.services.background_runner import dispatcher_running
from app.services.task_manager import has_incompatible_task_inputs_async
from app.services.task_runtime import task_execution


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if settings.task_service_role != "worker":
        raise RuntimeError("worker entry point requires TASK_SERVICE_ROLE=worker")
    try:
        await init_db_async()
        prepare_task_handoff()
        async with task_execution():
            yield
    finally:
        await dispose_engine()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/health")
async def health() -> JSONResponse:
    active = dispatcher_running()
    return JSONResponse({"status": "ok" if active else "unavailable"}, status_code=200 if active else 503)


@app.get("/ready")
async def ready() -> JSONResponse:
    if not dispatcher_running():
        return JSONResponse({"status": "not_ready"}, status_code=503)
    try:
        await check_database_ready()
        if await has_incompatible_task_inputs_async():
            return JSONResponse({"status": "not_ready", "task_handoff": "key_mismatch"}, status_code=503)
    except Exception:
        return JSONResponse({"status": "not_ready"}, status_code=503)
    return JSONResponse({"status": "ready"})


@app.get("/metrics")
async def worker_metrics() -> PlainTextResponse:
    return PlainTextResponse(metrics.render_prometheus(), media_type="text/plain; version=0.0.4; charset=utf-8")
