"""FastAPI application entry point.

PostgreSQL-backed production entry:
- Startup: initialize PostgreSQL and optionally run the embedded worker
- Shutdown: stop embedded execution and dispose the API connection pool
- /metrics: Prometheus text (no high-cardinality labels)
- /api/ready: PostgreSQL readiness only; LLM outage is not fatal
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from asyncpg.exceptions import PostgresError  # type: ignore[import-untyped]
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.assessment import router as assessment_router
from app.api.check import router as check_router
from app.api.repair import router as repair_router
from app.core.config import Settings, settings
from app.core.error_codes import DATABASE_UNAVAILABLE, get_error_message
from app.core.rate_limit import (
    SubmissionRateLimitMiddleware,
    build_submission_limiter,
)
from app.core.security_headers import SecurityHeadersMiddleware
from app.core.task_handoff import prepare_task_handoff
from app.db.database import init_db_async
from app.db.session import check_database_ready, dispose_engine, is_database_unavailable
from app.services import metrics as metrics_mod
from app.services.llm_user_config import clear_user_configs
from app.services.task_runtime import task_execution

logger = logging.getLogger(__name__)
APP_VERSION = "0.2.0"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Open API persistence and use an embedded worker only in combined mode."""
    role = settings.task_service_role
    if role == "worker":
        raise RuntimeError("worker role must start app.worker:app")
    try:
        await init_db_async()
        prepare_task_handoff()
        if role == "combined":
            async with task_execution():
                yield
        else:
            yield
    finally:
        clear_user_configs()
        await dispose_engine()


async def _readiness(app_settings: Settings) -> JSONResponse:
    """Readiness: PostgreSQL must be available. LLM outage is not fatal."""
    db_ok = False
    llm_configured = bool(
        app_settings.llm_enabled
        and app_settings.llm_api_key
        and app_settings.llm_base_url
    )
    llm_status = "configured" if llm_configured else "not_configured"
    if app_settings.task_service_role == "api":
        llm_status = "worker_managed"
    try:
        # Async engine check on the request event loop.
        await check_database_ready()
        db_ok = True
    except Exception:
        logger.error("Database readiness check failed")

    deps = {
        "database": "ok" if db_ok else "unavailable",
        "llm": llm_status,
    }
    if not db_ok:
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "dependencies": deps},
        )
    return JSONResponse(content={"status": "ready", "dependencies": deps})


async def _database_error(_: Request, error: Exception) -> JSONResponse:
    if not is_database_unavailable(error):
        raise error
    logger.warning("Database temporarily unavailable: %s", type(error).__name__)
    return JSONResponse(
        status_code=503,
        headers={"Retry-After": "2"},
        content={"detail": {
            "error_code": DATABASE_UNAVAILABLE,
            "error_message": get_error_message(DATABASE_UNAVAILABLE),
        }},
    )


def create_app(app_settings: Settings = settings) -> FastAPI:
    """Build the application with explicit environment-dependent controls."""
    production = app_settings.app_env == "production"
    api = FastAPI(
        title="VibeCheck",
        description=(
            "项目上线体检工具 — 安全扫描 + 可靠后台任务 "
            "(PostgreSQL-backed durable bounded task execution)"
        ),
        version=APP_VERSION,
        docs_url=None if production else "/docs",
        redoc_url=None if production else "/redoc",
        openapi_url=None if production else "/openapi.json",
        lifespan=lifespan,
        exception_handlers={
            DBAPIError: _database_error, PoolTimeout: _database_error,
            PostgresError: _database_error, OSError: _database_error,
        },
    )

    limiter = (
        build_submission_limiter(app_settings)
        if app_settings.rate_limit_enabled and app_settings.app_env != "test"
        else None
    )
    api.state.rate_limiter = limiter
    api.state.rate_limit_enabled = limiter is not None

    # Added first so it stays inside CORS: a 429 must still carry the
    # cross-origin headers the browser needs before it can read the body.
    api.add_middleware(SubmissionRateLimitMiddleware)
    api.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.cors_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "Accept",
            "X-LLM-API-KEY",
            "X-LLM-BASE-URL",
            "X-LLM-MODEL",
            # Task ownership key; without it browsers cannot send the header.
            "X-Submitter-Key",
        ],
    )
    api.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=app_settings.trusted_hosts,
    )
    api.add_middleware(
        SecurityHeadersMiddleware,
        production=production,
    )

    api.include_router(check_router)
    api.include_router(assessment_router)
    api.include_router(repair_router)

    @api.get("/api/health", include_in_schema=False)
    async def health_check() -> dict[str, str]:
        """Liveness check with no external or persistence dependency."""
        return {"status": "ok", "version": APP_VERSION}

    @api.get("/api/ready", include_in_schema=False)
    async def readiness_check() -> JSONResponse:
        return await _readiness(app_settings)

    @api.get("/metrics", include_in_schema=False)
    async def prometheus_metrics() -> PlainTextResponse:
        """Prometheus metrics. Labels never include repo/task/paths/secrets."""
        try:
            from app.services.llm_user_config import count_user_configs
            from app.services.task_manager import (
                get_pending_count_async,
                get_running_count_async,
            )
            metrics_mod.set_gauge(
                "vibecheck_queue_depth", float(await get_pending_count_async())
            )
            metrics_mod.set_gauge(
                "vibecheck_active_tasks", float(await get_running_count_async())
            )
            metrics_mod.set_gauge(
                "vibecheck_llm_keys_in_memory", float(count_user_configs())
            )
        except Exception:
            pass
        return PlainTextResponse(
            metrics_mod.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    return api


app = create_app()
