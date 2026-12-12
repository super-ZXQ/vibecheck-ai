"""Production-like task execution tests: concurrency, cancel, BYOK, metrics.

No real network. No real API keys. Synthetic fixtures only.
"""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.github import DownloadResult, parse_repo_url
from app.core.safe_extract import ExtractionResult
from app.db import database
from app.services import background_runner, metrics, task_manager
from app.services.llm_user_config import (
    clear_user_configs,
    count_user_configs,
    get_user_config,
    pop_user_config,
    store_user_config,
)
from app.services.task_errors import (
    category_for_error_code,
    compute_backoff_seconds,
    decide_retry,
    is_retryable,
)
from app.services.task_manager import utc_now
from tests.conftest import make_normal_tarball, save_empty_scan_for_task


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "app.core.config.settings.database_url",
        __import__("os").environ.get(
            "TEST_DATABASE_URL",
            "postgresql+asyncpg://vibecheck:vibecheck@127.0.0.1:5432/vibecheck_test",
        ),
    )
    monkeypatch.setattr(
        "app.core.config.settings.tmp_dir", str(tmp_path / "tmp")
    )
    (tmp_path / "tmp").mkdir(parents=True, exist_ok=True)
    database._initialized = False
    database.init_db()
    yield tmp_path
    database._initialized = False


def _mock_download(tmp_path, repo_url="https://github.com/testuser/testrepo"):
    temp_file = Path(tmp_path) / f"dl-{time.time_ns()}.tar.gz"
    temp_file.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 20)
    return DownloadResult(
        temp_file=temp_file,
        repo_info=parse_repo_url(repo_url),
        file_size=40,
        commit_sha="b" * 40,
    )


def _mock_extract(tmp_path):
    dest = Path(settings.tmp_dir) / f"extract-{time.time_ns()}"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "README.md").write_text("# t\n")
    return ExtractionResult(
        dest_dir=str(dest),
        file_count=1,
        total_size=10,
        top_level_dir=dest.name,
    )


class TestAtomicClaim:
    def test_concurrent_claims_unique(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "max_task_attempts", 3)
        monkeypatch.setattr(settings, "max_running_tasks", 20)
        for i in range(20):
            task_manager.create_task(
                f"https://github.com/u/r{i}", "u", f"r{i}"
            )
        claimed: list[str] = []
        lock = threading.Lock()

        def worker(wid: str):
            for _ in range(10):
                rec = task_manager.claim_next_pending(wid)
                if rec is not None:
                    with lock:
                        claimed.append(rec.id)

        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(worker, f"w{i}") for i in range(8)]
            for f in futs:
                f.result()

        assert len(claimed) == len(set(claimed))
        assert len(claimed) == 20

    def test_begin_immediate_prevents_double_claim_same_row(self, test_db):
        t = task_manager.create_task("https://github.com/u/one", "u", "one")
        a = task_manager.claim_next_pending("wa")
        b = task_manager.claim_next_pending("wb")
        assert a is not None and a.id == t.id
        assert b is None


class TestBoundedConcurrency:
    @pytest.mark.asyncio
    async def test_dispatcher_respects_max_running(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "app_env", "development")
        monkeypatch.setattr(settings, "max_running_tasks", 2)
        monkeypatch.setattr(settings, "max_task_attempts", 1)
        monkeypatch.setattr(settings, "dispatcher_poll_seconds", 0.02)
        monkeypatch.setattr(settings, "shutdown_grace_seconds", 0.5)

        current = 0
        max_seen = 0
        lock = asyncio.Lock()

        async def slow_download(repo_url):
            nonlocal current, max_seen
            async with lock:
                current += 1
                max_seen = max(max_seen, current)
            await asyncio.sleep(0.12)
            async with lock:
                current -= 1
            return _mock_download(tmp_path, repo_url)

        def mock_extract(tarball_bytes, tmp_root=None, **_kwargs):
            return _mock_extract(tmp_path)

        tasks = [
            task_manager.create_task(f"https://github.com/u/c{i}", "u", f"c{i}")
            for i in range(6)
        ]

        async def current_statuses() -> list[str]:
            # Async reads on this loop: the sync facade would start a thread,
            # a fresh event loop and an unpooled engine per status check, which
            # leaks connections under the polling loop on a slow CI box.
            records = await asyncio.gather(
                *(task_manager.get_task_async(t.id) for t in tasks)
            )
            return [
                record.status if record is not None else "missing"
                for record in records
            ]

        with patch(
            "app.services.background_runner.download_tarball",
            side_effect=slow_download,
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ):
            await background_runner.start_dispatcher()
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                statuses = await current_statuses()
                if all(s in ("completed", "failed", "dead") for s in statuses):
                    break
                await asyncio.sleep(0.05)
            # Drain any remaining pending work before asserting terminal states.
            try:
                await background_runner.drain_pending_tasks()
            except Exception:
                pass
            await background_runner.stop_dispatcher(1.0)

        assert max_seen <= 2
        assert max_seen >= 1
        finals = await current_statuses()
        assert all(s == "completed" for s in finals), finals


class TestCancelAPI:
    def test_cancel_endpoint_pending_idempotent(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        task = task_manager.create_task("https://github.com/u/r", "u", "r")
        from app.main import app
        with TestClient(app) as client:
            r1 = client.post(f"/api/check/{task.id}/cancel")
            assert r1.status_code == 200
            body1 = r1.json()
            assert body1["cancelled"] is True
            assert body1["status"] == "failed"  # API maps cancelled → failed
            assert body1["error_code"] == "TASK_CANCELLED"

            r2 = client.post(f"/api/check/{task.id}/cancel")
            assert r2.status_code == 200
            assert r2.json()["status"] == "failed"

            # Status polling agrees
            st = client.get(f"/api/check/{task.id}").json()
            assert st["status"] == "failed"
            assert st["error_code"] == "TASK_CANCELLED"

    def test_cancel_completed_noop(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        task = task_manager.create_task("https://github.com/u/r2", "u", "r2")
        task_manager.claim_next_pending("w")
        task_manager.mark_completed(task.id, 1, 1, "r")
        from app.main import app
        with TestClient(app) as client:
            resp = client.post(f"/api/check/{task.id}/cancel")
            assert resp.status_code == 200
            assert resp.json()["cancelled"] is False
            assert resp.json()["status"] == "completed"

    @pytest.mark.asyncio
    async def test_cancellation_between_download_and_extract_releases_slot(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "max_running_tasks", 1)
        repo = "https://github.com/u/cancel-after-download"
        task, _ = await task_manager.admit_repo_task_async(repo, "u", "cancel-after-download")
        claimed = await task_manager.claim_next_pending_async("cancelled-at-boundary")
        assert claimed is not None and claimed.id == task.id
        waiting, _ = await task_manager.admit_repo_task_async("https://github.com/u/queued", "u", "queued")
        download = _mock_download(tmp_path, repo)
        mark_running = background_runner.mark_running_async

        async def cancel_at_boundary(task_id, stage, progress, *, worker_id):
            if stage == task_manager.STAGE_EXTRACTING:
                assert await task_manager.request_cancel_async(task_id) == "running"
            return await mark_running(task_id, stage, progress, worker_id=worker_id)

        with patch.object(background_runner, "download_tarball", return_value=download), patch.object(
            background_runner, "mark_running_async", side_effect=cancel_at_boundary,
        ), patch.object(background_runner, "safe_extract_to_temp") as extract:
            await background_runner._process_task(task.id, claimed.worker_id)
        extract.assert_not_called()
        cancelled = await task_manager.get_task_async(task.id)
        assert cancelled.status == "cancelled"
        assert not download.temp_file.exists()
        next_task = await task_manager.claim_next_pending_async("next-available-worker")
        assert next_task is not None and next_task.id == waiting.id

    @pytest.mark.asyncio
    async def test_cancel_running_cleans_and_terminal(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "app_env", "test")
        monkeypatch.setattr(settings, "max_task_attempts", 1)
        started = asyncio.Event()

        async def slow_download(repo_url):
            started.set()
            await asyncio.sleep(0.4)
            return _mock_download(tmp_path, repo_url)

        task = task_manager.create_task("https://github.com/u/run", "u", "run")
        task_manager.claim_next_pending("w-cancel")

        async def runner():
            await background_runner._process_task(task.id)

        with patch(
            "app.services.background_runner.download_tarball",
            side_effect=slow_download,
        ):
            worker = asyncio.create_task(runner())
            await asyncio.wait_for(started.wait(), timeout=2)
            task_manager.request_cancel(task.id)
            await background_runner.cancel_task_locally(task.id)
            await asyncio.wait_for(worker, timeout=3)

        rec = task_manager.get_task(task.id)
        assert rec.status == "cancelled"
        assert rec.error_code == "TASK_CANCELLED"
        assert rec.api_status == "failed"


class TestErrorClassification:
    @pytest.mark.asyncio
    async def test_download_total_deadline_expires_even_while_streaming(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "download_timeout", 0.06)
        task = task_manager.create_task("https://github.com/u/slow-download", "u", "slow-download")
        claim = await task_manager.claim_next_pending_async("download-timeout-worker")
        assert claim is not None and claim.id == task.id
        closed = asyncio.Event()

        async def slow_stream(_repo):
            try:
                while True:
                    await asyncio.sleep(0.01)
            finally:
                closed.set()

        with patch.object(background_runner, "download_tarball", side_effect=slow_stream):
            await asyncio.wait_for(background_runner._process_task(task.id, claim.worker_id), timeout=2)
        assert closed.is_set()
        stored = await task_manager.get_task_async(task.id)
        assert stored.status == "failed" and stored.error_code == "DOWNLOAD_TIMEOUT"

    def test_retryable_categories(self):
        assert is_retryable("GITHUB_RATE_LIMITED")
        assert is_retryable("DOWNLOAD_TIMEOUT")
        assert is_retryable("LLM_TIMEOUT")
        assert is_retryable("INTERNAL_TRANSIENT")
        assert not is_retryable("INVALID_REPOSITORY")
        assert not is_retryable("INVALID_ARCHIVE")
        assert not is_retryable("DOWNLOAD_TOO_LARGE")
        assert not is_retryable("EXTRACTION_LIMIT_EXCEEDED")

    def test_category_mapping(self):
        assert category_for_error_code("GITHUB_RATE_LIMITED") == "GITHUB_RATE_LIMITED"
        assert category_for_error_code("UNSAFE_ARCHIVE") == "INVALID_ARCHIVE"
        assert category_for_error_code("REPOSITORY_NOT_FOUND") == "INVALID_REPOSITORY"
        assert category_for_error_code("DOWNLOAD_TOO_LARGE") == "DOWNLOAD_TOO_LARGE"

    def test_backoff_bounded(self):
        for attempt in range(1, 20):
            d = compute_backoff_seconds(attempt, jitter=False)
            assert 0 <= d <= settings.retry_max_seconds

    def test_decide_retry_permanent(self):
        d = decide_retry(error_code="UNSAFE_ARCHIVE", attempt_count=1)
        assert d.should_retry is False

    def test_decide_retry_exhausted(self, monkeypatch):
        monkeypatch.setattr(settings, "max_task_attempts", 2)
        d = decide_retry(error_code="GITHUB_RATE_LIMITED", attempt_count=2)
        assert d.should_retry is False
        d2 = decide_retry(error_code="GITHUB_RATE_LIMITED", attempt_count=1)
        assert d2.should_retry is True
        assert d2.next_attempt_at is not None

    @pytest.mark.asyncio
    async def test_github_rate_limit_maps_and_fails_when_exhausted(
        self, test_db, monkeypatch
    ):
        monkeypatch.setattr(settings, "max_task_attempts", 1)
        from app.core.github import GitHubDownloadError
        task = task_manager.create_task("https://github.com/u/rl", "u", "rl")
        with patch(
            "app.services.background_runner.download_tarball",
            side_effect=GitHubDownloadError("rate limit", code="GITHUB_RATE_LIMITED"),
        ):
            await background_runner._process_task(task.id)
        rec = task_manager.get_task(task.id)
        assert rec.status == "failed"
        assert rec.error_code == "GITHUB_RATE_LIMITED"
        assert rec.failure_category == "GITHUB_RATE_LIMITED"

    @pytest.mark.asyncio
    async def test_permanent_unsafe_archive_not_retried(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "max_task_attempts", 3)
        from app.core.safe_extract import ExtractionError
        task = task_manager.create_task("https://github.com/u/bad", "u", "bad")

        def boom(*a, **k):
            raise ExtractionError("Rejected symlink")

        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(Path(test_db).parent),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=boom,
        ):
            await background_runner._process_task(task.id)
        rec = task_manager.get_task(task.id)
        assert rec.status == "failed"
        assert rec.failure_category == "INVALID_ARCHIVE"
        assert rec.next_attempt_at is None


class TestDeduplication:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("legacy_copy", [False, True])
    async def test_reused_report_endpoints_return_destination_snapshots(self, test_db, tmp_path, legacy_copy):
        from app.db.models import AssessmentResultRow, RepairResultRow, ScanResultRow
        from app.db.session import get_session_factory
        from app.main import app

        repo = "https://github.com/u/versioned-results"
        source_key, dest_key = "source-visitor-key", "destination-visitor-key"

        def download_fixture(repo_url):
            payload = make_normal_tarball()
            archive = tmp_path / "download-versioned-results.tar.gz"
            archive.write_bytes(payload)
            return DownloadResult(
                temp_file=archive,
                repo_info=parse_repo_url(repo_url),
                file_size=len(payload),
                commit_sha="b" * 40,
            )

        with patch.object(
            background_runner, "download_tarball", side_effect=download_fixture,
        ), patch.object(
            background_runner, "_extract_archive", wraps=background_runner._extract_archive,
        ) as extract:
            source, _ = await task_manager.admit_repo_task_async(repo, "u", "versioned-results", submitter_key=source_key)
            source_claim = await task_manager.claim_next_pending_async("report-author")
            assert source_claim is not None and source_claim.id == source.id
            await background_runner._process_task(source.id, source_claim.worker_id)

            dest, _ = await task_manager.admit_repo_task_async(repo, "u", "versioned-results", submitter_key=dest_key)
            dest_claim = await task_manager.claim_next_pending_async("report-reuser")
            assert dest_claim is not None and dest_claim.id == dest.id
            await background_runner._process_task(dest.id, dest_claim.worker_id)

        extract.assert_awaited_once()
        stored = await task_manager.get_task_async(dest.id)
        assert stored.status == "completed" and stored.reused_from_task_id == source.id

        if legacy_copy:
            from importlib import import_module

            from alembic.migration import MigrationContext
            from alembic.operations import Operations

            from app.db.session import get_engine

            async with get_session_factory()() as session:
                source_assessment = await session.get(AssessmentResultRow, source.id)
                dest_assessment = await session.get(AssessmentResultRow, dest.id)
                source_repair = await session.get(RepairResultRow, source.id)
                dest_repair = await session.get(RepairResultRow, dest.id)
                dest_assessment.assessment_json = source_assessment.assessment_json
                dest_assessment.source_scan_updated_at = source_assessment.source_scan_updated_at
                dest_repair.repair_json = source_repair.repair_json
                dest_repair.source_scan_updated_at = source_repair.source_scan_updated_at
                dest_repair.source_assessment_updated_at = source_repair.source_assessment_updated_at
                await session.commit()

            def migrate(connection):
                with Operations.context(MigrationContext.configure(connection)):
                    import_module("migrations.versions.0006_rebind_reused_results").upgrade()

            async with get_engine().begin() as connection:
                await connection.run_sync(migrate)

        headers = {"X-Submitter-Key": dest_key}
        with TestClient(app) as client:
            for endpoint in ("assessment", "repair-plan", "llm-analysis", "quality-report"):
                path = f"/api/check/{dest.id}/{endpoint}"
                response = client.get(path, headers=headers)
                assert response.status_code == 200, endpoint
                assert response.json()["task_id"] == dest.id
                assert client.get(path, headers={"X-Submitter-Key": source_key}).status_code == 404

        async with get_session_factory()() as session:
            scan = await session.get(ScanResultRow, dest.id)
            assessment = await session.get(AssessmentResultRow, dest.id)
            repair = await session.get(RepairResultRow, dest.id)
            assert assessment.source_scan_updated_at == repair.source_scan_updated_at == scan.updated_at.isoformat()
            assert repair.source_assessment_updated_at == assessment.updated_at.isoformat()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("cached_scan", [True, False])
    async def test_same_commit_reuses_only_completed_scan(
        self, test_db, monkeypatch, tmp_path, cached_scan
    ):
        monkeypatch.setattr(settings, "max_task_attempts", 1)
        sha = "b" * 40  # must match _mock_download commit_sha
        source = task_manager.create_task("https://github.com/u/dedup", "u", "dedup")
        task_manager.claim_next_pending("ws")
        if cached_scan:
            await asyncio.to_thread(save_empty_scan_for_task, source.id, 2)
        task_manager.mark_completed(source.id, 2, 100, "src")
        task_manager.set_resolved_commit_sha(source.id, sha)
        assert task_manager.get_task(source.id).deduplication_key

        dest = task_manager.create_task("https://github.com/u/dedup", "u", "dedup")

        def mock_extract(tarball_bytes, tmp_root=None, *, dest_dir=None, cancel_event=None):
            return _mock_extract(tmp_path)

        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(tmp_path, "https://github.com/u/dedup"),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ) as extract:
            await background_runner._process_task(dest.id)

        rec = task_manager.get_task(dest.id)
        assert rec.status == "completed"
        if cached_scan:
            assert rec.reused_from_task_id == source.id
            extract.assert_not_called()
            assert metrics.snapshot()["counters"].get("vibecheck_deduplicated_tasks_total", 0) >= 1
        else:
            assert rec.reused_from_task_id is None
            extract.assert_called_once()

    def test_running_coalesce_find(self, test_db):
        t = task_manager.create_task(
            "https://github.com/u/live", "u", "live"
        )
        task_manager.claim_next_pending("wl")
        found = task_manager.find_running_by_repo(
            "https://github.com/u/live.git"
        )
        assert found is not None
        assert found.id == t.id

    def test_upload_not_cross_user_deduped(self, test_db):
        key = task_manager.build_deduplication_key(
            "local://upload/abc", "a" * 40
        )
        assert key is None


class TestBYOKSecurity:
    def test_key_not_persisted_in_db(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        secret = "sk-test-synthetic-not-real-key-123456"
        from app.main import app
        with TestClient(app) as client:
            resp = client.post(
                "/api/check",
                json={"repo_url": "https://github.com/u/byok"},
                headers={
                    "X-LLM-API-KEY": secret,
                    "X-LLM-BASE-URL": "https://example.invalid/v1",
                    "X-LLM-MODEL": "test-model",
                },
            )
            assert resp.status_code in (202, 200)
            task_id = resp.json()["task_id"]

        # PostgreSQL contract: API key never appears in task/result rows.
        import asyncio

        from app.db.models import TaskRow
        from app.db.session import get_session_factory

        async def _scan_rows():
            factory = get_session_factory()
            async with factory() as session:
                row = await session.get(TaskRow, task_id)
                payload = str(dict(row.__dict__)) if row is not None else ""
                return payload

        payload = asyncio.run(_scan_rows())
        assert secret not in payload

        # In-memory store may hold it until task finishes; pop clears.
        cfg = get_user_config(task_id)
        if cfg is not None:
            assert cfg["api_key"] == secret
        pop_user_config(task_id)
        assert get_user_config(task_id) is None

        payload2 = asyncio.run(_scan_rows())
        assert secret not in payload2

    def test_key_not_in_error_message(self, test_db):
        secret = "sk-synthetic-secret-xyz"
        store_user_config("task-x", secret, "https://example.invalid", "m")
        task = task_manager.create_task("https://github.com/u/e", "u", "e")
        task_manager.mark_failed(task.id, "INTERNAL_ERROR")
        rec = task_manager.get_task(task.id)
        assert secret not in (rec.error_message or "")
        assert secret not in (rec.error_code or "")
        pop_user_config("task-x")

    def test_concurrent_keys_not_crossed(self):
        store_user_config("t1", "key-1", "https://a.invalid", "m1")
        store_user_config("t2", "key-2", "https://b.invalid", "m2")
        assert get_user_config("t1")["api_key"] == "key-1"
        assert get_user_config("t2")["api_key"] == "key-2"
        pop_user_config("t1")
        assert get_user_config("t1") is None
        assert get_user_config("t2")["api_key"] == "key-2"
        clear_user_configs()
        assert count_user_configs() == 0

    def test_restart_clears_memory_keys(self):
        store_user_config("t-mem", "k", "https://x.invalid", "m")
        assert count_user_configs() == 1
        # Simulate process restart
        clear_user_configs()
        assert count_user_configs() == 0
        assert get_user_config("t-mem") is None

    @pytest.mark.asyncio
    async def test_llm_fallback_after_key_loss(self, test_db, monkeypatch):
        """Without user key and server LLM disabled, analysis uses templates."""
        monkeypatch.setattr(settings, "llm_enabled", False)
        monkeypatch.setattr(settings, "llm_api_key", None)
        task = task_manager.create_task("https://github.com/u/fb", "u", "fb")
        task_manager.claim_next_pending("wfb")
        from app.services.llm_service import generate_and_save_llm_analysis
        await asyncio.to_thread(generate_and_save_llm_analysis, task.id, None)
        from app.services.llm_service import get_llm_analysis
        analysis = get_llm_analysis(task.id)
        # Either no analysis or fallback source — never fake llm success
        if analysis is not None:
            assert analysis.get("source") in ("fallback", None, "template")


class TestMetricsEndpoint:
    def test_metrics_no_forbidden_labels(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        metrics.reset_metrics()
        metrics.inc_counter("vibecheck_retries_total", {"category": "SCAN_TIMEOUT"})
        metrics.inc_counter("vibecheck_deduplicated_tasks_total")
        metrics.set_gauge("vibecheck_queue_depth", 3)
        metrics.observe("vibecheck_task_duration_seconds", 1.25)
        from app.main import app
        with TestClient(app) as client:
            text = client.get("/metrics").text
        assert "vibecheck_queue_depth" in text
        assert "vibecheck_retries_total" in text
        assert "vibecheck_deduplicated_tasks_total" in text
        lowered = text.lower()
        for forbidden in ("api_key", "ghp_", "sk-", "repo_url", "task_id"):
            assert forbidden not in lowered

    def test_readiness_reports_deps(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        from app.main import app
        with TestClient(app) as client:
            body = client.get("/api/ready").json()
        assert body["status"] == "ready"
        assert body["dependencies"]["database"] == "ok"
        assert "llm" in body["dependencies"]


class TestRecoveryAfterRestart:
    @pytest.mark.asyncio
    async def test_queue_continues_after_recovery(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "app_env", "test")
        monkeypatch.setattr(settings, "max_task_attempts", 3)
        t = task_manager.create_task("https://github.com/u/rec", "u", "rec")
        task_manager.claim_next_pending("old-worker")
        # Simulate crash: expire lease
        past = (utc_now() - timedelta(seconds=999)).isoformat()
        conn = database._get_connection()
        try:
            conn.execute(
                "UPDATE tasks SET lease_expires_at = ? WHERE id = ?", (past, t.id)
            )
            conn.commit()
        finally:
            conn.close()

        stats = task_manager.recover_expired_tasks()
        assert stats["requeued"] == 1
        assert task_manager.get_task(t.id).status == "pending"

        def mock_extract(tarball_bytes, tmp_root=None, **_kwargs):
            return _mock_extract(tmp_path)

        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(tmp_path),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ):
            n = await background_runner.drain_pending_tasks()
        assert n == 1
        assert task_manager.get_task(t.id).status == "completed"


class TestQueueFullAPI:
    def test_queue_full_429(self, test_db, monkeypatch):
        monkeypatch.setattr(settings, "app_env", "test")
        monkeypatch.setattr(settings, "max_pending_tasks", 2)
        for i in range(2):
            task_manager.create_task(f"https://github.com/q/r{i}", "q", f"r{i}")
        from app.main import app
        with TestClient(app) as client:
            resp = client.post(
                "/api/check",
                json={"repo_url": "https://github.com/q/extra"},
            )
        assert resp.status_code == 429
        assert resp.json()["detail"]["error_code"] == "QUEUE_FULL"


class TestMigrationCompat:
    def test_postgresql_schema_has_task_execution_columns(self, test_db):
        """Alembic/PostgreSQL schema includes the durable task execution fields."""
        import asyncio

        from sqlalchemy import text

        from app.db.session import get_engine

        async def _cols():
            engine = get_engine()
            async with engine.connect() as conn:
                result = await conn.execute(
                    text(
                        """
                        SELECT column_name FROM information_schema.columns
                        WHERE table_name = 'tasks' AND table_schema = 'public'
                        """
                    )
                )
                return {r[0] for r in result.all()}

        cols = asyncio.run(_cols())
        for required in (
            "attempt_count",
            "max_attempts",
            "worker_id",
            "lease_expires_at",
            "last_heartbeat_at",
            "next_attempt_at",
            "failure_category",
            "resolved_commit_sha",
            "scanner_version",
            "deduplication_key",
            "reused_from_task_id",
            "cancelled_at",
        ):
            assert required in cols

        async def _indexes():
            engine = get_engine()
            async with engine.connect() as conn:
                result = await conn.execute(
                    text(
                        """
                        SELECT indexname FROM pg_indexes
                        WHERE tablename = 'tasks' AND schemaname = 'public'
                        """
                    )
                )
                return {r[0] for r in result.all()}

        indexes = asyncio.run(_indexes())
        assert "idx_tasks_status_next_attempt" in indexes
        assert "idx_tasks_lease_expires" in indexes
        assert "idx_tasks_dedup_key" in indexes

    def test_task_row_survives_new_session(self, test_db):
        """Durability contract: task row readable after engine/session recycle."""
        task = task_manager.create_task("https://github.com/u/persist", "u", "persist")
        from app.db import database
        database.reset_initialized()
        import asyncio

        from app.db.session import dispose_engine
        asyncio.run(dispose_engine())
        database.init_db()
        rec = task_manager.get_task(task.id)
        assert rec is not None
        assert rec.status == "pending"


class TestEventLoopNotBlocked:
    @pytest.mark.asyncio
    async def test_api_polling_during_scan(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "app_env", "test")
        monkeypatch.setattr(settings, "scan_timeout", 30)

        def slow_scan(path):
            time.sleep(0.3)
            from app.scanner.base import ScanResult
            return ScanResult()

        task = task_manager.create_task("https://github.com/u/loop", "u", "loop")

        def mock_extract(tarball_bytes, tmp_root=None, **_kwargs):
            return _mock_extract(tmp_path)

        latencies = []

        async def poller():
            for _ in range(8):
                t0 = time.perf_counter()
                await asyncio.sleep(0)  # yield
                task_manager.get_task(task.id)  # lightweight sqlite read
                latencies.append(time.perf_counter() - t0)
                await asyncio.sleep(0.05)

        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(tmp_path),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ), patch(
            "app.services.background_runner.scan_directory",
            side_effect=slow_scan,
        ):
            worker = asyncio.create_task(background_runner._process_task(task.id))
            await poller()
            await worker

        # Event loop remained responsive: poll iterations finished while scan ran.
        assert len(latencies) == 8
        assert max(latencies) < 0.55  # PG-backed poll remains well under stage timeout

    @pytest.mark.asyncio
    async def test_temp_cleanup_runs_off_the_loop(self, test_db, monkeypatch, tmp_path):
        """The recursive temp delete must not occupy the event loop.

        An extracted tree can hold thousands of files; deleting it inline would
        stall every in-flight request for the length of the rmtree.
        """
        monkeypatch.setattr(settings, "app_env", "test")
        extract = _mock_extract(tmp_path)
        task = task_manager.create_task(
            "https://github.com/u/cleanup-loop", "u", "cleanup-loop"
        )

        loop_thread = threading.get_ident()
        cleanup_calls: list[tuple[int, str]] = []

        def slow_cleanup(dest):
            cleanup_calls.append((threading.get_ident(), str(dest)))
            time.sleep(0.3)

        async def probe(samples: list[float]) -> None:
            deadline = time.perf_counter() + 0.6
            while time.perf_counter() < deadline:
                t0 = time.perf_counter()
                await asyncio.sleep(0.02)
                samples.append(time.perf_counter() - t0)

        def mock_extract(tarball_bytes, tmp_root=None, **_kwargs):
            return extract

        samples: list[float] = []
        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(tmp_path),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ), patch(
            "app.services.background_runner.cleanup_temp_dir",
            side_effect=slow_cleanup,
        ):
            worker = asyncio.create_task(background_runner._process_task(task.id))
            prober = asyncio.create_task(probe(samples))
            await worker
            await prober

        assert cleanup_calls, "temp cleanup never ran"
        assert cleanup_calls[0][1] == extract.dest_dir
        assert cleanup_calls[0][0] != loop_thread, "rmtree ran on the event loop thread"
        assert samples, "probe produced no samples"
        assert max(samples) < 0.1, (
            f"event loop stalled up to {max(samples):.3f}s during temp cleanup"
        )


class TestCleanupAndCancelResources:
    @pytest.mark.asyncio
    async def test_extraction_timeout_stops_writing_before_cleanup(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "extract_timeout", 0.05)
        repo = "https://github.com/u/extraction-timeout"
        task = task_manager.create_task(repo, "u", "extraction-timeout")
        claim = await task_manager.claim_next_pending_async("extract-timeout-worker")
        assert claim is not None and claim.id == task.id
        download = _mock_download(tmp_path, repo)
        stopped = threading.Event()

        def late_extract(_archive, _root, *, dest_dir, cancel_event):
            dest_dir.mkdir()
            assert cancel_event.wait(timeout=2)
            (dest_dir / "last-write.txt").touch()
            stopped.set()
            return ExtractionResult(dest_dir=str(dest_dir))

        with patch.object(background_runner, "download_tarball", return_value=download), patch.object(
            background_runner, "safe_extract_to_temp", side_effect=late_extract,
        ):
            await background_runner._process_task(task.id, claim.worker_id)
        assert stopped.is_set()
        assert not list(Path(settings.tmp_dir).glob("task-*"))
        assert not download.temp_file.exists()
        assert (await task_manager.get_task_async(task.id)).error_code == "EXTRACT_TIMEOUT"

    @pytest.mark.asyncio
    async def test_temp_cleaned_after_success(self, test_db, monkeypatch, tmp_path):
        monkeypatch.setattr(settings, "app_env", "test")
        extract = _mock_extract(tmp_path)
        task = task_manager.create_task("https://github.com/u/cl", "u", "cl")

        def mock_extract(tarball_bytes, tmp_root=None, **_kwargs):
            return extract

        with patch(
            "app.services.background_runner.download_tarball",
            return_value=_mock_download(tmp_path),
        ), patch(
            "app.services.background_runner.safe_extract_to_temp",
            side_effect=mock_extract,
        ):
            await background_runner._process_task(task.id)

        assert task_manager.get_task(task.id).status == "completed"
        assert not Path(extract.dest_dir).exists()
