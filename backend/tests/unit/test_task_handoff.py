"""Cross-process input and recovery tests for the split worker."""

from __future__ import annotations

import asyncio
import os
import stat
import subprocess
import sys
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.config import settings
from app.core.task_handoff import prepare_task_handoff, upload_root
from app.services import background_runner, llm_user_config


@pytest.fixture
def handoff(tmp_path, monkeypatch):
    root = tmp_path / "handoff"
    monkeypatch.setattr(settings, "task_handoff_dir", root)
    prepare_task_handoff()
    return root


def test_worker_reads_and_removes_credentials_staged_by_api(handoff, monkeypatch):
    monkeypatch.setattr(settings, "task_service_role", "api")
    task_id = str(uuid4())
    assert llm_user_config.store_user_config(task_id, "synthetic", "https://provider.example.com", "demo")
    assert upload_root() == handoff / "uploads"
    path = handoff / "credentials" / f"{task_id}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    subprocess.run(
        [sys.executable, "-c", """
import sys
from app.services.llm_user_config import get_user_config, pop_user_config

task_id = sys.argv[1]
expected = {"api_key": "synthetic", "base_url": "https://provider.example.com", "model": "demo"}
assert get_user_config(task_id) == expected
assert pop_user_config(task_id) == expected
""", task_id],
        env={**os.environ, "TASK_SERVICE_ROLE": "worker", "TASK_HANDOFF_DIR": str(handoff), "APP_ENV": "test"},
        check=True,
        timeout=10,
    )
    assert not path.exists()
    assert llm_user_config.get_user_config(task_id) is None


def test_handoff_prunes_expired_credentials(handoff):
    task_id = str(uuid4())
    assert llm_user_config.store_user_config(task_id, "synthetic", "https://provider.example.com", "demo")
    path = handoff / "credentials" / f"{task_id}.json"
    os.utime(path, (1, 1))
    assert llm_user_config.get_user_config(task_id) is None
    assert llm_user_config.prune_shared_credentials() == 0
    assert not path.exists()


def test_handoff_rejects_shared_permissions(handoff):
    (handoff / "credentials").chmod(0o755)
    with pytest.raises(RuntimeError, match="private writable directories"):
        prepare_task_handoff()


def test_production_handoff_requires_memory_mount(handoff, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr("app.core.task_handoff._memory_mount", lambda _: False)
    with pytest.raises(RuntimeError, match="mounted tmpfs"):
        prepare_task_handoff()


@pytest.mark.asyncio
async def test_api_submission_cannot_start_dispatcher(monkeypatch):
    monkeypatch.setattr(settings, "task_service_role", "api")
    claim = AsyncMock()
    monkeypatch.setattr(background_runner, "claim_next_pending_async", claim)
    await background_runner.trigger_queue_processing()
    assert not background_runner.dispatcher_running()
    claim.assert_not_awaited()
    with pytest.raises(RuntimeError, match="API service cannot run"):
        await background_runner.start_dispatcher()


@pytest.mark.asyncio
async def test_dispatcher_recovers_from_queue_probe_failure(monkeypatch):
    recovered = asyncio.Event()

    async def succeeded(_claim_token):
        recovered.set()

    probe = AsyncMock(side_effect=[ConnectionError("database offline"), True, False])
    monkeypatch.setattr(background_runner, "has_claimable_pending_async", probe)
    monkeypatch.setattr(background_runner, "claim_next_pending_async", succeeded)
    monkeypatch.setattr(background_runner, "refresh_queue_metrics_async", AsyncMock())
    monkeypatch.setattr(background_runner, "recover_expired_tasks_async", AsyncMock())

    await background_runner.start_dispatcher()
    try:
        await asyncio.wait_for(recovered.wait(), timeout=4)
        assert background_runner.dispatcher_running()
    finally:
        await background_runner.stop_dispatcher()


@pytest.mark.asyncio
async def test_cancelled_lease_notifies_the_worker(monkeypatch):
    monkeypatch.setattr(settings, "task_heartbeat_seconds", 1)
    monkeypatch.setattr(background_runner, "touch_heartbeat_async", AsyncMock(return_value=False))
    monkeypatch.setattr(background_runner, "is_cancel_requested_async", AsyncMock(return_value=True))
    task_id = str(uuid4())
    await asyncio.wait_for(background_runner._heartbeat_loop(task_id, asyncio.Event(), "claim"), timeout=4)
    assert background_runner._get_cancel_event(task_id).is_set()
