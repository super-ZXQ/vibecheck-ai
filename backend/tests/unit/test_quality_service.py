"""quality_checks stage orchestration and degradation (no database required)."""

from __future__ import annotations

import asyncio
import time

import pytest

from app.core.config import settings
from app.quality.models import (
    DIMENSION_BACKEND_COMMENTS,
    DIMENSION_BACKEND_ROUTES,
    DIMENSION_FONT_LICENSE,
    DIMENSION_FRONTEND_DEAD_CODE,
    DIMENSION_SOURCE_QUALITY,
    REASON_ANALYZER_ERROR,
    REASON_ANALYZER_TIMEOUT,
    REASON_ANALYZER_UNAVAILABLE,
    REASON_CANCELLED,
    REASON_INPUT_MISSING,
    REASON_LLM_DISABLED,
    REASON_NO_BACKEND,
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_COMPLETED,
    STATUS_PARTIAL,
)
from app.services import quality_service


@pytest.fixture
def captured(monkeypatch):
    payload: dict = {}

    async def fake_save(task_id, report, body, *, claim_token=None):
        payload["report"] = report
        payload["body"] = body
        payload["claim_token"] = claim_token
        return True

    monkeypatch.setattr(quality_service, "_save_report", fake_save)
    return payload


def _run(root, **kwargs):
    return asyncio.run(
        quality_service.run_quality_checks("task-1", root, **kwargs)
    )


def test_all_dimensions_present_and_degradation_on_empty(tmp_path, captured):
    ok = _run(tmp_path)
    assert ok is True

    report = captured["report"]
    data = report.to_dict()
    assert set(data["blocks"]) == {
        DIMENSION_FRONTEND_DEAD_CODE,
        DIMENSION_FONT_LICENSE,
        DIMENSION_BACKEND_ROUTES,
        DIMENSION_BACKEND_COMMENTS,
        DIMENSION_SOURCE_QUALITY,
    }

    frontend = data["blocks"][DIMENSION_FRONTEND_DEAD_CODE]
    assert frontend["status"] in {STATUS_NOT_APPLICABLE, STATUS_NOT_COMPLETED}
    assert frontend["reason_code"] in {
        REASON_INPUT_MISSING,
        REASON_ANALYZER_UNAVAILABLE,
    }
    assert frontend["reason_message"]

    font_block = data["blocks"][DIMENSION_FONT_LICENSE]
    assert font_block["status"] == STATUS_NOT_APPLICABLE
    assert font_block["reason_code"] == REASON_INPUT_MISSING

    comment_block = data["blocks"][DIMENSION_BACKEND_COMMENTS]
    assert comment_block["status"] == STATUS_NOT_APPLICABLE
    assert comment_block["reason_code"] == REASON_NO_BACKEND

    route_block = data["blocks"][DIMENSION_BACKEND_ROUTES]
    assert route_block["status"] == STATUS_NOT_APPLICABLE
    assert route_block["reason_code"] == REASON_NO_BACKEND


def test_comment_analyzer_without_byok_is_partial_llm_disabled(tmp_path, captured):
    (tmp_path / "app" / "api").mkdir(parents=True)
    (tmp_path / "app" / "api" / "routes.py").write_text(
        '"""Routes module."""\n'
        "from fastapi import APIRouter\n\n"
        "router = APIRouter()\n\n\n"
        "@router.get('/x')\n"
        "async def get_x():\n"
        '    """Return a constant. This handler returns a value."""\n'
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    ok = _run(tmp_path)
    assert ok is True

    block = captured["report"].to_dict()["blocks"][DIMENSION_BACKEND_COMMENTS]
    assert block["status"] == STATUS_PARTIAL
    assert block["reason_code"] == REASON_LLM_DISABLED
    assert block["conclusion"]["llm"] == {"state": "disabled", "byok_configured": False}


def test_byok_config_is_forwarded_only_to_comment_analyzer(tmp_path, captured, monkeypatch):
    seen: dict[str, dict | None] = {}

    def comment_analyzer(index, llm_user_config=None):
        seen["comments"] = llm_user_config
        from app.quality.models import STATUS_NOT_APPLICABLE, QualityBlock

        return QualityBlock(
            dimension=DIMENSION_BACKEND_COMMENTS,
            status=STATUS_NOT_APPLICABLE,
            reason_code=REASON_NO_BACKEND,
        )

    def font_analyzer(index, llm_user_config=None):
        raise AssertionError("font analyzer must not receive an LLM config")

    monkeypatch.setitem(
        quality_service._ANALYZERS, DIMENSION_BACKEND_COMMENTS, comment_analyzer
    )
    monkeypatch.setitem(
        quality_service._ANALYZERS, DIMENSION_FONT_LICENSE, font_analyzer
    )

    ok = _run(
        tmp_path,
        llm_user_config={"api_key": "k", "base_url": "https://x.test", "model": "m"},
    )
    assert ok is True
    assert seen["comments"] == {
        "api_key": "k",
        "base_url": "https://x.test",
        "model": "m",
    }


def test_analyzer_timeout_is_an_explicit_reason_not_a_crash(tmp_path, captured, monkeypatch):
    monkeypatch.setattr(settings, "quality_analyzer_timeout", 1)
    monkeypatch.setitem(
        quality_service._ANALYZERS, DIMENSION_BACKEND_ROUTES, lambda index: time.sleep(2)
    )

    ok = _run(tmp_path)
    assert ok is True

    block = captured["report"].to_dict()["blocks"][DIMENSION_BACKEND_ROUTES]
    assert block["status"] == STATUS_NOT_COMPLETED
    assert block["reason_code"] == REASON_ANALYZER_TIMEOUT
    assert "超时" in block["reason_message"]


def test_analyzer_exception_is_an_explicit_error_block(tmp_path, captured, monkeypatch):
    def boom(index):
        raise RuntimeError("analyzer failed")

    monkeypatch.setitem(quality_service._ANALYZERS, DIMENSION_BACKEND_ROUTES, boom)

    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8"
    )

    ok = _run(tmp_path)
    assert ok is True

    block = captured["report"].to_dict()["blocks"][DIMENSION_BACKEND_ROUTES]
    assert block["status"] == STATUS_NOT_COMPLETED
    assert block["reason_code"] == REASON_ANALYZER_ERROR
    assert block["reason_message"]


def test_cancellation_fence_marks_block_cancelled(tmp_path, captured):
    ok = _run(tmp_path, cancel_check=lambda: True)
    assert ok is True

    block = captured["report"].to_dict()["blocks"][DIMENSION_BACKEND_ROUTES]
    assert block["status"] == STATUS_NOT_COMPLETED
    assert block["reason_code"] == REASON_CANCELLED


def test_enforce_limits_truncates_items_and_marks_block(tmp_path, captured, monkeypatch):
    from app.quality.models import (
        DIMENSION_BACKEND_ROUTES as DIM,
    )
    from app.quality.models import (
        STATUS_COMPLETED,
        QualityBlock,
        QualityItem,
        QualityReport,
    )

    monkeypatch.setattr(settings, "quality_max_items_per_block", 2)

    items = [
        QualityItem(
            item_id=f"item-{i}",
            dimension=DIM,
            category="unused_route_candidate",
            conclusion="unused_candidate",
            confidence="medium",
            title=f"route {i}",
        )
        for i in range(5)
    ]
    report = QualityReport(
        task_id="task-1",
        generated_at="2026-01-01T00:00:00+00:00",
        scanner_version="v1",
        blocks={DIM: QualityBlock(dimension=DIM, status=STATUS_COMPLETED, items=items)},
    )

    from app.quality.models import (
        DIMENSION_BACKEND_COMMENTS,
        DIMENSION_FONT_LICENSE,
        DIMENSION_FRONTEND_DEAD_CODE,
        REASON_ANALYZER_UNAVAILABLE,
        STATUS_NOT_COMPLETED,
    )

    for dim in (
        DIMENSION_FRONTEND_DEAD_CODE,
        DIMENSION_FONT_LICENSE,
        DIMENSION_BACKEND_COMMENTS,
        DIMENSION_SOURCE_QUALITY,
    ):
        report.blocks[dim] = QualityBlock(
            dimension=dim,
            status=STATUS_NOT_COMPLETED,
            reason_code=REASON_ANALYZER_UNAVAILABLE,
            reason_message="unavailable",
        )

    payload = quality_service._enforce_limits(report)
    assert len(report.blocks[DIM].items) == 2
    assert report.blocks[DIM].truncated is True
    assert report.blocks[DIM].status == "partial"
    assert "RESULT_TRUNCATED" in payload


def test_frontend_analyzer_node_missing_does_not_affect_other_blocks(
    tmp_path, captured, monkeypatch
):
    from app.quality.analyzers import frontend_dead_code

    monkeypatch.setattr(frontend_dead_code, "_node_binary", lambda: None)
    (tmp_path / "frontend" / "app").mkdir(parents=True)
    (tmp_path / "frontend" / "app" / "page.tsx").write_text(
        "export default function Page() { return null; }\n", encoding="utf-8"
    )

    ok = _run(tmp_path)
    assert ok is True

    data = captured["report"].to_dict()
    frontend = data["blocks"][DIMENSION_FRONTEND_DEAD_CODE]
    assert frontend["status"] == STATUS_NOT_COMPLETED
    assert frontend["reason_code"] == REASON_ANALYZER_UNAVAILABLE
    assert data["blocks"][DIMENSION_FONT_LICENSE]["status"] != STATUS_NOT_COMPLETED


def test_frontend_analyzer_golden_sample(tmp_path):
    import shutil

    from app.quality.analyzers import frontend_dead_code

    if not frontend_dead_code._SCRIPT.exists() or not frontend_dead_code._REQUIRED_MODULE.exists():
        pytest.skip("frontend analyzer Node dependencies are not installed")
    if shutil.which(settings.frontend_analyzer_node_bin) is None:
        pytest.skip("Node runtime is not installed")

    from app.quality.repository_index import RepositoryIndex

    files = {
        "package.json": '{"dependencies":{"next":"16.5.1"}}',
        "app/page.tsx": 'export default function Page() { return <div className="used" />; }',
        "app/globals.css": ".used { color: blue; } .unused-class { color: red; }",
        "lib/helpers.ts": "export function unusedHelper() { return 1; }",
        ".next/chunk.js": "export const active = 1;",
        ".next/styles.css": ".used { color: blue; }",
    }
    for relative, contents in files.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")

    block = frontend_dead_code.analyze_frontend_dead_code(RepositoryIndex(tmp_path))
    data = block.to_dict()
    assert data["status"] == "completed"
    assert data["conclusion"]["counts"]["zero_call_functions"] == 1
    assert data["conclusion"]["counts"]["css_classes"] == 1
    names = {item["details"]["name"] for item in data["items"]}
    assert names == {"unusedHelper", "unused-class"}
    assert all(item["confidence"] == "high" for item in data["items"])


def test_frontend_analyzer_stderr_not_exposed(tmp_path, monkeypatch, caplog):
    from app.quality.analyzers import frontend_dead_code
    from app.quality.repository_index import RepositoryIndex

    # 模拟分析器可用，避免 stderr 脱敏测试依赖本地安装的 Node 模块。
    analyzer_module = tmp_path / "ts-morph"
    analyzer_module.mkdir()
    monkeypatch.setattr(frontend_dead_code, "_REQUIRED_MODULE", analyzer_module)
    monkeypatch.setattr(frontend_dead_code, "_node_binary", lambda: "/usr/bin/node")
    monkeypatch.setattr(
        frontend_dead_code,
        "_run_node",
        lambda root, node: (
            2,
            "",
            "/Users/secret/app/node_modules/boom.js: raw exception",
            False,
        ),
    )
    (tmp_path / "frontend" / "app").mkdir(parents=True)
    (tmp_path / "frontend" / "app" / "page.tsx").write_text(
        "export default function Page() { return null; }\n", encoding="utf-8"
    )

    with caplog.at_level("WARNING"):
        block = frontend_dead_code.analyze_frontend_dead_code(RepositoryIndex(tmp_path))

    data = block.to_dict()
    assert data["reason_code"] == REASON_ANALYZER_ERROR
    assert data["reason_message"] == "前端分析器运行失败（内部错误），未完成。"
    assert "/Users/secret" not in str(data)
    assert "/Users/secret" in caplog.text


def test_frontend_analyzer_timeout_terminates_then_kills(tmp_path, monkeypatch):
    import subprocess

    from app.quality.analyzers import frontend_dead_code

    calls: list[str] = []

    class FakeProcess:
        def wait(self, timeout=None):
            if timeout is None:
                return 0
            raise subprocess.TimeoutExpired("node", timeout)

        def terminate(self):
            calls.append("terminate")

        def kill(self):
            calls.append("kill")

    monkeypatch.setattr(
        frontend_dead_code.subprocess,
        "Popen",
        lambda *args, **kwargs: FakeProcess(),
    )
    returncode, _, _, timed_out = frontend_dead_code._run_node(tmp_path, "/usr/bin/node")
    assert returncode == -1
    assert timed_out is True
    assert calls == ["terminate", "kill"]


def test_frontend_item_ids_include_file_prefix():
    from app.quality.analyzers.frontend_dead_code import _item_from_payload

    first = _item_from_payload(
        {"category": "frontend_zero_call_export", "name": "helper", "file": "a.ts", "line": 10}
    )
    second = _item_from_payload(
        {"category": "frontend_zero_call_export", "name": "helper", "file": "b.ts", "line": 10}
    )
    assert first is not None and second is not None
    assert first.item_id != second.item_id


def test_quality_service_never_creates_schema():
    """生产只允许 Alembic 建表；_save_report 不得回退到 init_db/create_all。"""
    import inspect

    from app.services import quality_service

    source = inspect.getsource(quality_service)
    assert "init_db" not in source
    assert "create_all" not in source


def test_enforce_limits_rechecks_after_clearing(monkeypatch):
    from app.quality.models import (
        DIMENSION_BACKEND_COMMENTS,
        DIMENSIONS,
        STATUS_COMPLETED,
        QualityBlock,
        QualityReport,
    )
    from app.services import quality_service

    report = QualityReport(
        task_id="task-1",
        generated_at="2026-01-01T00:00:00+00:00",
        scanner_version="test",
        blocks={},
    )
    block = QualityBlock(
        dimension=DIMENSION_BACKEND_COMMENTS, status=STATUS_COMPLETED
    )
    block.details = {"payload": "x" * 500}
    block.items = []
    report.blocks = {dimension: block for dimension in DIMENSIONS}

    monkeypatch.setattr(settings, "quality_max_json_bytes", 900)
    payload = quality_service._enforce_limits(report)
    assert len(payload.encode("utf-8")) <= 900
    assert block.details == {}

    monkeypatch.setattr(settings, "quality_max_json_bytes", 10)
    with pytest.raises(ValueError):
        quality_service._enforce_limits(report)
