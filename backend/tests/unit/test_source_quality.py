"""Regression checks for reproducible source findings and local repairs."""

from __future__ import annotations

import shutil
import sys

import pytest

from app.quality.analyzers import source_quality
from app.quality.fix_source import main as fix_source
from app.quality.maintainability import SourceAudit, _imports, regressions
from app.quality.models import FIXABILITY_DIFF, STATUS_COMPLETED, STATUS_PARTIAL
from app.quality.repository_index import RepositoryIndex
from app.quality.source_checks import (
    FUNCTION_LINE_LIMIT,
    SourceIssue,
    inspect_python,
    repair_python_assertions,
)


def test_python_report_locates_defects_without_source_content(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(\n", encoding="utf-8")
    (tmp_path / "code.py").write_text(
        'limits = {"count": 1, "count": 2}\n'
        'def check(value):\n    assert (value > 0, "positive only")\n',
        encoding="utf-8",
    )
    block = source_quality.analyze_source_quality(RepositoryIndex(tmp_path))
    assert block.status == STATUS_COMPLETED
    items = {item.rule_id: item for item in block.items}
    assert set(items) == {"PY_SYNTAX", "PY_ASSERT_TUPLE", "PY_DUPLICATE_KEY"}
    assert items["PY_SYNTAX"].evidence[0].file_path == "bad.py"
    assert items["PY_ASSERT_TUPLE"].evidence[0].line_start == 3
    assert items["PY_ASSERT_TUPLE"].fixability == FIXABILITY_DIFF
    assert "positive only" not in str(block.to_dict())


def test_python_checks_invalid_control_flow_beyond_ast_parsing():
    issue, = inspect_python("return 1\n")
    assert issue.rule == "PY_SYNTAX" and issue.line == 1


def test_verified_repair_preserves_comments_and_asserts_the_condition():
    code = 'def check(value):\n    assert (value > 0, "必须为正数"), "outer"\n'
    unchanged, count = repair_python_assertions(code)
    assert count == 0 and unchanged == code

    code = 'def check(value):\r\n    assert (value > 0, "必须为正数",)  # original comment\r\n'
    repaired, count = repair_python_assertions(code)
    assert count == 1
    assert "# original comment\r\n" in repaired
    assert repair_python_assertions(repaired) == (repaired, 0)
    scope = {}
    exec(compile(repaired, "<local repair test>", "exec"), scope)  # noqa: S102 — fixed test fixture
    scope["check"](1)
    with pytest.raises(AssertionError, match="必须为正数"):
        scope["check"](0)


def test_local_preview_does_not_write_and_apply_preserves_encoding(tmp_path, monkeypatch, capsys):
    file = tmp_path / "assertions.py"
    source = '# coding: latin-1\nassert (False, "café")\n'.encode("latin-1")
    file.write_bytes(source)

    monkeypatch.setattr(sys, "argv", ["fix_source", str(file)])
    assert fix_source() == 0
    assert "+assert (False), (" in capsys.readouterr().out
    assert file.read_bytes() == source

    monkeypatch.setattr(sys, "argv", ["fix_source", str(file), "--apply"])
    assert fix_source() == 0
    assert b'"caf\xe9"' in file.read_bytes()
    assert not list(inspect_python(file.read_bytes().decode("latin-1")))


def test_unreadable_source_is_explicitly_partial(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (tmp_path / "other.ts").write_text("export const x = 1;", encoding="utf-8")
    monkeypatch.setattr(source_quality.settings, "frontend_analyzer_node_bin", "node-unavailable-in-test")

    block = source_quality.analyze_source_quality(RepositoryIndex(tmp_path))
    assert block.status == STATUS_PARTIAL
    assert block.reason_code == "ANALYZER_UNAVAILABLE"
    assert block.conclusion["counts"]["未完整检查"] == 1


def test_frontend_parser_checks_plain_typescript_without_executing_it(tmp_path):
    if shutil.which(source_quality.settings.frontend_analyzer_node_bin) is None or not (
        source_quality._NODE_SCRIPT.parent / "node_modules/ts-morph"
    ).exists():
        pytest.skip("trusted TypeScript parser is unavailable")
    (tmp_path / "broken.ts").write_text("const value: number = ;\n", encoding="utf-8")
    (tmp_path / "ordinary.mjs").write_text('throw new Error("module must never run");\n', encoding="utf-8")

    block = source_quality.analyze_source_quality(RepositoryIndex(tmp_path))
    assert block.status == STATUS_COMPLETED
    assert [(item.rule_id, item.evidence[0].file_path) for item in block.items] == [("JS_SYNTAX", "broken.ts")]


def test_gate_blocks_new_length_and_dependencies_and_all_confirmed_defects():
    path = "backend/app/core/config.py"
    limit = FUNCTION_LINE_LIMIT
    base = SourceAudit(lengths={path: [SourceIssue("LONG_FUNCTION", 5, 150, length=limit + 20)]})
    current = SourceAudit(lengths={path: [SourceIssue("LONG_FUNCTION", 10, 180, length=limit + 20)]})
    assert regressions(base, current) == []

    current.dependencies = _imports("from ..api import check\n", path)
    current.add(path, SourceIssue("PY_SYNTAX", 4, 4))
    current.add(path, SourceIssue("LONG_FUNCTION", 15, 190, length=limit + 21))
    result = regressions(base, current)
    assert any("PY_SYNTAX" in violation for violation in result)
    assert any("新增越层依赖 app.api" in violation for violation in result)
    assert any("函数长度退化" in violation for violation in result)
