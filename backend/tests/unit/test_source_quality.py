"""Regression checks for reproducible source findings and local repairs."""

from __future__ import annotations

import codecs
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


@pytest.mark.parametrize(("source", "expected"), [
    pytest.param("def missing(\n", [("PY_SYNTAX", 1)], id="unclosed-signature"),
    pytest.param("return 1\n", [("PY_SYNTAX", 1)], id="return-outside-function"),
    pytest.param("if True:\npass\n", [("PY_SYNTAX", 2)], id="missing-indentation"),
    pytest.param("def f():\n    break\n", [("PY_SYNTAX", 2)], id="break-outside-loop"),
    pytest.param('assert (False, "message")\n', [("PY_ASSERT_TUPLE", 1)], id="tuple-as-condition-and-message"),
    pytest.param("assert (value,)\n", [("PY_ASSERT_TUPLE", 1)], id="single-item-tuple"),
    pytest.param("assert (\n    *maybe, sentinel,\n)\n", [("PY_ASSERT_TUPLE", 1)], id="definitely-nonempty-tuple"),
    pytest.param('assert (flag, "detail"), "outer"\n', [("PY_ASSERT_TUPLE", 1)], id="tuple-with-outer-message"),
    pytest.param('limits = {"count": 1,\n"count": 2}\n', [("PY_DUPLICATE_KEY", 2)], id="equal-string-keys"),
    pytest.param("limits = {-1: 1, -1.0: 2}\n", [("PY_DUPLICATE_KEY", 1)], id="equal-negative-keys"),
    pytest.param("limits = {(+2, ('eu',)): 1, (2.0, ('eu',)): 2}\n", [("PY_DUPLICATE_KEY", 1)], id="equal-tuple-keys"),
    pytest.param("limits = {True: 1, 1.0: 2}\n", [("PY_DUPLICATE_KEY", 1)], id="equal-bool-numeric-keys"),
    pytest.param("def f():\n    return 1\n", [], id="return-in-function"),
    pytest.param("for value in values:\n    break\n", [], id="break-in-loop"),
    pytest.param("source = 'return 1'\n", [], id="syntax-in-string"),
    pytest.param("if True:\n    pass\n", [], id="valid-indentation"),
    pytest.param('assert (value > 0), "positive"\n', [], id="parenthesized-condition-with-message"),
    pytest.param("assert (*values,)\n", [], id="possibly-empty-starred-tuple"),
    pytest.param("assert ()\n", [], id="empty-tuple"),
    pytest.param('assert (value > 0 and other > 0), "positive"\n', [], id="compound-condition"),
    pytest.param("limits = {1: 0, '1': 1}\n", [], id="distinct-numeric-and-string-keys"),
    pytest.param("limits = {(-1, 'eu'): 1, (-1, 'us'): 2}\n", [], id="distinct-tuple-keys"),
    pytest.param("limits = {**defaults, 'count': 1}\n", [], id="dict-unpacking"),
    pytest.param("limits = {first(): 1, second(): 2}\n", [], id="unknown-dynamic-keys"),
])
def test_labelled_python_source_diagnostics(source, expected):
    assert [(issue.rule, issue.line) for issue in inspect_python(source)] == expected


def test_labelled_javascript_source_diagnostics():
    if shutil.which(source_quality.settings.frontend_analyzer_node_bin) is None or not (
        source_quality._NODE_SCRIPT.parent / "node_modules/ts-morph"
    ).exists():
        pytest.skip("trusted TypeScript parser is unavailable")
    files = [
        (".ts", "const value: number = ;"),
        (".mjs", "export const = 1;"),
        (".tsx", "const page = <main></aside>;"),
        (".js", "const obj = { x: };"),
        (".ts", "const value: number = 42;"),
        (".mjs", 'export const example = "const value: number = ;";'),
        (".tsx", "const page = <main>{answer ?? 0}</main>;"),
        (".js", "const obj = { get x() { return 42; }, set x(value) {} };"),
    ]
    issues, skipped, truncated = source_quality.inspect_javascript(files, timeout=5)
    assert not skipped and not truncated
    assert [(index, item.rule, item.line) for index, item in issues] == [
        (0, "JS_SYNTAX", 1), (1, "JS_SYNTAX", 1), (2, "JS_SYNTAX", 1), (3, "JS_SYNTAX", 1),
    ]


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


def test_multiline_repair_preserves_comments_and_byte_offsets():
    code = (
        'def check(数值):\r\n'
        '    assert (\r\n'
        '        数值 > 0,  # keep this comma, too\r\n'
        '        "必须为正数",  # and this one, too\r\n'
        '    )\r\n'
        '    assert (数值 < 10, "必须小于十")\r\n'
    )
    findings = list(inspect_python(code))
    assert [(issue.line, issue.end_line, issue.editable) for issue in findings] == [
        (2, 5, True), (6, 6, True),
    ]
    repaired, count = repair_python_assertions(code)
    assert count == 2
    assert "# keep this comma, too\r\n" in repaired and "# and this one, too\r\n" in repaired
    assert repair_python_assertions(repaired) == (repaired, 0)
    scope = {}
    exec(compile(repaired, "<local multiline repair test>", "exec"), scope)  # noqa: S102 — fixed test fixture
    scope["check"](1)
    with pytest.raises(AssertionError, match="必须为正数"):
        scope["check"](0)
    with pytest.raises(AssertionError, match="必须小于十"):
        scope["check"](10)


def test_tuple_with_three_conditions_requires_intent_review():
    code = "assert (first, second, third)\n"
    issue, = inspect_python(code)
    assert issue.rule == "PY_ASSERT_TUPLE" and not issue.editable
    assert repair_python_assertions(code) == (code, 0)


def test_report_locates_the_shadowing_class_method(tmp_path):
    (tmp_path / "test_execution.py").write_text(
        "class TestExecution:\n"
        "    def test_reports_pending(self):\n"
        "        assert pending()\n"
        "    def test_reports_running(self):\n"
        "        assert running()\n"
        "    def test_reports_pending(self):\n"
        "        assert retrying()\n",
        encoding="utf-8",
    )
    block = source_quality.analyze_source_quality(RepositoryIndex(tmp_path))
    issue, = block.items
    assert issue.rule_id == "PY_SHADOWED_METHOD"
    assert issue.evidence[0].line_start == 6
    assert issue.item_id not in block.to_dict()["fixable_item_ids"]


@pytest.mark.parametrize("members", [
    "    @property\n    def mode(self): ...\n    @mode.setter\n    def mode(self, value): ...\n",
    "    @overload\n    def mode(self, value: int): ...\n    def mode(self, value): ...\n",
    "    if enabled:\n        def mode(self): ...\n    else:\n        def mode(self): ...\n",
    "    def mode(self): ...\n    old_mode = mode\n    def mode(self): ...\n",
    "    def mode(self): ...\n    def mode(self, old_mode=mode): ...\n",
    "    def mode(self): ...\n    def other(self, callback=register(locals())): ...\n    def mode(self): ...\n",
])
def test_expected_rebindings_and_dynamic_class_bodies_do_not_report_shadowing(members):
    assert not list(inspect_python("class Modes:\n" + members))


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


def test_javascript_report_locates_both_definitions_and_previews_a_verified_repair(tmp_path, monkeypatch, capsys):
    if shutil.which(source_quality.settings.frontend_analyzer_node_bin) is None or not (
        source_quality._NODE_SCRIPT.parent / "node_modules/ts-morph"
    ).exists():
        pytest.skip("trusted TypeScript parser is unavailable")
    file = tmp_path / "config.ts"
    source = (
        'const settings = { label: "猫",\r\n'
        "  retryCount: 2,\r\n"
        "  retryCount: 2,\r\n"
        "}; // keep this comment\r\n"
    )
    original = codecs.BOM_UTF8 + source.encode("utf-8")
    file.write_bytes(original)
    block = source_quality.analyze_source_quality(RepositoryIndex(tmp_path))
    item, = block.items
    assert item.rule_id == "JS_DUPLICATE_PROPERTY"
    assert [(row.file_path, row.line_start) for row in item.evidence] == [("config.ts", 3), ("config.ts", 2)]
    assert all("第 3 列" in row.detail for row in item.evidence)
    assert item.fixability == FIXABILITY_DIFF
    assert item.details["local_repair"] == "javascript_duplicate_property"
    assert "retryCount" not in str(item.to_dict())

    monkeypatch.setattr(sys, "argv", ["fix_source", str(file)])
    assert fix_source() == 0
    assert "-  retryCount: 2," in capsys.readouterr().out
    assert file.read_bytes() == original

    monkeypatch.setattr(sys, "argv", ["fix_source", str(file), "--apply"])
    assert fix_source() == 0
    repaired = codecs.BOM_UTF8 + source.replace("  retryCount: 2,\r\n  retryCount: 2,", "  retryCount: 2,").encode("utf-8")
    assert file.read_bytes() == repaired
    assert source_quality.analyze_source_quality(RepositoryIndex(tmp_path)).items == []


def test_gate_blocks_new_length_and_dependencies_and_all_confirmed_defects():
    path = "backend/app/core/config.py"
    limit = FUNCTION_LINE_LIMIT
    base = SourceAudit(lengths={path: [SourceIssue("LONG_FUNCTION", 5, 150, length=limit + 20)]})
    current = SourceAudit(lengths={path: [SourceIssue("LONG_FUNCTION", 10, 180, length=limit + 20)]})
    assert regressions(base, current) == []

    current.dependencies = _imports("from ..api import check\n", path)
    current.add(path, SourceIssue("PY_SYNTAX", 4, 4))
    current.add("frontend/lib/config.ts", SourceIssue("JS_DUPLICATE_PROPERTY", 5, 5))
    current.add(path, SourceIssue("LONG_FUNCTION", 15, 190, length=limit + 21))
    result = regressions(base, current)
    assert any("PY_SYNTAX" in violation for violation in result)
    assert "frontend/lib/config.ts:5 JS_DUPLICATE_PROPERTY" in result
    assert any("新增越层依赖 app.api" in violation for violation in result)
    assert any("函数长度退化" in violation for violation in result)


def test_gate_checks_local_runtime_imports_and_skips_type_only_imports():
    path = "backend/app/core/config.py"
    source = """from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from app.api.check import CancelResponse

def get_runner():
    from ..services import background_runner
    return background_runner
"""
    assert _imports(source, path) == {(path, "app.services"): 6}
