"""Report bounded source diagnostics independently of runtime checks."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.quality.models import (
    CONFIDENCE_HIGH,
    DIMENSION_SOURCE_QUALITY,
    FIXABILITY_DIFF,
    FIXABILITY_REPORT,
    REASON_ANALYZER_ERROR,
    REASON_ANALYZER_TIMEOUT,
    REASON_ANALYZER_UNAVAILABLE,
    REASON_INPUT_MISSING,
    REASON_PARTIAL_ENUMERATION,
    REASON_RESULT_TRUNCATED,
    STATUS_COMPLETED,
    STATUS_NOT_APPLICABLE,
    STATUS_NOT_COMPLETED,
    STATUS_PARTIAL,
    QualityBlock,
    QualityEvidence,
    QualityItem,
)
from app.quality.repository_index import RepositoryIndex
from app.quality.source_checks import (
    FUNCTION_LINE_LIMIT,
    JAVASCRIPT_SOURCE_SUFFIXES,
    MAX_SOURCE_FILE_BYTES,
    PYTHON_SOURCE_SUFFIXES,
    SourceIssue,
    decode_python_source,
    inspect_python,
)

_NODE_SCRIPT = Path(__file__).with_name("frontend_analyzer") / "source-checks.mjs"
_MAX_SOURCE_BYTES = 12 * 1024 * 1024
_MAX_DIAGNOSTICS = 200
_RULE_TEXT = {
    "PY_SYNTAX": ("Python 源文件无法解析", "解释器无法加载该文件。", "修复语法后，运行项目对应的 Python 版本和测试。"),
    "JS_SYNTAX": ("JavaScript 或 TypeScript 源文件无法解析", "TypeScript 解析器在标记位置发现语法问题。", "用项目对应的工具链确认语法，再运行类型检查和构建。"),
    "JS_DUPLICATE_PROPERTY": ("对象属性重复定义", "后面的同名定义会覆盖先前的值或访问器。重复的原型声明会导致语法错误。", "核对要保留的值或改正属性名，再运行类型检查与相关测试。"),
    "PY_ASSERT_TUPLE": ("断言总是为真", "至少包含一个元素的元组恒为真，条件为假时也无法触发断言。", "把断言改为 assert 条件, 提示。加入条件为假时的回归测试。"),
    "PY_DUPLICATE_KEY": ("字典中重复定义键", "后面的值会覆盖前面同名或相等的键。", "确认预期值，合并或移除重复的键，再检查调用方。"),
    "PY_SHADOWED_METHOD": ("类中的同名方法被覆盖", "后定义的方法覆盖了同一类中的较早定义，可能导致其中一项测试或业务逻辑失效。", "确认两个方法的用途。需要同时保留时，使用不同名称并更新调用方。"),
    "LONG_FUNCTION": ("函数超过维护长度预算", "职责集中会增加理解和测试单个行为的成本。", "沿数据校验、业务决策和副作用边界拆分，保留已有行为测试。"),
}
_LOCAL_REPAIRS = {
    "PY_ASSERT_TUPLE": "python_tuple_assertion",
    "JS_DUPLICATE_PROPERTY": "javascript_duplicate_property",
}


def _run_javascript_checker(request: dict[str, Any], timeout: float) -> dict[str, Any]:
    node = shutil.which(settings.frontend_analyzer_node_bin)
    if node is None or not (_NODE_SCRIPT.parent / "node_modules/ts-morph").is_dir():
        raise FileNotFoundError("trusted TypeScript parser is unavailable")
    proc = subprocess.run(
        [node, f"--max-old-space-size={settings.frontend_analyzer_memory_mb}", str(_NODE_SCRIPT)],
        cwd=_NODE_SCRIPT.parent,
        env={"PATH": f"{Path(node).parent}:/usr/local/bin:/usr/bin:/bin"},
        input=json.dumps(request, ensure_ascii=False).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        check=True,
    )
    return json.loads(proc.stdout)


def inspect_javascript(
    files: list[tuple[str, str]], *, timeout: float, max_issues: int = _MAX_DIAGNOSTICS,
) -> tuple[list[tuple[int, SourceIssue]], int, bool]:
    report = _run_javascript_checker({
        "files": [{"suffix": suffix, "text": text} for suffix, text in files],
        "functionLineLimit": FUNCTION_LINE_LIMIT,
        "maxIssues": max_issues,
    }, timeout)
    issues = [
        (entry["index"], SourceIssue(
            rule=entry["rule"], line=entry["line"], end_line=entry["end_line"],
            length=entry.get("length", 0), diagnostic=entry.get("diagnostic"),
            editable=entry.get("editable", False), previous_line=entry.get("previous_line"),
            column=entry.get("column"), previous_column=entry.get("previous_column"),
        ))
        for entry in report["issues"]
    ]
    return issues, report["skipped"], report["truncated"]


def repair_javascript_properties(source: str, suffix: str) -> tuple[str, int]:
    """Return verified edits for an explicitly selected UTF-8 source file."""
    report = _run_javascript_checker({
        "files": [{"suffix": suffix, "text": source}],
        "repair": True,
    }, settings.quality_analyzer_timeout)
    return report["text"], report["count"]


def _quality_item(path: str, issue: SourceIssue, ordinal: int) -> QualityItem:
    title, impact, suggestion = _RULE_TEXT[issue.rule]
    details: dict[str, str | int | bool] = {}
    method = "源码语法树"
    detail = title
    if issue.length:
        detail = f"函数 {issue.length} 行，预算 {FUNCTION_LINE_LIMIT} 行。"
    if issue.diagnostic is not None:
        detail = f"TypeScript 解析诊断 TS{issue.diagnostic}。"
    if issue.column is not None:
        detail = f"{detail}位于第 {issue.column} 列。"
    if issue.editable:
        details["local_repair"] = _LOCAL_REPAIRS[issue.rule]
        suggestion = "可在本地预览修复补丁。核对补丁并运行相关测试，再应用变更。"
    evidence = [QualityEvidence(method, detail, path, issue.line, issue.end_line)]
    if issue.previous_line is not None:
        previous = "同一对象中先前的同名定义。"
        if issue.previous_column is not None:
            previous += f"位于第 {issue.previous_column} 列。"
        evidence.append(QualityEvidence(method, previous, path, issue.previous_line, issue.previous_line))
    item_key = hashlib.sha256(f"{path}\0{issue.rule}\0{ordinal}".encode()).hexdigest()[:18]
    return QualityItem(
        item_id=f"source-{item_key}", dimension=DIMENSION_SOURCE_QUALITY,
        rule_id=issue.rule, category="maintenance" if issue.length else "defect",
        conclusion=title, title=title, confidence=CONFIDENCE_HIGH,
        severity="P3" if issue.length else "P1" if issue.rule.endswith("_SYNTAX") else "P2",
        impact=impact, suggestion=suggestion,
        fixability=FIXABILITY_DIFF if issue.editable else FIXABILITY_REPORT,
        evidence=evidence,
        details=details,
    )


def analyze_source_quality(index: RepositoryIndex) -> QualityBlock:
    paths = index.by_suffix(*(PYTHON_SOURCE_SUFFIXES | JAVASCRIPT_SOURCE_SUFFIXES))
    block = QualityBlock(DIMENSION_SOURCE_QUALITY, STATUS_NOT_APPLICABLE)
    if not paths:
        block.reason_code = REASON_INPUT_MISSING
        block.reason_message = "未发现 Python、JavaScript 或 TypeScript 源文件。"
        block.conclusion = {"headline": "源码缺陷检查适用于 Python、JavaScript 和 TypeScript。"}
        return block

    max_file_bytes = min(index.max_file_size, MAX_SOURCE_FILE_BYTES)
    deadline = time.monotonic() + settings.quality_analyzer_timeout - 2
    remaining = _MAX_SOURCE_BYTES
    python_files = skipped = 0
    frontend_files: list[tuple[str, str, str]] = []
    defects: list[tuple[str, SourceIssue]] = []
    maintenance: list[tuple[str, SourceIssue]] = []
    truncated = False

    def collect(path: str, issue: SourceIssue) -> None:
        nonlocal truncated
        items = maintenance if issue.length else defects
        if len(items) < _MAX_DIAGNOSTICS:
            items.append((path, issue))
        else:
            truncated = True

    for entry in paths:
        if entry.size > remaining or time.monotonic() >= deadline:
            skipped += 1
            continue
        content = index.read_bytes(entry.rel_path, min(max_file_bytes, remaining))
        if content is None:
            skipped += 1
            continue
        remaining -= len(content)
        try:
            if entry.suffix in PYTHON_SOURCE_SUFFIXES:
                source, _ = decode_python_source(content)
                for issue in inspect_python(source):
                    collect(entry.rel_path, issue)
                python_files += 1
            else:
                frontend_files.append((entry.rel_path, entry.suffix, content.decode("utf-8-sig")))
        except (SyntaxError, UnicodeError, RecursionError):
            skipped += 1

    javascript_files = 0
    node_failure = None
    if frontend_files:
        try:
            files = [(suffix, text) for _, suffix, text in frontend_files]
            issues, unreadable, omitted = inspect_javascript(files, timeout=max(0.1, deadline - time.monotonic()))
            javascript_files = len(files) - unreadable
            skipped += unreadable
            truncated |= omitted
            for file_index, issue in issues:
                collect(frontend_files[file_index][0], issue)
        except FileNotFoundError:
            node_failure = REASON_ANALYZER_UNAVAILABLE
        except subprocess.TimeoutExpired:
            node_failure = REASON_ANALYZER_TIMEOUT
        except (OSError, subprocess.SubprocessError, ValueError):
            node_failure = REASON_ANALYZER_ERROR
        if node_failure is not None:
            skipped += len(frontend_files)

    found = sorted(defects, key=lambda row: (not row[1].rule.endswith("_SYNTAX"), row[0], row[1].line))
    found.extend(sorted(maintenance, key=lambda row: (-row[1].length, row[0], row[1].line)))
    max_items = min(_MAX_DIAGNOSTICS, settings.quality_max_items_per_block)
    truncated |= len(found) > max_items
    block.items = [_quality_item(path, issue, i) for i, (path, issue) in enumerate(found[:max_items])]
    block.truncated = truncated
    block.status = STATUS_COMPLETED
    if skipped or truncated:
        block.status = STATUS_PARTIAL if python_files + javascript_files else STATUS_NOT_COMPLETED
        block.reason_code = REASON_PARTIAL_ENUMERATION
        block.reason_message = "部分源文件超出预算、无法解码或未完成分析。"
    if node_failure is not None:
        block.reason_code = node_failure
        block.reason_message = "JavaScript 和 TypeScript 解析未完成。"
    if truncated:
        block.truncation_reason = "已达到源码缺陷明细上限。"
        if not skipped:
            block.reason_code = REASON_RESULT_TRUNCATED
            block.reason_message = block.truncation_reason

    block.conclusion = {
        "headline": "源码检查覆盖语法、可静态确认的缺陷和函数长度。",
        "counts": {"已检查 Python 文件": python_files, "已检查 JS/TS 文件": javascript_files, "未完整检查": skipped},
    }
    block.verification = {"checks_run": ["源码 AST"], "uncovered_risks": ["业务逻辑、构建、类型和运行测试需在项目环境中验证。"]}
    return block
