"""Deterministic source diagnostics and verifiable Python edits."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Hashable, Iterator
from dataclasses import dataclass

FUNCTION_LINE_LIMIT = 100
PYTHON_SOURCE_SUFFIXES = frozenset({".py", ".pyi"})
JAVASCRIPT_SOURCE_SUFFIXES = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
MAX_SOURCE_FILE_BYTES = 512 * 1024


@dataclass(frozen=True, slots=True)
class SourceIssue:
    rule: str
    line: int
    end_line: int
    length: int = 0
    diagnostic: int | None = None
    editable: bool = False


@dataclass(frozen=True, slots=True)
class AssertEdit:
    line: int
    start: int
    end: int
    replacement: bytes


def decode_python_source(content: bytes) -> tuple[str, str]:
    encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
    return content.decode(encoding), encoding


def _literal_key(node: ast.expr) -> Hashable:
    if isinstance(node, ast.Constant) and (
        node.value is None or node.value is Ellipsis
        or isinstance(node.value, (str, bytes, int, float, complex))
    ):
        return node.value
    if isinstance(node, ast.Tuple):
        return tuple(_literal_key(element) for element in node.elts)
    if isinstance(node, ast.UnaryOp) and isinstance(node.operand, ast.Constant):
        value = node.operand.value
        if isinstance(value, (int, float, complex)) and isinstance(node.op, (ast.UAdd, ast.USub)):
            return -value if isinstance(node.op, ast.USub) else +value
    raise ValueError("key is not a supported literal")


def _duplicate_literal_keys(node: ast.Dict) -> Iterator[ast.expr]:
    seen = set()
    for key in node.keys:
        if key is None:
            continue
        try:
            value = _literal_key(key)
        except ValueError:
            continue
        if value in seen:
            yield key
        seen.add(value)


def _always_truthy_assert(node: ast.Assert) -> bool:
    return isinstance(node.test, ast.Tuple) and any(
        not isinstance(element, ast.Starred) for element in node.test.elts
    )


def _physical_lines(source: str) -> list[str]:
    return re.split(r"(?<=\n)|(?<=\r)(?!\n)", source)


def _assert_edit(node: ast.Assert, lines: list[str]) -> AssertEdit | None:
    test = node.test
    if (
        node.msg is not None
        or not isinstance(test, ast.Tuple)
        or len(test.elts) != 2
        or test.end_lineno != test.lineno
        or node.end_lineno != node.lineno
        or node.end_col_offset is None
        or test.end_col_offset is None
    ):
        return None

    line = lines[test.lineno - 1].encode("utf-8")
    original = line[test.col_offset:test.end_col_offset]
    if not original.startswith(b"(") or not original.endswith(b")"):
        return None
    condition, message = test.elts
    if any(isinstance(element, ast.Starred) for element in test.elts):
        return None

    # Keep the original expressions and source formatting. The tuple is one
    # line, so splitting at its separator can preserve all surrounding text.
    separator_start = condition.end_col_offset
    if separator_start is None:
        return None
    tail_start = message.end_col_offset
    if tail_start is None:
        return None
    separator = line[separator_start:message.col_offset]
    tail = line[tail_start:test.end_col_offset - 1]
    if separator.strip() != b"," or tail.strip() not in {b"", b","}:
        return None
    replacement = (
        line[test.col_offset:separator_start]
        + separator.replace(b",", b"), (", 1)
        + line[message.col_offset:tail_start]
        + tail.replace(b",", b"", 1)
        + b")"
    )
    try:
        statement = line[node.col_offset:test.col_offset] + replacement + line[test.end_col_offset:node.end_col_offset]
        candidate = ast.parse(statement).body[0]
    except SyntaxError:
        return None
    if (
        not isinstance(candidate, ast.Assert)
        or candidate.msg is None
        or ast.dump(candidate.test) != ast.dump(condition)
        or ast.dump(candidate.msg) != ast.dump(message)
    ):
        return None
    return AssertEdit(test.lineno, test.col_offset, test.end_col_offset, replacement)


def inspect_python(source: str) -> Iterator[SourceIssue]:
    try:
        tree = ast.parse(source)
        # The compiler validates scope and control flow without running code.
        compile(tree, "<source quality>", "exec", dont_inherit=True, optimize=1)
    except SyntaxError as error:
        line = max(1, error.lineno or 1)
        yield SourceIssue("PY_SYNTAX", line, max(line, error.end_lineno or line))
        return

    lines = _physical_lines(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and _always_truthy_assert(node):
            yield SourceIssue(
                "PY_ASSERT_TUPLE", node.lineno, node.end_lineno or node.lineno,
                editable=_assert_edit(node, lines) is not None,
            )
        elif isinstance(node, ast.Dict):
            for key in _duplicate_literal_keys(node):
                yield SourceIssue("PY_DUPLICATE_KEY", key.lineno, key.end_lineno or key.lineno)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
            length = node.end_lineno - node.lineno + 1
            if length > FUNCTION_LINE_LIMIT:
                yield SourceIssue("LONG_FUNCTION", node.lineno, node.end_lineno, length=length)


def repair_python_assertions(source: str) -> tuple[str, int]:
    """Rewrite proven single-line tuple assertions and verify the full source."""
    tree = ast.parse(source)
    lines = _physical_lines(source)
    edits = [
        edit
        for node in ast.walk(tree)
        if isinstance(node, ast.Assert) and _always_truthy_assert(node)
        and (edit := _assert_edit(node, lines)) is not None
    ]
    for edit in sorted(edits, key=lambda item: (item.line, item.start), reverse=True):
        original = lines[edit.line - 1].encode("utf-8")
        lines[edit.line - 1] = (original[:edit.start] + edit.replacement + original[edit.end:]).decode("utf-8")

    repaired = "".join(lines)
    # Compiling checks statement placement and scopes without running any code.
    if edits:
        compile(repaired, "<verified repair>", "exec", dont_inherit=True)
        remaining = sum(issue.rule == "PY_ASSERT_TUPLE" for issue in inspect_python(repaired))
        previous = sum(issue.rule == "PY_ASSERT_TUPLE" for issue in inspect_python(source))
        if previous - remaining != len(edits):
            raise ValueError("edited assertions failed verification")
    return repaired, len(edits)
