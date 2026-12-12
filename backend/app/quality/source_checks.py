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
    previous_line: int | None = None
    column: int | None = None
    previous_column: int | None = None


@dataclass(frozen=True, slots=True)
class AssertEdit:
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


def _shadowed_class_methods(node: ast.ClassDef) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Find plain method definitions that replace an earlier class binding."""
    if node.keywords:
        return
    seen: set[str] = set()
    for member in node.body:
        if not isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
            seen.clear()
            continue
        if member.decorator_list or member.type_params:
            seen.clear()
            continue

        # A class executes decorators, default values and some annotations
        # while defining methods. Avoid guessing about dynamically saved or
        # captured bindings when that code can see the class namespace.
        header = list(ast.walk(member.args))
        if member.returns is not None:
            header.extend(ast.walk(member.returns))
        if any(isinstance(part, ast.expr) and not isinstance(part, (ast.Name, ast.Constant)) for part in header):
            seen.clear()
            continue
        seen.difference_update(part.id for part in header if isinstance(part, ast.Name))
        if member.name in seen:
            yield member
        seen.add(member.name)


def _always_truthy_assert(node: ast.Assert) -> bool:
    return isinstance(node.test, ast.Tuple) and any(
        not isinstance(element, ast.Starred) for element in node.test.elts
    )


def _line_offsets(source: str) -> list[int]:
    # Python AST column offsets are UTF-8 bytes, including on non-UTF-8 files
    # decoded by the caller. Only physical source newlines start a new line.
    offsets = [0]
    for line in re.split(r"(?<=\n)|(?<=\r)(?!\n)", source):
        offsets.append(offsets[-1] + len(line.encode("utf-8")))
    return offsets


def _end_offset(node: ast.stmt | ast.expr, offsets: list[int]) -> int | None:
    if node.end_lineno is None or node.end_col_offset is None:
        return None
    return offsets[node.end_lineno - 1] + node.end_col_offset


def _assert_edit(node: ast.Assert, source: bytes, offsets: list[int]) -> AssertEdit | None:
    test = node.test
    if node.msg is not None or not isinstance(test, ast.Tuple) or len(test.elts) != 2:
        return None

    condition, message = test.elts
    if any(isinstance(element, ast.Starred) for element in test.elts):
        return None

    start = offsets[test.lineno - 1] + test.col_offset
    end = _end_offset(test, offsets)
    statement_end = _end_offset(node, offsets)
    condition_end = _end_offset(condition, offsets)
    message_end = _end_offset(message, offsets)
    if end is None or statement_end is None or condition_end is None or message_end is None:
        return None
    if not source[start:end].startswith(b"(") or not source[start:end].endswith(b")"):
        return None

    message_start = offsets[message.lineno - 1] + message.col_offset
    separator = source[condition_end:message_start]
    if not separator.lstrip().startswith(b","):
        return None
    tail = source[message_end:end - 1]
    if tail.lstrip().startswith(b","):
        tail = tail.replace(b",", b"", 1)

    # Give each original expression its own parentheses so implicit newline
    # continuation survives. Leave the whitespace and comments intact.
    replacement = (
        source[start:condition_end]
        + separator.replace(b",", b"), (", 1)
        + source[message_start:message_end]
        + tail
        + b")"
    )
    statement_start = offsets[node.lineno - 1] + node.col_offset
    try:
        statement = source[statement_start:start] + replacement + source[end:statement_end]
        candidate, = ast.parse(statement).body
    except (SyntaxError, ValueError):
        return None
    if (
        not isinstance(candidate, ast.Assert)
        or candidate.msg is None
        or ast.dump(candidate.test) != ast.dump(condition)
        or ast.dump(candidate.msg) != ast.dump(message)
    ):
        return None
    return AssertEdit(start, end, replacement)


def inspect_python(source: str) -> Iterator[SourceIssue]:
    try:
        tree = ast.parse(source)
        # The compiler validates scope and control flow without running code.
        compile(tree, "<source quality>", "exec", dont_inherit=True, optimize=1)
    except SyntaxError as error:
        line = max(1, error.lineno or 1)
        yield SourceIssue("PY_SYNTAX", line, max(line, error.end_lineno or line))
        return

    raw = source.encode("utf-8")
    offsets = _line_offsets(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and _always_truthy_assert(node):
            yield SourceIssue(
                "PY_ASSERT_TUPLE", node.lineno, node.end_lineno or node.lineno,
                editable=_assert_edit(node, raw, offsets) is not None,
            )
        elif isinstance(node, ast.Dict):
            for key in _duplicate_literal_keys(node):
                yield SourceIssue("PY_DUPLICATE_KEY", key.lineno, key.end_lineno or key.lineno)
        elif isinstance(node, ast.ClassDef):
            for member in _shadowed_class_methods(node):
                yield SourceIssue("PY_SHADOWED_METHOD", member.lineno, member.end_lineno or member.lineno)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
            length = node.end_lineno - node.lineno + 1
            if length > FUNCTION_LINE_LIMIT:
                yield SourceIssue("LONG_FUNCTION", node.lineno, node.end_lineno, length=length)


def repair_python_assertions(source: str) -> tuple[str, int]:
    """Rewrite verified tuple assertions and check the full source."""
    tree = ast.parse(source)
    raw = source.encode("utf-8")
    offsets = _line_offsets(source)
    edits = [
        edit
        for node in ast.walk(tree)
        if isinstance(node, ast.Assert) and _always_truthy_assert(node)
        and (edit := _assert_edit(node, raw, offsets)) is not None
    ]
    if not edits:
        return source, 0
    segments: list[bytes] = []
    offset = 0
    for edit in sorted(edits, key=lambda item: item.start):
        segments.extend((raw[offset:edit.start], edit.replacement))
        offset = edit.end
    segments.append(raw[offset:])
    repaired = b"".join(segments).decode("utf-8")
    # Compiling checks statement placement and scopes without running any code.
    compile(repaired, "<verified repair>", "exec", dont_inherit=True)
    remaining = sum(issue.rule == "PY_ASSERT_TUPLE" for issue in inspect_python(repaired))
    previous = sum(issue.rule == "PY_ASSERT_TUPLE" for issue in inspect_python(source))
    if previous - remaining != len(edits):
        raise ValueError("edited assertions failed verification")
    return repaired, len(edits)
