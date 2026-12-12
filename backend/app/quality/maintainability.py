"""Compare the platform's source quality against the target Git revision."""

from __future__ import annotations

import argparse
import ast
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from importlib.util import resolve_name
from pathlib import Path, PurePosixPath

from app.quality.analyzers.source_quality import inspect_javascript
from app.quality.source_checks import (
    JAVASCRIPT_SOURCE_SUFFIXES,
    MAX_SOURCE_FILE_BYTES,
    PYTHON_SOURCE_SUFFIXES,
    SourceIssue,
    decode_python_source,
    inspect_python,
)

_ROOTS = ("backend/app", "frontend/app", "frontend/components", "frontend/hooks", "frontend/lib")
_FORBIDDEN_LAYERS = {
    "core": {"api", "db", "quality", "scanner", "services"},
    "scanner": {"api", "db", "services"},
    "quality": {"api", "db", "services"},
    "db": {"api"},
    "services": {"api"},
}


@dataclass(slots=True)
class SourceAudit:
    defects: list[str] = field(default_factory=list)
    lengths: dict[str, list[SourceIssue]] = field(default_factory=dict)
    dependencies: dict[tuple[str, str], int] = field(default_factory=dict)

    def add(self, path: str, issue: SourceIssue) -> None:
        if issue.length:
            self.lengths.setdefault(path, []).append(issue)
        else:
            self.defects.append(f"{path}:{issue.line} {issue.rule}")


def _git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL)


def _sources(root: Path, revision: str | None):
    if revision is None:
        entries = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *_ROOTS)
    else:
        entries = _git(root, "ls-tree", "-rz", "--name-only", revision, "--", *_ROOTS)

    for name in sorted(set(entries.decode("utf-8").split("\0"))):
        suffix = PurePosixPath(name).suffix.lower()
        if suffix not in PYTHON_SOURCE_SUFFIXES | JAVASCRIPT_SOURCE_SUFFIXES:
            continue
        if revision is None:
            path = root / name
            if not path.is_file():
                continue
            if path.is_symlink():
                raise ValueError(f"源文件必须位于项目内。{name}")
            with path.open("rb") as stream:
                data = stream.read(MAX_SOURCE_FILE_BYTES + 1)
        else:
            data = _git(root, "show", f"{revision}:{name}")
        if len(data) > MAX_SOURCE_FILE_BYTES:
            raise ValueError(f"源文件超出检查容量。{name}")
        yield name, suffix, data


def _runtime_imports(source: str) -> Iterator[ast.Import | ast.ImportFrom]:
    pending: list[ast.AST] = [ast.parse(source)]
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node
        elif isinstance(node, ast.If) and ast.unparse(node.test) in {"TYPE_CHECKING", "typing.TYPE_CHECKING"}:
            pending.extend(reversed(node.orelse))
        else:
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _imports(source: str, path: str) -> dict[tuple[str, str], int]:
    parts = PurePosixPath(path).parts
    if len(parts) < 4 or parts[2] not in _FORBIDDEN_LAYERS:
        return {}
    forbidden = _FORBIDDEN_LAYERS[parts[2]]
    package = ".".join(parts[1:-1])
    violations: dict[tuple[str, str], int] = {}

    for instruction in _runtime_imports(source):
        if isinstance(instruction, ast.Import):
            imported = [alias.name for alias in instruction.names]
        else:
            module = instruction.module or ""
            if instruction.level:
                module = resolve_name("." * instruction.level + module, package)
            imported = [module]
            if module == "app":
                imported = [f"app.{alias.name}" for alias in instruction.names]
        for module in imported:
            target = module.split(".", 2)
            if len(target) >= 2 and target[0] == "app" and target[1] in forbidden:
                violations.setdefault((path, module), instruction.lineno)
    return violations


def audit(root: Path, revision: str | None) -> SourceAudit:
    report = SourceAudit()
    javascript: list[tuple[str, str, str]] = []
    for name, suffix, data in _sources(root, revision):
        if suffix in PYTHON_SOURCE_SUFFIXES:
            source, _ = decode_python_source(data)
            issues = list(inspect_python(source))
            for issue in issues:
                report.add(name, issue)
            if not any(issue.rule == "PY_SYNTAX" for issue in issues):
                report.dependencies.update(_imports(source, name))
        else:
            javascript.append((name, suffix, data.decode("utf-8-sig")))
    if javascript:
        inputs = [(suffix, source) for _, suffix, source in javascript]
        diagnostics, skipped, truncated = inspect_javascript(inputs, timeout=45, max_issues=5000)
        if skipped or truncated:
            raise ValueError("JavaScript 和 TypeScript 门禁检查不完整。")
        for file_index, issue in diagnostics:
            report.add(javascript[file_index][0], issue)
    return report


def regressions(base: SourceAudit, current: SourceAudit) -> list[str]:
    violations = list(current.defects)
    for path, entries in current.lengths.items():
        old = sorted((issue.length for issue in base.lengths.get(path, [])), reverse=True)
        for offset, issue in enumerate(sorted(entries, key=lambda row: -row.length)):
            if offset >= len(old) or issue.length > old[offset]:
                previous = old[offset] if offset < len(old) else 0
                violations.append(f"{path}:{issue.line} 函数长度退化（{previous} → {issue.length} 行）")
    for (path, module), line in current.dependencies.items():
        if (path, module) not in base.dependencies:
            violations.append(f"{path}:{line} 新增越层依赖 {module}")
    return sorted(violations)


def main() -> int:
    parser = argparse.ArgumentParser(description="检查本项目的源码缺陷和维护性退化。")
    parser.add_argument("base", help="用作比较基线的 Git 提交")
    args = parser.parse_args()
    try:
        root = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel").decode().strip())
        revision = _git(root, "rev-parse", "--verify", "--end-of-options", f"{args.base}^{{commit}}").decode().strip()
        violations = regressions(audit(root, revision), audit(root, None))
    except (ImportError, OSError, SyntaxError, ValueError, subprocess.SubprocessError):
        print("质量门禁无法完成。请检查基线提交、源文件和解析器。", file=sys.stderr)
        return 2
    if violations:
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("源码缺陷与维护性门禁通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
