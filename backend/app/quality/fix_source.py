"""Preview or apply verified edits to an explicitly selected source file."""

from __future__ import annotations

import argparse
import codecs
import difflib
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from app.quality.analyzers.source_quality import repair_javascript_properties
from app.quality.source_checks import (
    JAVASCRIPT_SOURCE_SUFFIXES,
    MAX_SOURCE_FILE_BYTES,
    decode_python_source,
    repair_python_assertions,
)


def _apply(path: Path, original: bytes, repaired: bytes, mode: int) -> None:
    pending = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".vibecheck-", delete=False) as stream:
            pending = Path(stream.name)
            stream.write(repaired)
        pending.chmod(stat.S_IMODE(mode))
        if path.is_symlink():
            raise ValueError("文件内容已变化，请重新预览补丁。")
        with path.open("rb") as current:
            if current.read(len(original) + 1) != original:
                raise ValueError("文件内容已变化，请重新预览补丁。")
        pending.replace(path)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="预览 Python 元组断言或 JavaScript、TypeScript 重复属性的修复补丁。")
    parser.add_argument("file", type=Path, help="待修复的源文件")
    parser.add_argument("--apply", action="store_true", help="验证后写入源文件")
    args = parser.parse_args()
    path = args.file
    try:
        metadata = path.lstat()
        suffix = path.suffix.lower()
        if suffix not in JAVASCRIPT_SOURCE_SUFFIXES | {".py"} or not stat.S_ISREG(metadata.st_mode):
            parser.error("请指定普通的 Python、JavaScript 或 TypeScript 源文件。")
        with path.open("rb") as stream:
            original = stream.read(MAX_SOURCE_FILE_BYTES + 1)
        if len(original) > MAX_SOURCE_FILE_BYTES:
            parser.error("源文件超过 512 KiB，请先拆分文件。")
        if suffix == ".py":
            source, encoding = decode_python_source(original)
            repaired, count = repair_python_assertions(source)
        else:
            encoding = "utf-8-sig" if original.startswith(codecs.BOM_UTF8) else "utf-8"
            source = original.decode(encoding)
            repaired, count = repair_javascript_properties(source, suffix)
        if count == 0:
            print("此文件中没有可以验证的修复补丁。")
            return 0
        if args.apply:
            _apply(path, original, repaired.encode(encoding), metadata.st_mode)
            print(f"已修复并验证 {count} 处。")
        else:
            sys.stdout.writelines(difflib.unified_diff(
                source.splitlines(keepends=True), repaired.splitlines(keepends=True),
                fromfile=str(path), tofile=str(path),
            ))
        return 0
    except (OSError, SyntaxError, ValueError, RecursionError, subprocess.SubprocessError):
        print("未生成修复。请检查文件访问权限、编码、现有语法和所需解析器。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
