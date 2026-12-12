"""Encrypted task inputs shared through PostgreSQL by API and worker processes."""

from __future__ import annotations

import json
import logging
import os
import stat
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import insert, select
from sqlalchemy.engine import Row
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.safe_extract import ExtractionError, _validate_member_name
from app.db.models import TaskInputRow
from app.db.session import get_session_factory
from app.services.llm_user_config import USER_CONFIG_TTL_SECONDS, get_user_config

logger = logging.getLogger(__name__)
_UPLOAD = "upload"
_CREDENTIAL = "llm"
_BLOCK_BYTES = 1024 * 1024
_BATCH_ROWS = 8
_NONCE_BYTES = 12
_TAG_BYTES = 16


class TaskInputError(Exception):
    """The task input could not be authenticated or reconstructed."""


class _InputCipher:
    def __init__(self, task_id: str, kind: str):
        key = settings.task_handoff_key
        if key is None:
            raise TaskInputError("Task input encryption is unavailable")
        self._cipher = AESGCM(bytes.fromhex(key.get_secret_value()))
        self._context = f"vibecheck-task-input-v1:{task_id}:{kind}:".encode("ascii")

    def seal(self, position: int, data: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._cipher.encrypt(nonce, data, self._context + str(position).encode("ascii"))

    def open(self, position: int, sealed: bytes) -> bytes:
        if len(sealed) > _BLOCK_BYTES + _NONCE_BYTES + _TAG_BYTES:
            raise TaskInputError("Task input block exceeds its bound")
        nonce, ciphertext = sealed[:_NONCE_BYTES], sealed[_NONCE_BYTES:]
        try:
            return self._cipher.decrypt(nonce, ciphertext, self._context + str(position).encode("ascii"))
        except (InvalidTag, ValueError):
            raise TaskInputError("Task input authentication failed") from None


def _upload_parts(source: Path) -> Iterator[bytes]:
    """Yield each entry's metadata, its bounded data blocks and the end marker."""
    if not source.is_dir():
        raise TaskInputError("Validated task source is missing")
    for path in source.rglob("*"):
        info = path.lstat()
        name = path.relative_to(source).as_posix()
        if stat.S_ISDIR(info.st_mode):
            yield json.dumps((name, None)).encode("ascii")
        elif stat.S_ISREG(info.st_mode):
            yield json.dumps((name, info.st_size)).encode("ascii")
            with path.open("rb") as stream:
                while block := stream.read(_BLOCK_BYTES):
                    yield block
        else:
            raise TaskInputError("Task upload contains an unsupported entry")
    yield b""


async def store_task_upload(session: AsyncSession, task_id: str, source: Path) -> None:
    """Write encrypted parts in bounded batches inside the admission transaction."""
    cipher = _InputCipher(task_id, _UPLOAD)
    rows = []
    for position, data in enumerate(_upload_parts(source)):
        rows.append({
            "task_id": task_id, "kind": _UPLOAD, "position": position,
            "ciphertext": cipher.seal(position, data),
        })
        if len(rows) == _BATCH_ROWS:
            await session.execute(insert(TaskInputRow), rows)
            rows.clear()
    if rows:
        await session.execute(insert(TaskInputRow), rows)


def _entry(block: bytes) -> tuple[Path, int | None]:
    try:
        name, size = json.loads(block)
        if not isinstance(name, str) or _validate_member_name(name) != name:
            raise ValueError
        relative = Path(name)
        if not relative.parts or relative.as_posix() != name:
            raise ValueError
        if size is not None and (type(size) is not int or not 0 <= size <= settings.max_single_file_size):
            raise ValueError
    except (ExtractionError, TypeError, ValueError, RecursionError):
        raise TaskInputError("Task upload entry is invalid") from None
    return relative, size


async def _write_file(path: Path, size: int, parts: AsyncIterator[bytes]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        remaining = size
        while remaining:
            expected = min(remaining, _BLOCK_BYTES)
            block = await anext(parts, None)
            if block is None or len(block) != expected:
                raise TaskInputError("Task upload file is incomplete")
            stream.write(block)
            remaining -= expected


async def _restore(parts: AsyncIterator[bytes], destination: Path) -> bool:
    block = await anext(parts, None)
    if block is None:
        return False
    destination.mkdir(mode=0o700, parents=True)
    count = total = 0
    while block:
        relative, size = _entry(block)
        target = destination / relative
        if size is None:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            count += 1
            total += size
            if count > settings.max_file_count or total > settings.max_extracted_total_size:
                raise TaskInputError("Task upload exceeds its bound")
            await _write_file(target, size, parts)
        block = await anext(parts, None)
        if block is None:
            raise TaskInputError("Task upload is missing its end marker")
    if await anext(parts, None) is not None:
        raise TaskInputError("Task upload has data after its end marker")
    return True


async def _decrypt_parts(rows: AsyncIterator[Row[tuple[int, bytes]]], cipher: _InputCipher) -> AsyncIterator[bytes]:
    expected = 0
    async for row in rows:
        position, ciphertext = row._tuple()
        if position != expected:
            raise TaskInputError("Task upload parts are out of sequence")
        yield cipher.open(position, ciphertext)
        expected += 1


async def restore_task_upload(task_id: str, destination: Path) -> bool:
    """Restore a complete upload into an empty worker-local directory."""
    cipher = _InputCipher(task_id, _UPLOAD)
    async with get_session_factory()() as session:
        result = await session.stream(
            select(TaskInputRow.position, TaskInputRow.ciphertext)
            .where(TaskInputRow.task_id == task_id, TaskInputRow.kind == _UPLOAD)
            .order_by(TaskInputRow.position)
            .execution_options(yield_per=_BATCH_ROWS)
        )
        try:
            return await _restore(_decrypt_parts(result, cipher), destination)
        finally:
            await result.close()


def add_task_credentials(session: AsyncSession, task_id: str, config: dict[str, str]) -> None:
    payload = json.dumps(config).encode("ascii")
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=USER_CONFIG_TTL_SECONDS)
    session.add(TaskInputRow(
        task_id=task_id, kind=_CREDENTIAL, position=0,
        ciphertext=_InputCipher(task_id, _CREDENTIAL).seal(0, payload), expires_at=expires_at,
    ))


async def load_task_credentials(task_id: str) -> dict[str, str] | None:
    if settings.task_handoff_key is None:
        return get_user_config(task_id)
    try:
        async with get_session_factory()() as session:
            sealed = await session.scalar(
                select(TaskInputRow.ciphertext).where(
                    TaskInputRow.task_id == task_id, TaskInputRow.kind == _CREDENTIAL,
                    TaskInputRow.position == 0, TaskInputRow.expires_at > datetime.now(timezone.utc),
                )
            )
        if sealed is not None:
            config = json.loads(_InputCipher(task_id, _CREDENTIAL).open(0, sealed))
            if isinstance(config, dict) and all(isinstance(config.get(key), str) for key in ("api_key", "base_url", "model")):
                return config
            raise TaskInputError("Invalid task LLM config")
    except (SQLAlchemyError, TaskInputError, ValueError):
        logger.warning("Could not load task LLM credentials for task %s", task_id)
        return None
    return get_user_config(task_id)
