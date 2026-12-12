"""Temporary per-task credentials in process memory or a private tmpfs."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import tempfile
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from app.core.task_handoff import credential_root

logger = logging.getLogger(__name__)

# Safety net: drop entries older than this even if the task never finishes.
USER_CONFIG_TTL_SECONDS = 4 * 3600

# --- Validation limits ---
_MAX_API_KEY_CHARS = 1000
_MAX_BASE_URL_CHARS = 500
_MAX_MODEL_CHARS = 200

# A public API endpoint is at least two labels with an alphabetic top-level
# label. This also rejects decimal/hex octet encodings such as 2130706433 and
# 0x7f.0.0.1, and dotless container names such as "postgres".
_HOSTNAME_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"(?:{_HOSTNAME_LABEL}\.)+[a-z]{{2,63}}")

# RFC 6762 / RFC 6761 names that never identify a public service.
_RESERVED_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".cluster.local",
    ".home.arpa",
    ".onion",
)

_LOCK = threading.Lock()
_STORE: dict[str, dict] = {}


class TaskCredentialError(Exception):
    """Temporary credentials could not be staged for the worker."""


def _credential_file(root: Path, task_id: str) -> Path:
    return root / f"{uuid.UUID(task_id)}.json"


def _write_shared_config(root: Path, task_id: str, config: dict[str, str]) -> None:
    staged = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".credential-", dir=root, delete=False) as stream:
            staged = Path(stream.name)
            json.dump(config, stream, ensure_ascii=False)
        staged.replace(_credential_file(root, task_id))
    except (OSError, ValueError):
        raise TaskCredentialError("temporary credentials could not be staged") from None
    finally:
        if staged is not None:
            try:
                staged.unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not remove temporary credential staging file")


def _read_shared_config(path: Path) -> dict[str, str] | None:
    try:
        with path.open("rb") as stream:
            if time.time() - os.fstat(stream.fileno()).st_mtime > USER_CONFIG_TTL_SECONDS:
                return None
            value = json.loads(stream.read(16_384))
        fields = ("api_key", "base_url", "model")
        if isinstance(value, dict) and all(isinstance(value.get(field), str) for field in fields):
            return {field: value[field] for field in fields}
    except (OSError, ValueError):
        pass
    return None


def prune_shared_credentials() -> int:
    """Expire shared entries and count live task configurations."""
    root = credential_root()
    if root is None:
        return 0
    live = 0
    for pattern in ("*.json", ".credential-*"):
        for path in root.glob(pattern):
            try:
                if time.time() - path.lstat().st_mtime > USER_CONFIG_TTL_SECONDS:
                    path.unlink()
                elif pattern == "*.json":
                    live += 1
            except OSError:
                continue
    return live


def _prune_locked() -> None:
    """Drop expired entries. Caller MUST hold _LOCK."""
    now = time.monotonic()
    expired = [
        task_id
        for task_id, cfg in _STORE.items()
        if now - cfg["_created"] > USER_CONFIG_TTL_SECONDS
    ]
    for task_id in expired:
        del _STORE[task_id]


def _valid_base_url(raw: str) -> bool:
    """A user-supplied base URL must be a public HTTPS API endpoint.

    The caller controls this URL and the worker fetches it from inside the
    deployment network, so it is an SSRF surface: an operator's own
    ``llm_base_url`` may point anywhere, but a browser-supplied header may not.

    Enforced here (deterministic, no DNS): HTTPS only, no embedded
    credentials, a real dotted hostname, and no address in a non-global range.
    Obfuscated forms (``2130706433``, ``0x7f.0.0.1``) fall out of the hostname
    shape check. Names that *resolve* to an internal address are handled at
    request time by :func:`resolve_public_addresses`.
    """
    if len(raw) > _MAX_BASE_URL_CHARS:
        return False
    if "@" in raw:
        # Embedded credentials are forbidden (defense in depth: the key itself
        # is sent via the Authorization header, never in the URL).
        return False
    if not raw.lower().startswith("https://"):
        return False
    try:
        parsed = urlsplit(raw)
        if parsed.port == 0 or parsed.query or parsed.fragment:
            return False
    except ValueError:
        return False
    host = parsed.hostname
    if not host or not _HOSTNAME_RE.fullmatch(host):
        return False
    return not host.endswith(_RESERVED_HOST_SUFFIXES)


def resolve_public_addresses(raw: str) -> tuple[str, ...]:
    """Return the verified connection addresses for an eligible HTTPS URL."""
    if not _valid_base_url(raw):
        return ()
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname
        if not host:
            return ()
        records = socket.getaddrinfo(host, parsed.port or 443)
    except (OSError, ValueError):
        return ()
    addresses: dict[str, None] = {}
    for record in records:
        try:
            resolved = ipaddress.ip_address(record[4][0])
        except ValueError:
            return ()
        if isinstance(resolved, ipaddress.IPv6Address) and resolved.ipv4_mapped:
            resolved = resolved.ipv4_mapped
        if not resolved.is_global or resolved.is_multicast or resolved.is_reserved:
            return ()
        addresses[str(resolved)] = None
    return tuple(addresses)


def validate_user_config(
    task_id: str,
    api_key: str | None,
    base_url: str | None,
    model: str | None,
) -> dict[str, str] | None:
    """Normalize the headers and accept only the fields allowed for tasks."""
    api_key = (api_key or "").strip()
    base_url = (base_url or "").strip()
    model = (model or "").strip()

    if not (api_key or base_url or model):
        return None
    if len(api_key) > _MAX_API_KEY_CHARS or len(model) > _MAX_MODEL_CHARS:
        logger.warning("User LLM config rejected for task %s", task_id)
        return None
    if base_url and not _valid_base_url(base_url):
        logger.warning("User LLM base URL rejected for task %s", task_id)
        return None

    return {"api_key": api_key, "base_url": base_url, "model": model}


def store_user_config(
    task_id: str,
    api_key: str | None,
    base_url: str | None,
    model: str | None,
) -> bool:
    """Stage a local override and return whether all its fields are present."""
    config = validate_user_config(task_id, api_key, base_url, model)
    if config is None:
        return False
    root = credential_root()
    if root is not None:
        _write_shared_config(root, task_id, config)
    else:
        with _LOCK:
            _prune_locked()
            _STORE[task_id] = {**config, "_created": time.monotonic()}
    return all(config.values())


def get_user_config(task_id: str) -> dict | None:
    """Return the stored user config for a task, or None.

    Returns a copy with the private "_created" key removed. Never raises.
    """
    root = credential_root()
    if root is not None:
        try:
            return _read_shared_config(_credential_file(root, task_id))
        except ValueError:
            return None
    with _LOCK:
        _prune_locked()
        entry = _STORE.get(task_id)
        if entry is None:
            return None
        return {
            "api_key": entry["api_key"],
            "base_url": entry["base_url"],
            "model": entry["model"],
        }


def pop_user_config(task_id: str) -> dict | None:
    """Remove and return the stored user config for a task.

    Called by the background runner when a task finishes (success or
    failure) so credentials never outlive the task.
    """
    root = credential_root()
    if root is not None:
        try:
            path = _credential_file(root, task_id)
            config = _read_shared_config(path)
            path.unlink(missing_ok=True)
            return config
        except (OSError, ValueError):
            return None
    with _LOCK:
        _prune_locked()
        entry = _STORE.pop(task_id, None)
        if entry is None:
            return None
        return {
            "api_key": entry["api_key"],
            "base_url": entry["base_url"],
            "model": entry["model"],
        }


def clear_user_configs() -> None:
    """Drop all stored configs — for testing only."""
    with _LOCK:
        _STORE.clear()


def count_user_configs() -> int:
    """Number of live entries across the configured store."""
    if credential_root() is not None:
        return prune_shared_credentials()
    with _LOCK:
        _prune_locked()
        return len(_STORE)
