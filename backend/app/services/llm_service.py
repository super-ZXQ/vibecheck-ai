"""LLM analysis service — generates plain-language explanations for non-blocking findings.

SECURITY:
- Reads ONLY from persisted scan_results (already desensitized by P0-5).
- Sends ONLY snippet_masked, file_path (POSIX relative), rule_id, and
  rule_name to the LLM. NEVER sends raw secrets, absolute paths,
  repo_url, or blocking findings (R001-R005).
- LLM failures are NON-BLOCKING: the task still completes with
  fallback templates.
- All output string fields pass through mask_untrusted_text as a
  second defensive desensitization pass.
- No LLM API key or base_url is ever logged or persisted.

NON-BLOCKING CONTRACT:
- generate_and_save_llm_analysis() NEVER raises to the caller.
- On any failure, it persists a fallback-only result and returns.
- The background runner does NOT need to catch exceptions from this module.
- Assessment scoring (P0-6) is completely independent and unaffected.

ASYNC:
- generate_and_save_llm_analysis() is synchronous (DB writes and LLM HTTP
  calls). Callers MUST wrap it in asyncio.to_thread().
- get_llm_analysis_async() is awaitable and is what request handlers use.
"""

from __future__ import annotations

import http.client
import json
import logging
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.security.desensitize import mask_untrusted_text
from app.db.database import _get_connection, init_db, now_iso
from app.services.llm_fallback_templates import (
    GENERIC_FALLBACK,
    get_fallback_template,
)
from app.services.llm_user_config import resolve_public_addresses

logger = logging.getLogger(__name__)

# --- Constants ---

SCHEMA_VERSION = 1
LLM_ANALYSIS_SCOPE = "non_blocking_findings"

# Rule IDs that are BLOCKING and must NEVER be sent to LLM.
_BLOCKING_RULE_PREFIXES: frozenset[str] = frozenset({
    "R001_", "R002_", "R003_", "R004_", "R005_",
})

# Maximum characters for snippet_masked sent to LLM (defense in depth).
_MAX_SNIPPET_CHARS = 500


# ---------------------------------------------------------------------------
# --- Exception classes ---
# ---------------------------------------------------------------------------

class LLMAnalysisPersistError(Exception):
    """PostgreSQL persistence failure for LLM analysis."""


class LLMAnalysisTooLargeError(Exception):
    """LLM analysis result exceeds size limit."""


# ---------------------------------------------------------------------------
# --- Public: availability check ---
# ---------------------------------------------------------------------------

def get_llm_analysis_available(task_id: str) -> bool:
    """Lightweight check for status polling — True if analysis exists."""
    from app.services.result_repository import get_llm_analysis_available_sync

    init_db()
    return get_llm_analysis_available_sync(task_id)


# ---------------------------------------------------------------------------
# --- Finding extraction ---
# ---------------------------------------------------------------------------

def _is_blocking_finding(rule_id: str) -> bool:
    """Check if a finding is blocking (R001-R005) and must not be sent to LLM."""
    return any(rule_id.startswith(prefix) for prefix in _BLOCKING_RULE_PREFIXES)


def _extract_non_blocking_findings(scan_result: dict) -> list[dict]:
    """Extract non-blocking findings from a persisted scan result dict.

    Filters out:
    - Blocking findings (R001-R005) — never sent to LLM.
    - Findings without a valid rule_id.

    Returns a list of finding dicts, limited to
    settings.llm_max_findings_per_task entries (highest severity first).
    """
    findings = scan_result.get("findings", [])
    if not isinstance(findings, list):
        return []

    non_blocking: list[dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        rule_id = f.get("rule_id", "")
        if not rule_id or not isinstance(rule_id, str):
            continue
        if _is_blocking_finding(rule_id):
            continue
        non_blocking.append(f)

    # Sort by severity (critical > high > medium > low > info) to
    # prioritize higher-severity findings for LLM analysis.
    _severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    non_blocking.sort(
        key=lambda f: _severity_order.get(
            f.get("severity", "low"), 4
        )
    )

    max_findings = settings.llm_max_findings_per_task
    if len(non_blocking) > max_findings:
        non_blocking = non_blocking[:max_findings]

    return non_blocking


# ---------------------------------------------------------------------------
# --- LLM prompt building ---
# ---------------------------------------------------------------------------

def _build_llm_prompt(finding: dict) -> str:
    """Build a safe LLM prompt for a single non-blocking finding.

    Only sends:
    - rule_id, rule_name (machine-readable identifiers)
    - file_path (POSIX relative path, already desensitized)
    - snippet_masked (already desensitized by scanner)
    - description (already desensitized by scanner)

    NEVER sends: raw secrets, absolute paths, repo_url, blocking findings.
    """
    rule_id = finding.get("rule_id", "")
    rule_name = finding.get("rule_name", "")
    file_path = finding.get("file_path", "")
    snippet = finding.get("snippet_masked", "")
    description = finding.get("description", "")
    severity = finding.get("severity", "")

    # Defense in depth: truncate snippet to prevent oversized prompts.
    if len(snippet) > _MAX_SNIPPET_CHARS:
        snippet = snippet[:_MAX_SNIPPET_CHARS] + "..."

    prompt = (
        f"你是一位代码安全与质量分析专家。请分析以下代码问题并生成"
        f"通俗解释和修复指令。\n\n"
        f"规则ID: {rule_id}\n"
        f"规则名称: {rule_name}\n"
        f"严重级别: {severity}\n"
        f"文件路径: {file_path}\n"
        f"问题描述: {description}\n"
        f"代码片段(已脱敏):\n{snippet}\n\n"
        f"请以JSON格式返回，包含以下字段:\n"
        f'{{"explanation": "用通俗语言解释这个问题为什么是个问题",'
        f' "instruction": "给出具体的修复步骤"}}\n'
        f"要求:\n"
        f"1. explanation 不超过{settings.llm_max_explanation_chars}字\n"
        f"2. instruction 不超过{settings.llm_max_instruction_chars}字\n"
        f"3. 只返回JSON，不要包含其他内容\n"
        f"4. 不要泄露任何敏感信息\n"
    )
    return prompt


# ---------------------------------------------------------------------------
# --- LLM API call ---
# ---------------------------------------------------------------------------

def _resolve_llm_config(user_config: dict | None) -> tuple[bool, str, str, str]:
    """Resolve which LLM configuration to use.

    A COMPLETE user config (api_key + base_url + model all non-empty)
    takes precedence over the server-side settings, so a caller can use
    their own credentials even when the server LLM is disabled. A partial
    user config is ignored and the server-side settings apply.

    Returns (enabled, api_key, base_url, model). Values are never logged.
    """
    if user_config:
        api_key = (user_config.get("api_key") or "").strip()
        base_url = (user_config.get("base_url") or "").strip()
        model = (user_config.get("model") or "").strip()
        if api_key and base_url and model:
            return True, api_key, base_url, model

    return (
        settings.llm_enabled,
        settings.llm_api_key or "",
        settings.llm_base_url or "",
        settings.llm_model or "",
    )


def _base_url_is_user_supplied(user_config: dict | None, base_url: str) -> bool:
    """True when the winning base URL came from a request header.

    Server-side ``llm_base_url`` is operator-trusted and may be a private
    gateway; a header-supplied one is attacker-controlled and must not be able
    to reach it.
    """
    if not user_config or not base_url:
        return False
    return bool(
        (user_config.get("api_key") or "").strip()
        and (user_config.get("model") or "").strip()
        and (user_config.get("base_url") or "").strip() == base_url
    )


def _normalize_llm_endpoint(raw: str) -> str:
    """Normalize a base URL to a full /chat/completions endpoint.

    Accepts a bare prefix (https://api.deepseek.com or https://host/v1)
    or the full endpoint (…/chat/completions) and always returns the
    full endpoint, since urllib requests the URL as-is.
    """
    url = raw.strip().rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    return f"{url}/chat/completions"


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    """Dial only the approved addresses, with TLS verified for the URL host."""

    def __init__(
        self, host: str, port: int, addresses: tuple[str, ...], timeout: float
    ) -> None:
        self._tls_context = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=self._tls_context)
        self._addresses = addresses
        self._connect_timeout = timeout

    def connect(self) -> None:
        deadline = time.monotonic() + self._connect_timeout
        last_error: OSError | None = None
        for address in self._addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                connection = socket.create_connection((address, self.port), remaining)
            except OSError as error:
                last_error = error
                continue
            try:
                self.sock = self._tls_context.wrap_socket(connection, server_hostname=self.host)
            except BaseException:
                connection.close()
                raise
            self.sock.settimeout(self._connect_timeout)
            return
        raise TimeoutError("Unable to connect to the user LLM endpoint") from last_error


def _request_public_llm(
    endpoint: str,
    addresses: tuple[str, ...],
    headers: dict[str, str],
    body: bytes,
    timeout: float,
) -> tuple[int, bytes]:
    target = urlsplit(endpoint)
    assert target.hostname is not None
    connection = _PublicHTTPSConnection(target.hostname, target.port or 443, addresses, timeout)
    try:
        # http.client sends only this request, without accepting proxy settings
        # from the environment or following any redirect.
        connection.request("POST", target.path, body=body, headers=headers)
        with connection.getresponse() as response:
            payload = response.read() if 200 <= response.status < 300 else b""
            return response.status, payload
    finally:
        connection.close()


def _call_llm_api(
    prompt: str,
    user_config: dict | None = None,
    *,
    max_attempts: int | None = None,
    timeout_seconds: float | None = None,
) -> str | None:
    """Call the LLM API and return the response text.

    Returns None on any failure (network error, timeout, auth error).
    Never raises — failures are logged and return None.

    A complete user_config (api_key/base_url/model) overrides the
    server-side settings for this call only.

    ``max_attempts``/``timeout_seconds`` let latency-bounded callers
    (quality checks) use a single short attempt without changing the
    default scanner behaviour.
    """
    enabled, api_key, base_url, model = _resolve_llm_config(user_config)
    if not enabled:
        return None
    if not base_url:
        logger.warning("LLM enabled but llm_base_url not configured")
        return None
    if not api_key:
        logger.warning("LLM enabled but llm_api_key not configured")
        return None
    if not model:
        logger.warning("LLM enabled but llm_model not configured")
        return None

    endpoint = _normalize_llm_endpoint(base_url)
    user_endpoint = _base_url_is_user_supplied(user_config, base_url)
    addresses = resolve_public_addresses(base_url) if user_endpoint else ()
    if user_endpoint and not addresses:
        logger.warning("User LLM base URL did not resolve to a public host")
        return None

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "user", "content": prompt},
        ],
        "max_tokens": 1024,
        "temperature": 0.3,
    }).encode("utf-8")

    attempts = (
        settings.llm_max_retries + 1 if max_attempts is None else max(1, max_attempts)
    )
    request_timeout = (
        settings.llm_timeout if timeout_seconds is None else max(1.0, timeout_seconds)
    )
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            if user_endpoint:
                code, payload = _request_public_llm(endpoint, addresses, headers, body, request_timeout)
                if not 200 <= code < 300:
                    logger.warning("User LLM API returned HTTP %d", code)
                    if code >= 500:
                        continue
                    return None
            else:
                req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                    if urlsplit(resp.geturl()).hostname != urlsplit(endpoint).hostname:
                        logger.warning("LLM endpoint redirected to a different host")
                        return None
                    payload = resp.read()
            response_data = json.loads(payload.decode("utf-8"))
            choices = response_data.get("choices", [])
            if choices:
                return choices[0].get("message", {}).get("content", "")
            return None
        except urllib.error.HTTPError as e:
            last_error = e
            # 4xx errors are not retryable.
            if 400 <= e.code < 500:
                logger.warning(
                    "LLM API returned HTTP %d (non-retryable)", e.code
                )
                return None
            # 5xx errors are retryable.
            logger.warning(
                "LLM API returned HTTP %d (attempt %d)", e.code, attempt + 1
            )
        except (OSError, http.client.HTTPException) as e:
            last_error = e
            logger.warning(
                "LLM API request failed (attempt %d): %s",
                attempt + 1, type(e).__name__,
            )
        except Exception as e:
            # Catch-all: never raise to caller.
            last_error = e
            logger.warning(
                "LLM API unexpected error (attempt %d): %s",
                attempt + 1, type(e).__name__,
            )

    if last_error is not None:
        logger.warning(
            "LLM API call exhausted retries: %s", type(last_error).__name__
        )
    return None


# ---------------------------------------------------------------------------
# --- LLM response parsing ---
# ---------------------------------------------------------------------------

def _parse_llm_response(content: str) -> dict | None:
    """Parse the LLM response text into a dict with explanation and instruction.

    Returns None if parsing fails or the response is invalid.
    Never raises.
    """
    if not content or not isinstance(content, str):
        return None

    # Strip markdown code fences if present.
    text = content.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first line (```json or ```)
        lines = lines[1:]
        # Remove last line if it's just ```
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        logger.warning("LLM response is not valid JSON")
        return None

    if not isinstance(parsed, dict):
        return None

    explanation = parsed.get("explanation", "")
    instruction = parsed.get("instruction", "")

    if not isinstance(explanation, str) or not isinstance(instruction, str):
        return None

    # Truncate to configured limits.
    max_exp = settings.llm_max_explanation_chars
    max_inst = settings.llm_max_instruction_chars
    if len(explanation) > max_exp:
        explanation = explanation[:max_exp]
    if len(instruction) > max_inst:
        instruction = instruction[:max_inst]

    # Defense in depth: apply mask_untrusted_text to LLM output.
    explanation = mask_untrusted_text(explanation)
    instruction = mask_untrusted_text(instruction)

    if not explanation.strip() or not instruction.strip():
        return None

    return {
        "explanation": explanation.strip(),
        "instruction": instruction.strip(),
    }


# ---------------------------------------------------------------------------
# --- Analysis item generation ---
# ---------------------------------------------------------------------------

def _generate_analysis_item(
    finding: dict,
    use_llm: bool,
    user_config: dict | None = None,
) -> dict:
    """Generate a single analysis item for a finding.

    If use_llm is True and the LLM call succeeds, returns an LLM-sourced item.
    Otherwise, returns a fallback-template item.
    """
    rule_id = finding.get("rule_id", "")

    if use_llm:
        prompt = _build_llm_prompt(finding)
        raw_response = _call_llm_api(prompt, user_config=user_config)
        if raw_response is not None:
            parsed = _parse_llm_response(raw_response)
            if parsed is not None:
                return {
                    "rule_id": rule_id,
                    "rule_name": finding.get("rule_name", ""),
                    "file_path": mask_untrusted_text(
                        finding.get("file_path", "")
                    ),
                    "severity": finding.get("severity", ""),
                    "explanation": parsed["explanation"],
                    "instruction": parsed["instruction"],
                    "source": "llm",
                }

    # Fallback: use fixed template.
    template = get_fallback_template(rule_id)
    if template is None:
        template = GENERIC_FALLBACK

    return {
        "rule_id": rule_id,
        "rule_name": finding.get("rule_name", ""),
        "file_path": mask_untrusted_text(finding.get("file_path", "")),
        "severity": finding.get("severity", ""),
        "explanation": template.explanation,
        "instruction": template.instruction,
        "source": "fallback",
    }


# ---------------------------------------------------------------------------
# --- Persistence ---
# ---------------------------------------------------------------------------

def _generate_analysis_items(
    findings: list[dict],
    use_llm: bool,
    user_config: dict | None = None,
) -> tuple[list[dict], int, int]:
    """Generate analysis items for all findings, concurrently.

    LLM calls are issued in parallel (bounded by
    settings.llm_max_concurrent_requests) so a full batch of
    findings fits within the llm_analysis_timeout budget.
    Item order is preserved. Returns (items, total_llm, total_fallback).
    """
    items: list[dict] = []
    if not findings:
        return items, 0, 0

    max_workers = settings.llm_max_concurrent_requests
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [
            pool.submit(
                _generate_analysis_item, finding, use_llm, user_config
            )
            for finding in findings
        ]
        items = [future.result() for future in futures]

    total_llm = sum(1 for item in items if item["source"] == "llm")
    return items, total_llm, len(items) - total_llm


def _save_llm_analysis(
    task_id: str,
    analysis_items: list[dict],
    scan_updated_at: str,
    total_llm: int,
    total_fallback: int,
) -> dict:
    """Persist the LLM analysis result to the database.

    Returns the safe output dict.

    Raises:
        LLMAnalysisPersistError: If the PostgreSQL write fails.
        LLMAnalysisTooLargeError: If serialized JSON exceeds size limit.
    """
    if total_llm > 0 and total_fallback > 0:
        source = "mixed"
    elif total_llm > 0:
        source = "llm"
    else:
        source = "fallback"

    output = {
        "schema_version": SCHEMA_VERSION,
        "scope": LLM_ANALYSIS_SCOPE,
        "task_id": task_id,
        "total_analyzed": len(analysis_items),
        "total_llm": total_llm,
        "total_fallback": total_fallback,
        "source": source,
        "items": analysis_items,
    }

    analysis_json = json.dumps(output, ensure_ascii=False, sort_keys=True)

    # Check size limit.
    if len(analysis_json.encode("utf-8")) > settings.llm_max_result_json_bytes:
        raise LLMAnalysisTooLargeError(
            "LLM analysis result exceeds size limit"
        )

    from app.services.result_repository import save_llm_analysis_sync

    try:
        save_llm_analysis_sync(
            task_id,
            {
                "schema_version": SCHEMA_VERSION,
                "analysis_json": output,
                "total_analyzed": len(analysis_items),
                "total_fallback": total_fallback,
                "source": source,
                "source_scan_updated_at": scan_updated_at,
            },
        )
    except Exception as e:
        logger.error(
            "LLM analysis persistence failed: %s", type(e).__name__
        )
        raise LLMAnalysisPersistError("Failed to persist LLM analysis")

    return output


# ---------------------------------------------------------------------------
# --- Public: main entry point ---
# ---------------------------------------------------------------------------

def generate_and_save_llm_analysis(
    task_id: str,
    user_config: dict | None = None,
) -> dict:
    """Generate LLM analysis for a task and persist it.

    This is the entry point called by the background runner via
    asyncio.to_thread().

    Pipeline:
    1. Read the persisted scan result from scan_results.
    2. Extract non-blocking findings (R006+, I0xx, D0xx, B0xx, C0xx).
    3. For each finding, call LLM (if enabled) or use fallback template.
    4. Persist the result to llm_analysis_results.

    ``user_config`` (optional) is the caller-supplied per-task LLM config
    (api_key / base_url / model). A complete config overrides the
    server-side settings, enabling the LLM stage even when the server has
    no LLM configured. It is used in memory only — never persisted or
    logged.

    NON-BLOCKING CONTRACT:
    - This function NEVER raises to the caller.
    - On any internal failure, it persists a fallback-only result.
    - If persistence also fails, it logs and returns an empty dict.

    Returns:
        The persisted analysis dict, or an empty dict on total failure.
    """
    try:
        # Step 1: Read persisted scan result.
        from app.services.scan_result_service import get_scan_result

        scan_result = get_scan_result(task_id)
        if scan_result is None:
            logger.warning(
                "No scan result found for task %s — "
                "LLM analysis skipped", task_id
            )
            return {}

        # Get scan_updated_at for source tracking.
        conn = _get_connection()
        try:
            row = conn.execute(
                "SELECT updated_at FROM scan_results WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            scan_updated_at = row["updated_at"] if row else now_iso()
        finally:
            conn.close()

        # Step 2: Extract non-blocking findings.
        findings = _extract_non_blocking_findings(scan_result)

        if not findings:
            # No non-blocking findings — persist an empty result.
            return _save_llm_analysis(
                task_id, [], scan_updated_at, 0, 0,
            )

        # Step 3: Generate analysis items (concurrent to fit the
        # llm_analysis_timeout budget; ordering is preserved).
        use_llm, _, _, _ = _resolve_llm_config(user_config)
        analysis_items, total_llm, total_fallback = (
            _generate_analysis_items(
                findings, use_llm, user_config=user_config
            )
        )

        # Step 4: Persist.
        return _save_llm_analysis(
            task_id, analysis_items, scan_updated_at,
            total_llm, total_fallback,
        )

    except LLMAnalysisTooLargeError:
        # Result too large — persist a fallback-only truncated version.
        logger.warning(
            "LLM analysis too large for task %s — "
            "using fallback templates only", task_id
        )
        try:
            return _generate_fallback_only(task_id, findings, scan_updated_at)
        except Exception:
            logger.error(
                "Fallback LLM analysis also failed for task %s", task_id
            )
            return {}

    except Exception as e:
        # Catch-all: never raise to caller.
        logger.error(
            "LLM analysis failed for task %s: %s",
            task_id, type(e).__name__,
        )
        try:
            return _generate_fallback_only(task_id, [], now_iso())
        except Exception:
            logger.error(
                "Fallback LLM analysis also failed for task %s", task_id
            )
            return {}


def _generate_fallback_only(
    task_id: str,
    findings: list[dict],
    scan_updated_at: str,
) -> dict:
    """Generate and persist a fallback-only analysis result.

    Used when LLM is unavailable or the LLM result is too large.
    """
    analysis_items: list[dict] = []
    for finding in findings:
        item = _generate_analysis_item(finding, use_llm=False)
        analysis_items.append(item)

    return _save_llm_analysis(
        task_id, analysis_items, scan_updated_at,
        0, len(analysis_items),
    )


# ---------------------------------------------------------------------------
# --- Public: retrieve persisted result ---
# ---------------------------------------------------------------------------

def get_llm_analysis(task_id: str) -> dict | None:
    """Retrieve the persisted LLM analysis result for a task."""
    from app.services.result_repository import get_llm_analysis_sync

    init_db()
    return get_llm_analysis_sync(task_id)


async def get_llm_analysis_async(task_id: str) -> dict | None:
    """Awaitable variant for request handlers, avoiding the sync thread-pool hop."""
    from app.services.result_repository import get_llm_analysis_async as _load

    return await _load(task_id)


def get_llm_analysis_summary(task_id: str) -> dict | None:
    """Lightweight summary for status polling."""
    data = get_llm_analysis(task_id)
    if data is None:
        return None
    return {
        "total_analyzed": data.get("total_analyzed", 0),
        "total_fallback": data.get("total_fallback", 0),
        "source": data.get("source", "fallback"),
    }
