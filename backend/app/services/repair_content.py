"""Canonical text and safe rendering for repair plans."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from app.core.security.desensitize import mask_untrusted_text
from app.services.repair_policy import (
    AGENT_PROMPT_FORBIDDEN_FIELDS,
    AGENT_PROMPT_FORBIDDEN_PATTERNS,
    AGENT_PROMPT_REQUIREMENTS,
    PARTIAL_DECLARATION,
    get_action,
    get_allowed_commands,
    is_known_rule_id,
)


class RepairPlanInternalError(Exception):
    """Raised when reading or parsing persisted results fails, or when
    repair plan computation fails.

    The caller (background_runner) catches this and maps it to the
    fixed error code REPAIR_PLAN_INTERNAL_ERROR.
    """


class RepairPlanTooLargeError(Exception):
    """Raised when serialized repair_json exceeds repair_max_json_bytes.

    The caller (background_runner) catches this and maps it to the
    fixed error code REPAIR_PLAN_TOO_LARGE.
    """


class RepairPlanSerializationError(RepairPlanInternalError):
    """Raised when a value cannot be safely serialized for persistence.

    Subclass of RepairPlanInternalError so callers catching
    RepairPlanInternalError will also catch this.
    """


def _strict_str(value: Any) -> str:
    """Convert a value to str with strict type checking.

    Only str and None are accepted. None is converted to empty string.
    Non-str and non-None values raise RepairPlanSerializationError.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    raise RepairPlanSerializationError(
        "Non-string value rejected by strict serialization boundary"
    )


def _strict_int(value: Any, minimum: int | None = None,
                maximum: int | None = None) -> int:
    """Validate that a value is a strict int (not bool, not str)."""
    if type(value) is not int:
        raise RepairPlanSerializationError(
            "Non-integer value rejected by strict serialization boundary"
        )
    if minimum is not None and value < minimum:
        raise RepairPlanSerializationError(
            "Integer value below minimum rejected"
        )
    if maximum is not None and value > maximum:
        raise RepairPlanSerializationError(
            "Integer value above maximum rejected"
        )
    return value


def _strict_bool(value: Any) -> bool:
    """Validate that a value is a strict bool."""
    if type(value) is not bool:
        raise RepairPlanSerializationError(
            "Non-boolean value rejected by strict serialization boundary"
        )
    return value


def _safe_masked_str(value: Any) -> str:
    """Strict string conversion + defensive desensitization."""
    return mask_untrusted_text(_strict_str(value))


# --- Safe file path display (reuse from assessment_service pattern) ---

_REDACTED_PATH = "<redacted-path>"
_REDACTED_METADATA = "<redacted-metadata>"
_UNKNOWN_RULE = "<unknown-rule>"


def _validate_rule_id_for_output(rid: str) -> str:
    """Validate a single rule_id for inclusion in repair group output.

    Only allows:
    - Known rule_id values from is_known_rule_id (R001-R011)
    - <unknown-rule> sentinel

    Returns the validated rule_id, or raises RepairPlanSerializationError.
    """
    if not isinstance(rid, str) or not rid:
        raise RepairPlanSerializationError(
            "related_rule_ids contains empty or non-string value"
        )
    if rid == _UNKNOWN_RULE:
        return rid
    if not is_known_rule_id(rid):
        raise RepairPlanSerializationError(
            f"related_rule_ids contains invalid rule_id: {rid!r}"
        )
    return rid

_WINDOWS_DRIVE_RE = re.compile(r'^[A-Za-z]:[/\\]')

# Unicode categories that must NEVER appear in file paths or prompt metadata:
# - Cc: Control characters (\n, \r, \t, NUL, etc.)
# - Cf: Format characters (U+061C ARABIC LETTER MARK, U+00AD SOFT HYPHEN,
#        U+202E RIGHT-TO-LEFT OVERRIDE, U+2066 LTR ISOLATE, ZWSP, etc.)
# - Zl: Line separator (U+2028)
# - Zp: Paragraph separator (U+2029)
_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({
    "Cc", "Cf", "Zl", "Zp",
})

# Safe single-line metadata pattern: A-Z, a-z, 0-9, _, -, ., :
_SAFE_METADATA_RE = re.compile(r'^[A-Za-z0-9_\-.:]+$')


def _has_forbidden_unicode(s: str) -> bool:
    """Check if a string contains any forbidden Unicode category characters.

    Uses unicodedata.category for per-character checking, covering:
    - Cc (control): newline, carriage return, tab, NUL, DEL, C1 controls
    - Cf (format): U+061C, U+00AD, U+202E, U+2066, ZWSP, ZWJ, ZWNJ, BOM, etc.
    - Zl (line separator): U+2028
    - Zp (paragraph separator): U+2029
    """
    for ch in s:
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def sanitize_prompt_metadata(value: Any, field_name: str) -> str:
    """Sanitize metadata before it enters repair groups and agent prompts.

    This is the UNIFIED sanitization function for all metadata fields.

    - rule_id: only known R001-R011 values allowed; unknown → <unknown-rule>
    - secret_type, repair_template_key: only safe single-line chars
      (A-Z, a-z, 0-9, _, -, ., :); otherwise → <redacted-metadata>
    - file_path: delegates to _sanitize_file_path

    All fields reject Unicode categories Cc, Cf, Zl, Zp via
    unicodedata.category per-character checking.

    This function is called on the PRODUCTION PATH (in _extract_finding_fields)
    to ensure no injection can reach repair groups or agent prompts.
    """
    s = _strict_str(value)

    if field_name == "rule_id":
        if not s:
            return ""
        if is_known_rule_id(s):
            return s
        return _UNKNOWN_RULE

    if field_name in ("secret_type", "repair_template_key"):
        if not s:
            return ""
        if _has_forbidden_unicode(s):
            return _REDACTED_METADATA
        if not _SAFE_METADATA_RE.match(s):
            return _REDACTED_METADATA
        return s

    if field_name == "file_path":
        return _sanitize_file_path(s)

    # Default: check for forbidden Unicode categories
    if _has_forbidden_unicode(s):
        return _REDACTED_METADATA
    return s



def _is_absolute_path(path: str) -> bool:
    return path.startswith(("/", "~/")) or bool(_WINDOWS_DRIVE_RE.match(path))


def _sanitize_file_path(value: Any) -> str:
    """Return a canonical relative path, an empty value, or a redaction marker."""
    masked = mask_untrusted_text(_strict_str(value))
    if _has_forbidden_unicode(masked) or '`' in masked:
        return _REDACTED_PATH

    normalized = masked.replace("\\", "/")
    if _is_absolute_path(normalized) or ".." in normalized.split("/"):
        return _REDACTED_PATH

    # Prefixes can disappear or become visible when dots and empty segments
    # are removed. Check before and after normalizing the relative path.
    canonical = "/".join(part for part in normalized.split("/") if part and part != ".")
    return _REDACTED_PATH if _is_absolute_path(canonical) else canonical


# --- Path removal from text ---

_PATH_BOUNDARY = r'(?:^|(?<=[\s\[({<"\']))'
_PATH_TEXT_RE = re.compile(
    _PATH_BOUNDARY + r'(/var/tmp/[^\s"\'<>]*'
    r'|/tmp/[^\s"\'<>]*'
    r'|/home/[^\s"\'<>]*'
    r'|/Users/[^\s"\'<>]*'
    r'|/[A-Za-z][^\s"\'<>]*)'
    r'|' + _PATH_BOUNDARY + r'([A-Za-z]:[/\\][^\s"\'<>]*)'
    r'|' + _PATH_BOUNDARY + r'(\\\\[^\s"\'<>]*)'
    r'|' + _PATH_BOUNDARY + r'(//[^\s"\'<>]*)'
)


def _clean_path_from_text(text: str) -> str:
    """Remove absolute temp paths from text while preserving URLs."""
    return _PATH_TEXT_RE.sub(_REDACTED_PATH, text)


def _safe_masked_desc(value: Any) -> str:
    """Strict string + mask + path cleaning."""
    s = _strict_str(value)
    s = mask_untrusted_text(s)
    s = _clean_path_from_text(s)
    return s


def _validate_agent_prompt(prompt: str) -> str:
    """Validate the final agent_prompt against forbidden content.

    Checks the VARIABLE portion of the prompt (everything after the
    fixed safety header and requirements) for:
    - Forbidden field names (repo_url, owner, snippet, etc.)
    - URLs, credential patterns, absolute paths
    - Format/bidi Unicode characters (Cf, Zl, Zp)

    Note: Cc (control) is NOT checked on the full prompt because
    newlines (\n) are legitimate prompt formatting. Cc is already
    checked on metadata fields via sanitize_prompt_metadata.

    If any forbidden content is found, raises RepairPlanInternalError.
    This ensures AGENT_PROMPT_FORBIDDEN_FIELDS and
    AGENT_PROMPT_FORBIDDEN_PATTERNS are used on the PRODUCTION path,
    not just imported in tests.
    """
    # Check for format/bidi characters (Cf, Zl, Zp) in the entire prompt.
    # These should NEVER appear — not even newlines justify them.
    # Cc is excluded because \n is a legitimate Cc character in prompts.
    _prompt_forbidden = frozenset({"Cf", "Zl", "Zp"})
    for ch in prompt:
        if unicodedata.category(ch) in _prompt_forbidden:
            raise RepairPlanInternalError(
                "Agent prompt contains forbidden Unicode format character"
            )

    # Extract the variable portion (after fixed content)
    # The fixed content ends before "## 修复动作摘要"
    marker = "## 修复动作摘要"
    marker_idx = prompt.find(marker)
    if marker_idx < 0:
        # No variable content — only fixed content, which is safe
        variable_part = ""
    else:
        variable_part = prompt[marker_idx + len(marker):]

    # Check for forbidden field names in the variable portion
    for field in AGENT_PROMPT_FORBIDDEN_FIELDS:
        if field in variable_part:
            raise RepairPlanInternalError(
                f"Agent prompt contains forbidden field: {field}"
            )

    # Check for forbidden patterns in the variable portion
    for pattern in AGENT_PROMPT_FORBIDDEN_PATTERNS:
        if re.search(pattern, variable_part):
            raise RepairPlanInternalError(
                "Agent prompt contains forbidden pattern"
            )

    return prompt


_ACTION_SUMMARY_HEADER = "\n\n## 修复动作摘要\n\n"


def _fixed_agent_prompt(plan_status: str) -> str:
    lines = ["# VibeCheck 安全修复指引", ""]
    if plan_status == "partial":
        lines.extend((PARTIAL_DECLARATION, ""))
    lines.extend(("## 安全要求", "", *AGENT_PROMPT_REQUIREMENTS))
    return "\n".join(lines)


def _quote_prompt_path(path: str) -> str:
    quoted = json.dumps(path, ensure_ascii=False)
    if any(field in quoted for field in AGENT_PROMPT_FORBIDDEN_FIELDS) or any(
        re.search(pattern, quoted) for pattern in AGENT_PROMPT_FORBIDDEN_PATTERNS
    ):
        # Keep the original safe path in the structured repair group.
        return json.dumps(_REDACTED_PATH)
    return quoted


def _agent_action_lines(repair_groups: list[dict]) -> Iterator[str]:
    for group in repair_groups:
        action = group.get("action_code", "")
        title = group.get("title", "")
        finding_count = group.get("finding_count", 0)
        rule_ids = group.get("related_rule_ids", [])
        files = group.get("related_files", [])
        parts = [f"- [{action}] {title}"]
        if finding_count > 0:
            parts.append(f"({finding_count}个发现)")
        if rule_ids:
            parts.append(f"规则: {', '.join(rule_ids[:10])}")
        yield " ".join(parts)
        if files:
            quoted = [_quote_prompt_path(path) for path in files[:10]]
            yield f"  相关文件: {' '.join(quoted)}"


def _generate_agent_prompt(
    repair_groups: list[dict], plan_status: str, max_chars: int
) -> str:
    """Render the full safety section followed by as many complete lines as fit."""
    fixed = _fixed_agent_prompt(plan_status)
    if len(fixed) > max_chars:
        raise RepairPlanTooLargeError("Agent prompt fixed content exceeds max_chars")

    header = fixed + _ACTION_SUMMARY_HEADER
    if not repair_groups or len(header) >= max_chars:
        return _validate_agent_prompt(fixed)

    lines = []
    length = len(header)
    for line in _agent_action_lines(repair_groups):
        # Reserve a newline for each line, including the final one. This
        # preserves which whole lines were eligible under the original budget.
        length += len(line) + 1
        if length > max_chars:
            break
        lines.append(line)

    return _validate_agent_prompt(header + "\n".join(lines) if lines else header.rstrip())


def validate_saved_agent_prompt(
    prompt: Any, repair_groups: list[dict], plan_status: str
) -> None:
    """Require a prompt the canonical renderer could have emitted at write time."""
    if not isinstance(prompt, str):
        raise RepairPlanInternalError("agent_prompt is not a string")

    header = _fixed_agent_prompt(plan_status) + _ACTION_SUMMARY_HEADER
    # A header by itself requires space for the original (unstripped)
    # delimiter, plus one character. A nonempty summary reserves one newline.
    render_budget = len(header) + 1 if prompt == header.rstrip() else len(prompt) + 1
    try:
        expected = _generate_agent_prompt(repair_groups, plan_status, render_budget)
    except RepairPlanTooLargeError:
        raise RepairPlanInternalError("agent_prompt does not match policy-rebuilt value") from None
    if prompt != expected:
        raise RepairPlanInternalError("agent_prompt does not match policy-rebuilt value")


def _generate_verification_steps(
    plan_status: str,
    has_blocking: bool,
) -> list[str]:
    """Generate top-level verification steps.

    These are global steps that apply to the entire repair plan.
    """
    steps: list[str] = []

    if has_blocking:
        steps.append("确认所有blocking问题已按顺序完成修复。")
        steps.append("确认旧凭据已撤销，新凭据已通过环境变量注入。")

    steps.append("运行仓库现有文档或CI中规定的测试命令。")

    if plan_status == "partial":
        steps.append(PARTIAL_DECLARATION)

    steps.append("重新向VibeCheck提交仓库进行复检。")

    return steps


def canonical_action_fields(action_code: str) -> dict[str, Any]:
    """Return the policy-owned fields persisted with each action."""
    action = get_action(action_code)
    return {
        "priority": action.priority,
        "title": action.title,
        "description": _safe_masked_desc(action.description),
        "steps": [_safe_masked_desc(step) for step in action.steps],
        "commands": [_safe_masked_str(command) for command in get_allowed_commands(action_code)],
        "safety_notes": [_safe_masked_desc(note) for note in action.safety_notes],
        "verification_steps": [_safe_masked_desc(step) for step in action.verification_steps],
    }
