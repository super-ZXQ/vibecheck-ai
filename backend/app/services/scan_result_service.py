"""Scan result persistence service — serialization, storage, and retrieval.

Security guarantees:
- serialize_scan_result() uses EXPLICIT field-by-field conversion.
  It NEVER calls json.dumps on unknown internal objects or uses
  recursive serialization that could leak raw values.
- P0-4 model layer provides self-sanitization for file_path only
  (mask_untrusted_text in __post_init__).
- P0-5 persistence boundary re-applies defensive masking to
  snippet_masked and to any string field that could be influenced by
  repository content (description, message, notice.message,
  skipped.reason, error_type, error_message, file_path).
- Callers cannot be assumed to always pre-pass safe field values; the
  persistence boundary is the last line of defense.
- result_json contains ONLY the public result model — no Assignment,
  no temp paths, no raw secrets, no internal exception objects.
- save_scan_result() uses parameterized SQL (safe upsert) — no string
  interpolation, immune to SQL injection.
- get_scan_result() reads the full result_json.
- get_scan_summary() normal path reads ONLY the lightweight summary_json;
  it falls back to reading result_json only for old records whose
  summary_json is NULL or empty.

Schema version:
- Current: 2
- Increment when the result_json structure changes in a breaking way.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import Any

from app.core.security.desensitize import mask_snippet, mask_untrusted_text
from app.db.database import init_db
from app.scanner.base import (
    BASIC_SECURITY_DIMENSION,
    DEPLOYABILITY_PRODUCTION_DIMENSION,
    DOCUMENTATION_CONSISTENCY_DIMENSION,
    INCOMPLETE_CONTENT_DIMENSION,
    SENSITIVE_DATA_DIMENSION,
    Confidence,
    Finding,
    FindingType,
    ScanError,
    ScanNotice,
    ScanResult,
    Severity,
    SkippedFile,
)

# --- Constants ---

SCHEMA_VERSION = 2
RELEASE_POLICY_VERSION = 1

# Deployment findings from an explicit syntax/structure check can block a
# release. Missing recommendations and heuristic detections need review.
_RELEASE_DEPLOYMENT_BLOCKERS = frozenset({
    "D006_DOCKER_MISSING_FROM",
    "D010_INVALID_DEPLOYMENT_CONFIG",
})
_RELEASE_GROUP_LIMIT = 100
_REVIEW_GROUP_LIMIT = 6

# Stable field order for Finding serialization (deterministic JSON output).
_FINDING_FIELDS = (
    "rule_id",
    "rule_name",
    "severity",
    "confidence",
    "file_path",
    "line_start",
    "line_end",
    "column_start",
    "column_end",
    "snippet_masked",
    "is_blocking",
    "finding_type",
    "description",
    "category",
    "secret_type",
    "message",
    "repair_template_key",
    "dimension",
)

# Stable field order for ScanNotice serialization.
_NOTICE_FIELDS = (
    "rule_id",
    "message",
    "file_path",
)

# Stable field order for SkippedFile serialization.
_SKIPPED_FIELDS = (
    "file_path",
    "reason",
)

# Stable field order for ScanError serialization.
_ERROR_FIELDS = (
    "file_path",
    "error_type",
    "error_message",
)

# Stable field order for summary (includes truncation metadata).
_SUMMARY_FIELDS = (
    "total_findings",
    "blocking_findings",
    "total_notices",
    "total_skipped_files",
    "total_scan_errors",
    "total_files_scanned",
    "total_lines_scanned",
    "returned_findings",
    "findings_truncated",
    "returned_notices",
    "notices_truncated",
    "returned_skipped_files",
    "skipped_files_truncated",
    "returned_scan_errors",
    "scan_errors_truncated",
    "dimension_counts",
)

# Risk-priority ordering for severity and confidence.
# Lower number = higher priority = retained first when truncating.
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_CONFIDENCE_ORDER = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}


class ScanResultTooLargeError(Exception):
    """Raised when serialized result_json exceeds scan_max_result_json_bytes.

    The caller (background_runner) catches this and maps it to the
    fixed error code SCAN_RESULT_TOO_LARGE.
    """


# ---------------------------------------------------------------------------
# --- Defensive re-sanitization at the persistence boundary ---
# ---------------------------------------------------------------------------
#
# P0-4 models only sanitize file_path in __post_init__. We CANNOT assume
# that snippet_masked, description, message, notice.message, skipped.reason,
# error_type, or error_message are always safe — a buggy rule, a future
# code change, or a direct dataclass construction could place raw secret
# content into these fields.
#
# These functions re-apply masking at the persistence boundary, providing
# defense in depth. They are idempotent: already-masked values pass through
# unchanged.

def _safe_snippet(value: str | None) -> str | None:
    """Re-apply mask_snippet to a snippet string.

    mask_snippet is the strongest masking — it handles assignment values,
    explicit-format tokens, and connection strings. Used for snippet_masked
    which is the field most likely to contain secret-adjacent content.
    """
    if value is None:
        return value
    return mask_snippet(value)


def _safe_text(value: str | None) -> str | None:
    """Re-apply mask_untrusted_text to an arbitrary string field.

    Used for description, message, notice.message, skipped.reason,
    error_type, error_message — any string that could potentially be
    influenced by repository content.
    """
    if value is None:
        return value
    return mask_untrusted_text(value)


def _safe_path(value: str | None) -> str | None:
    """Re-apply mask_untrusted_text to a file_path string.

    Double defense: file_path is already sanitized in __post_init__,
    but we re-sanitize at the persistence boundary to guarantee
    no secret can enter the database.
    """
    if value is None:
        return value
    return mask_untrusted_text(value)


# ---------------------------------------------------------------------------
# --- Serialization (explicit, no recursive serialization) ---
# ---------------------------------------------------------------------------

def _serialize_enum(value: Any) -> str:
    """Convert an enum to its stable string value.

    All scanner enums inherit from str, so .value gives the stable string.
    """
    if isinstance(value, (Severity, Confidence, FindingType)):
        return value.value
    return str(value)


def _serialize_finding(finding: Finding) -> dict:
    """Convert a single Finding to a dict with stable field ordering.

    Uses getattr with explicit field names — never vars() or __dict__
    to avoid leaking internal state or future private fields.

    String fields that could be influenced by repo content are re-sanitized
    via _safe_snippet / _safe_text / _safe_path at the persistence boundary.
    Enums, ints, bools, and None preserve their original types.
    """
    result: dict[str, Any] = {}
    for field in _FINDING_FIELDS:
        val = getattr(finding, field)
        if field in ("severity", "confidence", "finding_type"):
            # Enums → stable string values
            result[field] = _serialize_enum(val)
        elif field == "snippet_masked":
            # Re-apply mask_snippet (strongest masking)
            result[field] = _safe_snippet(val)
        elif field == "file_path":
            # Double defense — re-sanitize path
            result[field] = _safe_path(val)
        elif field in ("description", "message"):
            # Re-sanitize arbitrary text that could contain repo content
            result[field] = _safe_text(val)
        else:
            # rule_id, rule_name, category, secret_type, repair_template_key
            # are rule-defined constants, not influenced by repo content.
            result[field] = val
    return result


def _serialize_notice(notice: ScanNotice) -> dict:
    """Convert a ScanNotice to a dict with stable field ordering.

    message and file_path are re-sanitized at the persistence boundary.
    """
    result: dict[str, Any] = {}
    for field in _NOTICE_FIELDS:
        val = getattr(notice, field)
        if field == "message":
            result[field] = _safe_text(val)
        elif field == "file_path":
            result[field] = _safe_path(val)
        else:
            result[field] = val
    return result


def _serialize_skipped(skipped: SkippedFile) -> dict:
    """Convert a SkippedFile to a dict with stable field ordering.

    reason and file_path are re-sanitized at the persistence boundary.
    """
    result: dict[str, Any] = {}
    for field in _SKIPPED_FIELDS:
        val = getattr(skipped, field)
        if field == "reason":
            result[field] = _safe_text(val)
        elif field == "file_path":
            result[field] = _safe_path(val)
        else:
            result[field] = val
    return result


def _serialize_error(error: ScanError) -> dict:
    """Convert a ScanError to a dict with stable field ordering.

    error_type, error_message, and file_path are re-sanitized at the
    persistence boundary.
    """
    result: dict[str, Any] = {}
    for field in _ERROR_FIELDS:
        val = getattr(error, field)
        if field in ("error_type", "error_message"):
            result[field] = _safe_text(val)
        elif field == "file_path":
            result[field] = _safe_path(val)
        else:
            result[field] = val
    return result


def _truncate_findings(
    findings: tuple[Finding, ...], limit: int
) -> tuple[list[Finding], bool]:
    """Truncate findings to limit using risk-priority retention.

    Priority order (highest first):
    1. is_blocking = True
    2. severity: critical > high > medium > low > info
    3. confidence: high > medium > low
    4. original position (earlier items retained first for same risk)

    This ensures blocking findings are NEVER squeezed out by large
    numbers of low-severity findings.

    Defensive: limit is clamped to max(1, int(limit)) to prevent
    runtime monkeypatch or corrupted config from causing items[:-1]
    (negative) or items[:0] (zero) behavior.

    Returns (truncated_list, was_truncated).
    """
    limit = max(1, int(limit))
    if len(findings) <= limit:
        return list(findings), False
    indexed = list(enumerate(findings))
    indexed.sort(key=lambda x: (
        0 if x[1].is_blocking else 1,
        0 if x[1].dimension == SENSITIVE_DATA_DIMENSION else 1,
        _SEVERITY_ORDER[x[1].severity],
        _CONFIDENCE_ORDER[x[1].confidence],
        x[0],  # original position — stable tiebreaker
    ))
    return [f for _, f in indexed[:limit]], True


def _truncate_collection(
    items: tuple, limit: int
) -> tuple[list, bool]:
    """Truncate a collection to limit, preserving original order.

    Defensive: limit is clamped to max(1, int(limit)) to prevent
    runtime monkeypatch or corrupted config from causing items[:-1]
    (negative) or items[:0] (zero) behavior.

    Returns (truncated_list, was_truncated).
    """
    limit = max(1, int(limit))
    if len(items) <= limit:
        return list(items), False
    return list(items[:limit]), True


def _compute_summary(
    scan_result: ScanResult,
    findings_list: list,
    notices_list: list,
    skipped_list: list,
    errors_list: list,
    findings_truncated: bool,
    notices_truncated: bool,
    skipped_truncated: bool,
    errors_truncated: bool,
) -> dict:
    """Compute summary statistics from a ScanResult.

    total_* fields reflect the ACTUAL scan detection counts (not truncated).
    returned_* and *_truncated fields reflect what was persisted.
    """
    findings = scan_result.findings
    blocking_count = sum(1 for f in findings if f.is_blocking)
    dimension_counts = {
        SENSITIVE_DATA_DIMENSION: sum(
            1 for f in findings if f.dimension == SENSITIVE_DATA_DIMENSION
        ),
        INCOMPLETE_CONTENT_DIMENSION: sum(
            1 for f in findings if f.dimension == INCOMPLETE_CONTENT_DIMENSION
        ),
        DEPLOYABILITY_PRODUCTION_DIMENSION: sum(
            1 for f in findings
            if f.dimension == DEPLOYABILITY_PRODUCTION_DIMENSION
        ),
        BASIC_SECURITY_DIMENSION: sum(
            1 for f in findings if f.dimension == BASIC_SECURITY_DIMENSION
        ),
        DOCUMENTATION_CONSISTENCY_DIMENSION: sum(
            1 for f in findings
            if f.dimension == DOCUMENTATION_CONSISTENCY_DIMENSION
        ),
    }
    return {
        "total_findings": len(findings),
        "blocking_findings": blocking_count,
        "total_notices": len(scan_result.notices),
        "total_skipped_files": len(scan_result.skipped_files),
        "total_scan_errors": len(scan_result.scan_errors),
        "total_files_scanned": scan_result.total_files_scanned,
        "total_lines_scanned": scan_result.total_lines_scanned,
        "returned_findings": len(findings_list),
        "findings_truncated": findings_truncated,
        "returned_notices": len(notices_list),
        "notices_truncated": notices_truncated,
        "returned_skipped_files": len(skipped_list),
        "skipped_files_truncated": skipped_truncated,
        "returned_scan_errors": len(errors_list),
        "scan_errors_truncated": errors_truncated,
        "dimension_counts": dimension_counts,
    }


def _normalize_dimension_counts(
    raw_counts: Any, *, sensitive_default: Any
) -> dict[str, Any]:
    counts = dict(raw_counts) if isinstance(raw_counts, dict) else {}
    counts.setdefault(SENSITIVE_DATA_DIMENSION, sensitive_default)
    counts.setdefault(INCOMPLETE_CONTENT_DIMENSION, 0)
    counts.setdefault(DEPLOYABILITY_PRODUCTION_DIMENSION, 0)
    counts.setdefault(BASIC_SECURITY_DIMENSION, 0)
    counts.setdefault(DOCUMENTATION_CONSISTENCY_DIMENSION, 0)
    return counts


def normalize_scan_result_dimensions(scan_result: dict[str, Any]) -> dict[str, Any]:
    """Add extensible dimension defaults without rewriting persisted JSON."""
    normalized = dict(scan_result)
    raw_findings = scan_result.get("findings", [])
    findings: list[Any] = []
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if isinstance(finding, dict):
                normalized_finding = dict(finding)
                normalized_finding.setdefault("dimension", SENSITIVE_DATA_DIMENSION)
                findings.append(normalized_finding)
            else:
                findings.append(finding)
        normalized["findings"] = findings

    raw_summary = scan_result.get("summary", {})
    if isinstance(raw_summary, dict):
        summary = dict(raw_summary)
        summary["dimension_counts"] = _normalize_dimension_counts(
            summary.get("dimension_counts"),
            sensitive_default=summary.get("total_findings", len(findings)),
        )
        normalized["summary"] = summary
    return normalized


def normalize_scan_summary_dimensions(summary: dict[str, Any]) -> dict[str, Any]:
    """Add deterministic dimension counts to a legacy summary snapshot."""
    normalized = dict(summary)
    normalized["dimension_counts"] = _normalize_dimension_counts(
        normalized.get("dimension_counts"),
        sensitive_default=normalized.get("total_findings", 0),
    )
    return normalized


def scope_summary_to_sensitive_data(
    summary: dict[str, Any], returned_sensitive_findings: int
) -> dict[str, Any]:
    """Return the legacy security-policy view of a multidimensional summary."""
    scoped = dict(summary)
    dimension_counts = summary.get("dimension_counts")
    if isinstance(dimension_counts, dict):
        sensitive_total = dimension_counts.get(
            SENSITIVE_DATA_DIMENSION,
            summary.get("total_findings", returned_sensitive_findings),
        )
        scoped["total_findings"] = sensitive_total
        scoped["returned_findings"] = returned_sensitive_findings
        scoped["findings_truncated"] = sensitive_total > returned_sensitive_findings
    return scoped


def _group_release_findings(findings: list[Finding], limit: int) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in sorted(findings, key=lambda item: (
        _SEVERITY_ORDER[item.severity], item.file_path, item.rule_id, item.line_start or 0,
    )):
        path = _safe_path(finding.file_path) or ""
        key = (finding.rule_id, path)
        if key in groups:
            groups[key]["count"] += 1
        elif len(groups) < limit:
            groups[key] = {
                "rule_id": finding.rule_id,
                "rule_name": finding.rule_name,
                "file_path": path,
                "line_start": finding.line_start,
                "count": 1,
            }
    return list(groups.values())


def _build_release_assessment(scan_result: ScanResult) -> dict[str, Any]:
    from app.core.config import settings

    blockers = []
    review = []
    for finding in scan_result.findings:
        if finding.is_blocking or finding.rule_id in _RELEASE_DEPLOYMENT_BLOCKERS:
            blockers.append(finding)
        elif (
            finding.rule_id in {"R005_PRIVATE_KEY", "D001_PRODUCTION_START"}
            or finding.severity in {Severity.HIGH, Severity.CRITICAL}
        ):
            review.append(finding)

    binary_extensions = set(settings.scan_binary_extensions)
    coverage_complete = (
        scan_result.total_files_scanned > 0
        and not scan_result.scan_errors
        and all(
            item.reason == "binary"
            and PurePosixPath(item.file_path).suffix.lower() in binary_extensions
            for item in scan_result.skipped_files
        )
    )
    status = "no_blockers_found"
    if blockers:
        status = "blocked"
    elif review or not coverage_complete:
        status = "review_required"
    groups = _group_release_findings(blockers, _RELEASE_GROUP_LIMIT)
    return {
        "policy_version": RELEASE_POLICY_VERSION,
        "status": status,
        "blocker_count": len(blockers),
        "blockers": groups,
        "blockers_truncated": sum(group["count"] for group in groups) < len(blockers),
        "review_count": len(review),
        "review_items": _group_release_findings(review, _REVIEW_GROUP_LIMIT),
        "coverage_complete": coverage_complete,
    }


def serialize_scan_result(scan_result: ScanResult) -> dict:
    """Convert a ScanResult to a safe, deterministic dict for persistence.

    This is the ONLY function that should be used to prepare a ScanResult
    for database storage. It:
    - Uses explicit field-by-field conversion (no recursive serialization)
    - Converts enums to stable string values
    - Converts tuples to JSON arrays (via list())
    - Preserves None as null
    - Produces deterministic field ordering
    - Re-sanitizes all string fields at the persistence boundary
    - Truncates collections to task-level limits (risk-priority for findings)
    - summary.total_* = actual scan counts; returned_* = persisted counts

    Args:
        scan_result: A ScanResult from scan_directory().

    Returns:
        A dict with the fixed top-level structure:
        {
            "schema_version": 2,
            "findings": [...],
            "notices": [...],
            "skipped_files": [...],
            "scan_errors": [...],
            "summary": {...},
            "release_assessment": {...}
        }
    """
    from app.core.config import settings

    # Truncate collections to task-level limits BEFORE serialization
    truncated_findings, findings_truncated = _truncate_findings(
        scan_result.findings,
        settings.scan_max_persisted_findings_per_task,
    )
    truncated_notices, notices_truncated = _truncate_collection(
        scan_result.notices,
        settings.scan_max_persisted_notices_per_task,
    )
    truncated_skipped, skipped_truncated = _truncate_collection(
        scan_result.skipped_files,
        settings.scan_max_persisted_skipped_files_per_task,
    )
    truncated_errors, errors_truncated = _truncate_collection(
        scan_result.scan_errors,
        settings.scan_max_persisted_scan_errors_per_task,
    )

    # Serialize each (possibly truncated) collection
    findings_list = [_serialize_finding(f) for f in truncated_findings]
    notices_list = [_serialize_notice(n) for n in truncated_notices]
    skipped_list = [_serialize_skipped(s) for s in truncated_skipped]
    errors_list = [_serialize_error(e) for e in truncated_errors]

    summary = _compute_summary(
        scan_result,
        findings_list,
        notices_list,
        skipped_list,
        errors_list,
        findings_truncated,
        notices_truncated,
        skipped_truncated,
        errors_truncated,
    )

    # Build result with fixed key ordering
    return {
        "schema_version": SCHEMA_VERSION,
        "findings": findings_list,
        "notices": notices_list,
        "skipped_files": skipped_list,
        "scan_errors": errors_list,
        "summary": summary,
        "release_assessment": _build_release_assessment(scan_result),
    }


# ---------------------------------------------------------------------------
# --- Database operations ---
# ---------------------------------------------------------------------------

def save_scan_result(task_id: str, scan_result: ScanResult) -> None:
    """Persist a scan result snapshot via SQLAlchemy result repository."""
    from app.core.config import settings
    from app.services.result_repository import save_scan_result_sync

    init_db()
    result_dict = serialize_scan_result(scan_result)
    result_json = json.dumps(result_dict, ensure_ascii=False, sort_keys=True)
    if len(result_json.encode("utf-8")) > settings.scan_max_result_json_bytes:
        raise ScanResultTooLargeError(
            "result_json exceeds scan_max_result_json_bytes"
        )
    summary = result_dict["summary"]
    totals = {
        "total_findings": summary["total_findings"],
        "blocking_findings": summary["blocking_findings"],
        "total_notices": summary["total_notices"],
        "total_skipped_files": summary["total_skipped_files"],
        "total_scan_errors": summary["total_scan_errors"],
        "total_files_scanned": summary["total_files_scanned"],
        "total_lines_scanned": summary["total_lines_scanned"],
    }
    save_scan_result_sync(
        task_id,
        {
            "schema_version": SCHEMA_VERSION,
            "result_json": result_dict,
            "summary_json": summary,
            "totals": totals,
        },
    )


def get_scan_result(task_id: str) -> dict | None:
    """Get the full persisted scan result for a task."""
    from app.services.result_repository import get_scan_result_sync

    init_db()
    parsed = get_scan_result_sync(task_id)
    if parsed is None:
        return None
    return normalize_scan_result_dimensions(parsed)


async def get_scan_result_async(task_id: str) -> dict | None:
    """Awaitable variant for request handlers, avoiding the sync thread-pool hop."""
    from app.services.result_repository import get_scan_result_async as _load

    parsed = await _load(task_id)
    if parsed is None:
        return None
    return normalize_scan_result_dimensions(parsed)


def get_scan_summary(task_id: str) -> dict | None:
    """Get only the summary portion of a persisted scan result."""
    from app.services.result_repository import get_scan_summary_sync

    init_db()
    return get_scan_summary_sync(task_id)
