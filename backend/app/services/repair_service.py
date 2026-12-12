"""Repair plan engine — deterministic repair plan generation from persisted results.

This module reads ALREADY-PERSISTED, ALREADY-DESENSITIZED scan results
(P0-5) and assessment results (P0-6) from PostgreSQL and computes a
deterministic repair plan.

SECURITY:
- NEVER reads from temp directories.
- NEVER executes repository code.
- NEVER accesses the network.
- NEVER calls an LLM.
- Only reads result_json, summary_json, updated_at from scan_results.
- Only reads assessment_json, updated_at, policy_version from assessment_results.
- NEVER reads repo_url, owner, repo_name, or any raw secrets.
- repair_json output contains NO raw secrets, NO temp paths,
  NO internal exception objects, NO repo_url.
- The persistence boundary applies a SECOND defensive desensitization
  pass via mask_untrusted_text on all string fields.
- The serialization boundary enforces strict field whitelists.

DETERMINISM:
- Same (policy_version, persisted ScanResult, persisted AssessmentResult)
  → identical plan_status, summary, repair_groups, verification_steps,
  agent_prompt.
- Finding order does not affect the output.
- dict key insertion order does not affect the output.
- group_id is stable (RG001, RG002, ... assigned after deterministic sort).
- Only created_at, updated_at, and task_id may differ between runs.

ASYNC:
- The request read path (get_repair_result_async) uses the pooled async engine.
- Generation, persistence, and legacy reads are synchronous; callers MUST
  wrap them in asyncio.to_thread() to avoid blocking the FastAPI event loop.
"""

from __future__ import annotations

import json
from typing import Any

from app.core.config import settings
from app.db.database import init_db, now_iso
from app.scanner.base import SENSITIVE_DATA_DIMENSION
from app.services.repair_content import (
    RepairPlanInternalError,
    RepairPlanSerializationError,
    RepairPlanTooLargeError,
    _generate_agent_prompt,
    _generate_verification_steps,
    _sanitize_file_path,
    sanitize_prompt_metadata,
)
from app.services.repair_policy import (
    ACTION_MANUAL_REVIEW_REQUIRED,
    ACTION_RERUN_SECURITY_SCAN,
    ACTION_RESOLVE_SCAN_ERROR,
    ACTION_REVIEW_SCAN_COVERAGE,
    ACTION_VERIFY_NO_SECRET_REMAINS,
    BLOCKING_ACTION_SEQUENCE,
    CONFIDENCE_ORDER,
    GLOBAL_SINGLETON_ACTIONS,
    POLICY_VERSION,
    REPAIR_SCHEMA_VERSION,
    REPAIR_SCOPE,
    SEVERITY_ORDER,
    compute_aggregation_key,
    compute_group_sort_key,
    get_action,
    get_allowed_template_keys_for_rule,
    get_template_actions,
    is_known_rule_id,
    is_known_template_key,
    is_supported_assessment_policy,
)
from app.services.repair_snapshot import (
    _validate_persisted_repair_plan,
    serialize_repair_plan,
)
from app.services.scan_result_service import (
    normalize_scan_result_dimensions,
    normalize_scan_summary_dimensions,
    scope_summary_to_sensitive_data,
)

__all__ = [
    "RepairPlanInternalError",
    "RepairPlanPersistError",
    "RepairPlanSerializationError",
    "RepairPlanTooLargeError",
    "generate_and_save_repair_plan",
    "generate_repair_plan",
    "get_repair_plan_available",
    "get_repair_result",
    "get_repair_result_async",
    "sanitize_prompt_metadata",
    "save_repair_result",
    "serialize_repair_plan",
]


class RepairPlanPersistError(Exception):
    """PostgreSQL could not persist the repair plan."""


# ---------------------------------------------------------------------------
# --- Input boundary: read persisted results from PostgreSQL ---
# ---------------------------------------------------------------------------

def _iso_ts(value) -> str:
    """Normalize the version-chain timestamps read from PostgreSQL and JSON."""
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value).strip().replace("Z", "+00:00")


def _read_repair_inputs(task_id: str) -> dict:
    from app.services.result_repository import get_repair_sources_sync

    try:
        init_db()
        rows = get_repair_sources_sync(task_id)
        if rows is None:
            raise RepairPlanInternalError("Scan and assessment are required")
        assessment = rows["assessment_json"]
        if isinstance(assessment, str):
            assessment = json.loads(assessment)
        scan = rows["scan_result"]
        if not isinstance(assessment, dict) or not isinstance(scan, dict):
            raise RepairPlanInternalError("Repair source report is not an object")
        summary = scan.get("summary") or {}
        if isinstance(summary, str):
            summary = json.loads(summary)
        if not isinstance(summary, dict):
            raise RepairPlanInternalError("Scan summary is not a dict")
        return {
            "scan_result": normalize_scan_result_dimensions(scan),
            "summary": normalize_scan_summary_dimensions(summary),
            "scan_updated_at": _iso_ts(rows["scan_updated_at"]),
            "assessment": assessment,
            "assessment_updated_at": _iso_ts(rows["assessment_updated_at"]),
            "assessment_policy_version": rows["assessment_policy_version"],
            "source_scan_updated_at": _iso_ts(rows["source_scan_updated_at"]),
        }
    except RepairPlanInternalError:
        raise
    except Exception:
        raise RepairPlanInternalError("Failed to read repair sources from database") from None


# ---------------------------------------------------------------------------
# --- Consistency validation ---
# ---------------------------------------------------------------------------

def _validate_consistency(
    task_id: str,
    scan_result: dict,
    summary: dict,
    scan_updated_at: str,
    assessment: dict,
    assessment_updated_at: str,
    assessment_policy_version: str,
    source_scan_updated_at: str,
) -> None:
    """Validate that scan result and assessment are consistent.

    Checks:
    1. assessment.task_id == task_id
    2. source_scan_updated_at (from assessment_results column) ==
       scan_updated_at (from scan_results column)
    3. assessment_policy_version is supported by P0-7

    Raises:
        RepairPlanInternalError: If any check fails. Does NOT generate
            a partial repair plan — the caller must not proceed.
    """
    # Check 1: assessment task_id matches
    if assessment.get("task_id") != task_id:
        raise RepairPlanInternalError("Assessment task_id mismatch")

    # Check 2: source_scan_updated_at (table column) matches scan updated_at
    if _iso_ts(source_scan_updated_at) != _iso_ts(scan_updated_at):
        raise RepairPlanInternalError(
            "Assessment source_scan_updated_at does not match scan updated_at"
        )

    # Check 3: assessment policy version is supported
    if not is_supported_assessment_policy(assessment_policy_version):
        raise RepairPlanInternalError(
            "Unsupported assessment policy version"
        )


# ---------------------------------------------------------------------------
# --- Finding field extraction with strict type validation ---
# ---------------------------------------------------------------------------

def _extract_finding_fields(finding: dict) -> dict:
    """Extract and validate fields from a finding dict.

    Only extracts fields needed for repair plan generation:
    - rule_id, secret_type, repair_template_key, is_blocking
    - severity, confidence, file_path

    All fields are strictly type-validated. Non-str/non-int/non-bool
    values raise RepairPlanInternalError.

    Metadata fields (rule_id, secret_type, repair_template_key,
    file_path) are sanitized via sanitize_prompt_metadata BEFORE
    entering repair groups or agent prompts. This prevents injection
    via newlines, control characters, or Unicode bidi overrides.
    """
    if not isinstance(finding, dict):
        raise RepairPlanInternalError("Finding is not a dict")

    rule_id = finding.get("rule_id", "")
    if rule_id is not None and type(rule_id) is not str:
        raise RepairPlanInternalError("Finding rule_id is not a string")
    rule_id = rule_id or ""

    secret_type = finding.get("secret_type", "")
    if secret_type is not None and type(secret_type) is not str:
        raise RepairPlanInternalError("Finding secret_type is not a string")
    secret_type = secret_type or ""

    repair_template_key = finding.get("repair_template_key", "")
    if repair_template_key is not None and type(repair_template_key) is not str:
        raise RepairPlanInternalError(
            "Finding repair_template_key is not a string"
        )
    repair_template_key = repair_template_key or ""

    is_blocking = finding.get("is_blocking", False)
    if is_blocking is not None and type(is_blocking) is not bool:
        raise RepairPlanInternalError("Finding is_blocking is not a bool")
    is_blocking = bool(is_blocking)

    severity = finding.get("severity", "info")
    if severity is not None and type(severity) is not str:
        raise RepairPlanInternalError("Finding severity is not a string")
    severity = severity or "info"

    confidence = finding.get("confidence", "low")
    if confidence is not None and type(confidence) is not str:
        raise RepairPlanInternalError("Finding confidence is not a string")
    confidence = confidence or "low"

    file_path = finding.get("file_path", "")
    if file_path is not None and type(file_path) is not str:
        raise RepairPlanInternalError("Finding file_path is not a string")
    file_path = file_path or ""

    # Validate integer fields (line_start, line_end, column_start, column_end).
    # These fields are not extracted into the return dict, but they are
    # type-validated to reject malformed input early — a non-int value
    # indicates a corrupted or tampered scan result.
    for _int_field in ("line_start", "line_end", "column_start", "column_end"):
        _iv = finding.get(_int_field)
        if _iv is not None and type(_iv) is not int:
            raise RepairPlanInternalError(
                f"Finding {_int_field} is not an integer"
            )

    # --- Sanitize metadata BEFORE it enters repair groups or prompts ---
    # rule_id: only known R001-R011 values; unknown → <unknown-rule>
    # secret_type, repair_template_key: only safe single-line chars
    # file_path: sanitized via _sanitize_file_path (rejects Cc/Cf/Zl/Zp,
    #   backticks, absolute paths, path traversal)
    rule_id = sanitize_prompt_metadata(rule_id, "rule_id")
    secret_type = sanitize_prompt_metadata(secret_type, "secret_type")
    repair_template_key = sanitize_prompt_metadata(
        repair_template_key, "repair_template_key"
    )
    file_path = sanitize_prompt_metadata(file_path, "file_path")

    return {
        "rule_id": rule_id,
        "secret_type": secret_type,
        "repair_template_key": repair_template_key,
        "is_blocking": is_blocking,
        "severity": severity,
        "confidence": confidence,
        "file_path": file_path,
    }


# ---------------------------------------------------------------------------
# --- Finding → action code expansion ---
# ---------------------------------------------------------------------------

def _expand_finding_actions(
    finding_fields: dict,
) -> tuple[list[tuple[str, dict]], bool, bool]:
    """Expand a finding into (action_code, finding_fields) pairs.

    For blocking findings: uses BLOCKING_ACTION_SEQUENCE (9 actions).
    For non-blocking findings: uses template mapping.
    
    Rule and template validation:
    - Unknown rule_id → needs_manual_review = True
    - Missing/unknown template_key → needs_manual_review = True
    - Known rule_id but template not in allowed set → needs_manual_review = True
    - Blocking findings still get the full blocking sequence, but
      unknown template/rule still sets needs_manual_review = True.

    Returns:
        (pairs, needs_manual_review, rule_template_mismatch)
        pairs: list of (action_code, finding_fields) tuples
        needs_manual_review: True if template key was unknown/missing
        rule_template_mismatch: True if rule_id is unknown or template
            doesn't match the rule's allowed set
    """
    is_blocking = finding_fields["is_blocking"]
    template_key = finding_fields["repair_template_key"]
    rule_id = finding_fields["rule_id"]

    needs_manual_review = False
    rule_template_mismatch = False

    # --- Rule ID validation ---
    if not rule_id or not is_known_rule_id(rule_id):
        # Unknown rule_id
        rule_template_mismatch = True
        needs_manual_review = True

    # --- Template key validation ---
    if not template_key:
        # Missing template key
        needs_manual_review = True
        rule_template_mismatch = True
    elif not is_known_template_key(template_key):
        # Unknown template key
        needs_manual_review = True
        rule_template_mismatch = True
    elif rule_id and is_known_rule_id(rule_id):
        # Known rule_id and known template — check if template is
        # allowed for this rule.
        allowed = get_allowed_template_keys_for_rule(rule_id)
        if allowed is not None and template_key not in allowed:
            # Template doesn't match rule's allowed set
            rule_template_mismatch = True
            needs_manual_review = True

    if is_blocking:
        # Blocking findings ALWAYS use the full blocking sequence,
        # regardless of repair_template_key.
        # But unknown template/rule still flags needs_manual_review.
        actions = BLOCKING_ACTION_SEQUENCE
        return (
            [(ac, finding_fields) for ac in actions],
            needs_manual_review,
            rule_template_mismatch,
        )

    # Non-blocking: use template mapping if known
    if needs_manual_review and not template_key:
        # No valid template — no regular actions
        return [], needs_manual_review, rule_template_mismatch

    template_actions = get_template_actions(template_key)
    if template_actions is None:
        return [], needs_manual_review, rule_template_mismatch

    return (
        [(ac, finding_fields) for ac in template_actions],
        needs_manual_review,
        rule_template_mismatch,
    )


# ---------------------------------------------------------------------------
# --- Aggregation ---
# ---------------------------------------------------------------------------

def _aggregate_groups(
    pairs: list[tuple[str, dict]],
) -> tuple[dict[tuple, dict], dict[str, dict]]:
    """Aggregate (action_code, finding_fields) pairs into repair groups.

    Splits pairs into:
    - Regular groups: aggregated by (action_code, template_key, rule_id, secret_type, blocking)
    - Global singleton groups: aggregated by action_code only

    Returns:
        (regular_groups, singleton_groups)
        regular_groups: dict[aggregation_key → group_data]
        singleton_groups: dict[action_code → group_data]

    Each group_data dict contains:
        action_code, repair_template_key, rule_id, secret_type, blocking,
        findings (list of finding_fields),
        related_files (set), related_rule_ids (set),
        highest_severity, highest_confidence

    BLOCKING SEMANTICS:
    - For regular groups: blocking = the finding's is_blocking value.
    - For singleton groups: blocking = OR of all source findings'
      is_blocking values. If any source finding is blocking,
      the singleton is blocking.
    - Synthetic coverage/manual/error findings have is_blocking=False.
    """
    regular_groups: dict[tuple, dict] = {}
    singleton_groups: dict[str, dict] = {}

    for action_code, ff in pairs:
        if action_code in GLOBAL_SINGLETON_ACTIONS:
            # Global singleton: aggregate by action_code only
            if action_code not in singleton_groups:
                singleton_groups[action_code] = {
                    "action_code": action_code,
                    "repair_template_key": ff["repair_template_key"],
                    "rule_id": ff["rule_id"],
                    "secret_type": ff["secret_type"],
                    # Singleton blocking = finding's is_blocking
                    "blocking": ff["is_blocking"],
                    "findings": [],
                    "related_files": set(),
                    "related_rule_ids": set(),
                    "highest_severity": "info",
                    "highest_confidence": "low",
                }
            group = singleton_groups[action_code]
            # Merge: blocking = OR of existing and new finding
            group["blocking"] = (
                group["blocking"] or ff["is_blocking"]
            )
        else:
            # Regular: aggregate by full key
            agg_key = compute_aggregation_key(
                action_code=action_code,
                repair_template_key=ff["repair_template_key"],
                rule_id=ff["rule_id"],
                secret_type=ff["secret_type"],
                blocking=ff["is_blocking"],
            )
            if agg_key not in regular_groups:
                regular_groups[agg_key] = {
                    "action_code": action_code,
                    "repair_template_key": ff["repair_template_key"],
                    "rule_id": ff["rule_id"],
                    "secret_type": ff["secret_type"],
                    "blocking": ff["is_blocking"],
                    "findings": [],
                    "related_files": set(),
                    "related_rule_ids": set(),
                    "highest_severity": "info",
                    "highest_confidence": "low",
                }
            group = regular_groups[agg_key]

        # Accumulate finding data
        group["findings"].append(ff)
        if ff["file_path"]:
            group["related_files"].add(ff["file_path"])
        if ff["rule_id"]:
            group["related_rule_ids"].add(ff["rule_id"])

        # Update highest severity
        if SEVERITY_ORDER.get(ff["severity"], 99) < SEVERITY_ORDER.get(
            group["highest_severity"], 99
        ):
            group["highest_severity"] = ff["severity"]

        # Update highest confidence
        if CONFIDENCE_ORDER.get(ff["confidence"], 99) < CONFIDENCE_ORDER.get(
            group["highest_confidence"], 99
        ):
            group["highest_confidence"] = ff["confidence"]

    return regular_groups, singleton_groups


# ---------------------------------------------------------------------------
# --- Group building ---
# ---------------------------------------------------------------------------

def _build_group_dict(
    group_data: dict,
    group_id: str,
    max_related_files: int,
) -> tuple[dict, bool]:
    """Build a serializable repair group dict from aggregated group data.

    Applies related_files limit (sorted, deduplicated, truncated).
    Risk-priority retention: higher severity findings' files are kept first.

    Returns:
        (group_dict, related_files_truncated)
    """
    action = get_action(group_data["action_code"])

    # Sort and deduplicate related_files
    all_files = sorted(group_data["related_files"])
    total_related_files = len(all_files)

    # Risk-priority retention: sort findings by severity desc, then
    # collect files from highest severity first.
    sorted_findings = sorted(
        group_data["findings"],
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 99),
            CONFIDENCE_ORDER.get(f["confidence"], 99),
            f["file_path"],
        ),
    )
    priority_files: list[str] = []
    seen: set[str] = set()
    for f in sorted_findings:
        fp = f["file_path"]
        if fp and fp not in seen:
            priority_files.append(fp)
            seen.add(fp)

    # Apply limit, keeping priority files first
    if len(priority_files) > max_related_files:
        returned_files = priority_files[:max_related_files]
        related_files_truncated = True
    else:
        returned_files = priority_files
        related_files_truncated = False

    related_rule_ids = sorted(group_data["related_rule_ids"])

    return {
        "group_id": group_id,
        "action_code": group_data["action_code"],
        "priority": action.priority,
        "blocking": group_data["blocking"],
        "highest_severity": group_data["highest_severity"],
        "highest_confidence": group_data["highest_confidence"],
        "title": action.title,
        "description": action.description,
        "related_rule_ids": related_rule_ids,
        "related_files": returned_files,
        "total_related_files": total_related_files,
        "returned_related_files": len(returned_files),
        "related_files_truncated": related_files_truncated,
        "finding_count": len(group_data["findings"]),
        "steps": list(action.steps),
        "commands": list(action.commands),
        "safety_notes": list(action.safety_notes),
        "verification_steps": list(action.verification_steps),
    }, related_files_truncated


# ---------------------------------------------------------------------------
# --- Sorting and group_id assignment ---
# ---------------------------------------------------------------------------

def _make_synthetic_group_data(action_code: str) -> dict:
    """Create a synthetic group_data dict for a safety action.

    Used when truncation requires adding MANUAL_REVIEW_REQUIRED or
    RERUN_SECURITY_SCAN that were not already present.
    """
    return {
        "action_code": action_code,
        "repair_template_key": "",
        "rule_id": "",
        "secret_type": "",
        "blocking": False,
        "findings": [],
        "related_files": set(),
        "related_rule_ids": set(),
        "highest_severity": "info",
        "highest_confidence": "low",
    }


def _sort_and_assign_ids(
    mandatory_groups: list[dict],
    optional_groups: list[dict],
    max_groups: int,
) -> tuple[list[dict], bool, bool]:
    """Sort groups deterministically and assign group_ids.

    Mandatory groups are ALWAYS preserved. Optional groups fill the
    remaining space up to max_groups.

    Algorithm:
    1. Sort mandatory and optional SEPARATELY.
    2. If mandatory alone exceeds max_groups → raise RepairPlanTooLargeError.
    3. Select all mandatory, then fill remaining slots with optional.
    4. If optional groups or related_files are truncated, add
       MANUAL_REVIEW_REQUIRED + RERUN_SECURITY_SCAN to mandatory
       (if not already present). If that makes mandatory exceed
       max_groups → raise RepairPlanTooLargeError.
    5. Combine selected mandatory + selected optional.
    6. Final deterministic sort — NO re-slicing after this point.
    7. Assign group_ids only after the final set is determined.

    Returns:
        (sorted_groups, groups_truncated, any_files_truncated)
        groups_truncated: True only if optional groups were omitted
    """
    max_related_files = max(1, int(settings.repair_max_related_files_per_group))

    # Compute sort key for each group
    def _sort_key(gd: dict) -> tuple:
        first_file = ""
        if gd["related_files"]:
            sorted_files = sorted(gd["related_files"])
            first_file = sorted_files[0] if sorted_files else ""
        action = get_action(gd["action_code"])
        return compute_group_sort_key(
            blocking=gd["blocking"],
            priority=action.priority,
            highest_severity=gd["highest_severity"],
            highest_confidence=gd["highest_confidence"],
            action_code=gd["action_code"],
            repair_template_key=gd["repair_template_key"],
            rule_id=gd["rule_id"],
            secret_type=gd["secret_type"],
            related_files_first=first_file,
        )

    # 1. Sort mandatory and optional separately
    mandatory_sorted = sorted(mandatory_groups, key=_sort_key)
    optional_sorted = sorted(optional_groups, key=_sort_key)

    # 2. Check if mandatory alone exceeds limit
    if len(mandatory_sorted) > max_groups:
        raise RepairPlanTooLargeError(
            "Mandatory repair groups exceed repair_max_groups"
        )

    # 3. Select optional groups to fill remaining slots
    remaining = max_groups - len(mandatory_sorted)
    selected_optional = optional_sorted[:remaining]
    groups_truncated = len(optional_sorted) > remaining

    # 4. Check for related_files truncation in the selected set
    any_files_truncated = any(
        len(gd["related_files"]) > max_related_files
        for gd in mandatory_sorted + selected_optional
    )

    # 5. If truncation occurred, ensure safety actions are in mandatory
    if groups_truncated or any_files_truncated:
        existing_actions = {gd["action_code"] for gd in mandatory_sorted}
        added = False
        for ac in (ACTION_MANUAL_REVIEW_REQUIRED, ACTION_RERUN_SECURITY_SCAN):
            if ac not in existing_actions:
                mandatory_sorted.append(_make_synthetic_group_data(ac))
                added = True

        if added:
            # Re-sort mandatory after adding
            mandatory_sorted = sorted(mandatory_sorted, key=_sort_key)

            # Re-check if mandatory now exceeds limit
            if len(mandatory_sorted) > max_groups:
                raise RepairPlanTooLargeError(
                    "Mandatory repair groups with safety actions "
                    "exceed repair_max_groups"
                )

            # Recalculate remaining and selected_optional
            remaining = max_groups - len(mandatory_sorted)
            selected_optional = optional_sorted[:remaining]
            groups_truncated = len(optional_sorted) > remaining

    # 6. Combine and final sort — NO re-slicing after this
    selected = mandatory_sorted + selected_optional
    selected.sort(key=_sort_key)

    # 7. Assign group_ids and build final dicts
    sorted_groups: list[dict] = []
    for idx, gd in enumerate(selected):
        group_id = f"RG{idx + 1:03d}"
        group_dict, files_truncated = _build_group_dict(
            gd, group_id, max_related_files
        )
        if files_truncated:
            any_files_truncated = True
        sorted_groups.append(group_dict)

    return sorted_groups, groups_truncated, any_files_truncated


# ---------------------------------------------------------------------------
# --- Partial plan detection ---
# ---------------------------------------------------------------------------

def _detect_partial_conditions(
    summary: dict,
    assessment: dict,
    findings: list,
    has_unknown_template: bool,
    has_blocking: bool,
) -> tuple[bool, list[str]]:
    """Detect partial plan conditions and determine which MANDATORY
    action groups must be added.

    This function is called BEFORE truncation, so it does NOT depend
    on groups_truncated or any_files_truncated. Those conditions are
    checked separately after truncation.

    Returns:
        (is_partial, mandatory_action_codes)
        is_partial: True if any pre-truncation partial condition is met
        mandatory_action_codes: action codes that MUST be added as
            mandatory groups (global singletons)
    """
    is_partial = False
    mandatory_actions: list[str] = []

    # --- Blocking findings → VERIFY_NO_SECRET_REMAINS + RERUN_SECURITY_SCAN ---
    if has_blocking:
        if ACTION_VERIFY_NO_SECRET_REMAINS not in mandatory_actions:
            mandatory_actions.append(ACTION_VERIFY_NO_SECRET_REMAINS)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- findings_truncated → REVIEW_SCAN_COVERAGE + RERUN_SECURITY_SCAN ---
    if summary.get("findings_truncated", False):
        is_partial = True
        if ACTION_REVIEW_SCAN_COVERAGE not in mandatory_actions:
            mandatory_actions.append(ACTION_REVIEW_SCAN_COVERAGE)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- scan errors → RESOLVE_SCAN_ERROR + RERUN_SECURITY_SCAN ---
    total_scan_errors = summary.get("total_scan_errors", 0)
    if isinstance(total_scan_errors, bool) or not isinstance(total_scan_errors, int):
        total_scan_errors = 0
    if total_scan_errors > 0:
        is_partial = True
        if ACTION_RESOLVE_SCAN_ERROR not in mandatory_actions:
            mandatory_actions.append(ACTION_RESOLVE_SCAN_ERROR)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- no files scanned → REVIEW_SCAN_COVERAGE + RERUN_SECURITY_SCAN ---
    total_files = summary.get("total_files_scanned", 0)
    if isinstance(total_files, bool) or not isinstance(total_files, int):
        total_files = 0
    if total_files == 0:
        is_partial = True
        if ACTION_REVIEW_SCAN_COVERAGE not in mandatory_actions:
            mandatory_actions.append(ACTION_REVIEW_SCAN_COVERAGE)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- assessment coverage partial → REVIEW_SCAN_COVERAGE + RERUN ---
    coverage = assessment.get("coverage", {})
    if isinstance(coverage, dict) and coverage.get("status") == "partial":
        is_partial = True
        if ACTION_REVIEW_SCAN_COVERAGE not in mandatory_actions:
            mandatory_actions.append(ACTION_REVIEW_SCAN_COVERAGE)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- assessment findings_truncated → REVIEW_SCAN_COVERAGE + RERUN ---
    if isinstance(coverage, dict) and coverage.get("findings_truncated", False):
        is_partial = True
        if ACTION_REVIEW_SCAN_COVERAGE not in mandatory_actions:
            mandatory_actions.append(ACTION_REVIEW_SCAN_COVERAGE)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- blocking_findings count > actual → REVIEW_SCAN_COVERAGE + RERUN ---
    total_blocking = summary.get("blocking_findings", 0)
    if isinstance(total_blocking, bool) or not isinstance(total_blocking, int):
        total_blocking = 0
    actual_blocking = sum(1 for f in findings if f.get("is_blocking", False))
    if total_blocking > actual_blocking:
        is_partial = True
        if ACTION_REVIEW_SCAN_COVERAGE not in mandatory_actions:
            mandatory_actions.append(ACTION_REVIEW_SCAN_COVERAGE)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    # --- unknown/missing template or rule → MANUAL_REVIEW + RERUN ---
    if has_unknown_template:
        is_partial = True
        if ACTION_MANUAL_REVIEW_REQUIRED not in mandatory_actions:
            mandatory_actions.append(ACTION_MANUAL_REVIEW_REQUIRED)
        if ACTION_RERUN_SECURITY_SCAN not in mandatory_actions:
            mandatory_actions.append(ACTION_RERUN_SECURITY_SCAN)

    return is_partial, mandatory_actions


# ---------------------------------------------------------------------------
# --- Core repair plan generation ---
# ---------------------------------------------------------------------------

def generate_repair_plan(
    task_id: str,
    scan_result: dict,
    summary: dict,
    scan_updated_at: str,
    assessment: dict,
    assessment_updated_at: str,
    assessment_policy_version: str,
    source_scan_updated_at: str,
) -> dict:
    """Compute a deterministic repair plan from persisted results.

    This is the core generation function. It takes already-desensitized
    scan result, summary, and assessment and produces a RepairPlan dict.

    Does NOT modify any input.
    Does NOT access temp directories or the network.
    Does NOT execute repository code.
    Does NOT call an LLM.

    Args:
        task_id:                    The task ID.
        scan_result:                The persisted scan result dict.
        summary:                    The persisted scan summary dict.
        scan_updated_at:            The scan_results.updated_at.
        assessment:                 The persisted assessment dict.
        assessment_updated_at:      The assessment_results.updated_at.
        assessment_policy_version:  The assessment_results.policy_version.
        source_scan_updated_at:     The assessment_results.source_scan_updated_at.

    Returns:
        A RepairPlan dict with the fixed structure.

    Note: created_at and updated_at are set to None — the persistence
    layer determines the final timestamps.
    """
    # 1. Validate consistency
    _validate_consistency(
        task_id, scan_result, summary, scan_updated_at,
        assessment, assessment_updated_at, assessment_policy_version,
        source_scan_updated_at,
    )

    # 2. Extract findings
    raw_findings = scan_result.get("findings", [])
    if not isinstance(raw_findings, list):
        raise RepairPlanInternalError("Findings is not a list")

    # 3. Extract and validate finding fields
    findings: list[dict] = []
    has_unknown_template = False
    for raw_f in raw_findings:
        if not isinstance(raw_f, dict):
            raise RepairPlanInternalError("Finding is not a dict")
        if raw_f.get("dimension", SENSITIVE_DATA_DIMENSION) != SENSITIVE_DATA_DIMENSION:
            continue
        ff = _extract_finding_fields(raw_f)
        # Sanitize file_path early — before aggregation and prompt
        ff["file_path"] = _sanitize_file_path(ff["file_path"])
        findings.append(ff)

    summary = scope_summary_to_sensitive_data(summary, len(findings))

    # Check for blocking findings
    has_blocking = any(f["is_blocking"] for f in findings)

    # 4. Expand findings into (action_code, finding_fields) pairs
    #    Also validates rule_id and template_key mappings
    all_pairs: list[tuple[str, dict]] = []
    for ff in findings:
        pairs, needs_manual, _mismatch = _expand_finding_actions(ff)
        all_pairs.extend(pairs)
        if needs_manual:
            has_unknown_template = True

    # 5. Detect partial conditions BEFORE any truncation
    is_partial, mandatory_action_codes = _detect_partial_conditions(
        summary, assessment, findings,
        has_unknown_template, has_blocking,
    )

    # 6. Add mandatory synthetic findings for partial conditions
    for ac in mandatory_action_codes:
        # Check if this action is already present from findings
        already_present = any(
            ac == pair[0] for pair in all_pairs
        )
        if not already_present:
            synthetic_finding = {
                "rule_id": "",
                "secret_type": "",
                "repair_template_key": "",
                "is_blocking": False,
                "severity": "info",
                "confidence": "low",
                "file_path": "",
            }
            all_pairs.append((ac, synthetic_finding))

    # 7. Aggregate into groups
    regular_groups, singleton_groups = _aggregate_groups(all_pairs)

    # 8. Split into mandatory and optional groups
    #    Mandatory = global singleton actions (safety-critical) +
    #                regular groups from blocking findings
    #    Optional = regular groups from non-blocking findings only
    #    blocking Finding's complete fixed action sequence must NEVER
    #    be treated as optional — it is always mandatory.
    mandatory_group_data: list[dict] = list(singleton_groups.values()) + [
        g for g in regular_groups.values() if g["blocking"]
    ]
    optional_group_data: list[dict] = [
        g for g in regular_groups.values() if not g["blocking"]
    ]

    # 9. Sort and assign group IDs (single pass, mandatory preserved)
    max_groups = max(1, int(settings.repair_max_groups))
    sorted_groups, groups_truncated, any_files_truncated = (
        _sort_and_assign_ids(
            mandatory_group_data, optional_group_data, max_groups,
        )
    )

    # 10. Post-truncation partial conditions
    if groups_truncated or any_files_truncated:
        is_partial = True

    # 11. Determine plan_status
    plan_status = "partial" if is_partial else "complete"

    # 12. Build summary (recalculated from final sorted_groups)
    blocking_repair_groups = sum(1 for g in sorted_groups if g["blocking"])
    manual_review_required = any(
        g["action_code"] == ACTION_MANUAL_REVIEW_REQUIRED
        for g in sorted_groups
    )
    coverage_warning = is_partial

    repair_summary = {
        "total_repair_groups": len(sorted_groups),
        "blocking_repair_groups": blocking_repair_groups,
        "manual_review_required": manual_review_required,
        "coverage_warning": coverage_warning,
        "groups_truncated": groups_truncated,
    }

    # 13. Generate verification steps
    verification_steps = _generate_verification_steps(
        plan_status, has_blocking
    )

    # 14. Generate agent prompt
    max_prompt_chars = max(1, int(settings.repair_max_agent_prompt_chars))
    agent_prompt = _generate_agent_prompt(
        sorted_groups, plan_status, max_prompt_chars
    )

    # 15. Assemble RepairPlan
    return {
        "schema_version": REPAIR_SCHEMA_VERSION,
        "policy_version": POLICY_VERSION,
        "repair_scope": REPAIR_SCOPE,
        "task_id": task_id,
        "plan_status": plan_status,
        "summary": repair_summary,
        "repair_groups": sorted_groups,
        "verification_steps": verification_steps,
        "agent_prompt": agent_prompt,
        "source_scan_updated_at": scan_updated_at,
        "source_assessment_updated_at": assessment_updated_at,
        "source_assessment_policy_version": assessment_policy_version,
        "created_at": None,
        "updated_at": None,
    }


# ---------------------------------------------------------------------------
# --- Database operations ---
# ---------------------------------------------------------------------------

def save_repair_result(
    task_id: str,
    repair_plan: dict,
    source_scan_updated_at: str,
    source_assessment_updated_at: str,
    source_assessment_policy_version: str,
) -> dict:
    """Persist a repair plan to the repair_results table.

    Persists one transaction with matching row and snapshot timestamps:
    - created_at is preserved on update (only set on first INSERT).
    - updated_at is always refreshed.

    Args:
        task_id:                        The authoritative task ID.
        repair_plan:                    The RepairPlan dict from
                                        generate_repair_plan().
        source_scan_updated_at:         The scan_results.updated_at.
        source_assessment_updated_at:   The assessment_results.updated_at.
        source_assessment_policy_version: The assessment_results.policy_version.

    Returns:
        The final safe persisted dict (as written to repair_json).

    Raises:
        RepairPlanTooLargeError: If serialized repair_json exceeds
            repair_max_json_bytes.
        RepairPlanPersistError: If any database operation fails.
        RepairPlanInternalError: If serialization fails.
    """
    now = now_iso()
    if hasattr(source_scan_updated_at, "isoformat"):
        source_scan_updated_at = source_scan_updated_at.isoformat()
    if hasattr(source_assessment_updated_at, "isoformat"):
        source_assessment_updated_at = source_assessment_updated_at.isoformat()
    from app.services.result_repository import ResultClaimLost, save_repair_plan_sync

    try:
        init_db()
        safe_plan = serialize_repair_plan(
            task_id=task_id,
            repair_plan=repair_plan,
            source_scan_updated_at=source_scan_updated_at,
            source_assessment_updated_at=source_assessment_updated_at,
            source_assessment_policy_version=source_assessment_policy_version,
            created_at=now,
            updated_at=now,
        )
        encoded = json.dumps(safe_plan, ensure_ascii=False, sort_keys=True)
        if len(encoded.encode("utf-8")) > max(1, int(settings.repair_max_json_bytes)):
            raise RepairPlanTooLargeError("repair_json exceeds repair_max_json_bytes")

        summary = safe_plan["summary"]
        return save_repair_plan_sync(
            task_id,
            {
                "schema_version": safe_plan["schema_version"],
                "policy_version": safe_plan["policy_version"],
                "repair_scope": safe_plan["repair_scope"],
                "repair_json": safe_plan,
                "plan_status": safe_plan["plan_status"],
                "total_repair_groups": summary["total_repair_groups"],
                "blocking_repair_groups": summary["blocking_repair_groups"],
                "source_scan_updated_at": source_scan_updated_at,
                "source_assessment_updated_at": source_assessment_updated_at,
                "source_assessment_policy_version": source_assessment_policy_version,
                "updated_at": now,
            },
        )
    except (RepairPlanTooLargeError, RepairPlanInternalError, ResultClaimLost):
        raise
    except Exception:
        raise RepairPlanPersistError("Failed to persist repair plan")



def _validate_repair_read(data: Any, task_id: str, columns: dict | None) -> dict | None:
    if columns is None:
        return None
    return _validate_persisted_repair_plan(data, task_id, columns)


def get_repair_result(task_id: str) -> dict | None:
    """Read the report and its metadata in the same database query."""
    from app.services.result_repository import get_repair_plan_with_columns_sync

    init_db()
    try:
        data, columns = get_repair_plan_with_columns_sync(task_id)
    except Exception:
        raise RepairPlanInternalError("Failed to parse repair plan JSON") from None
    return _validate_repair_read(data, task_id, columns)


async def get_repair_result_async(task_id: str) -> dict | None:
    """Read the same report snapshot on the pooled async connection."""
    from app.services.result_repository import get_repair_plan_with_columns_async

    try:
        data, columns = await get_repair_plan_with_columns_async(task_id)
    except Exception:
        raise RepairPlanInternalError("Failed to parse repair plan JSON") from None
    return _validate_repair_read(data, task_id, columns)


def get_repair_plan_available(task_id: str) -> bool:
    """Lightweight check for status polling — True if repair plan exists."""
    from app.services.result_repository import get_repair_plan_available_sync

    init_db()
    return get_repair_plan_available_sync(task_id)


# ---------------------------------------------------------------------------
# --- Orchestrator: generate + persist ---
# ---------------------------------------------------------------------------

def generate_and_save_repair_plan(task_id: str) -> dict:
    """Generate from one source snapshot and persist under the current attempt."""
    inputs = _read_repair_inputs(task_id)
    plan = generate_repair_plan(task_id, **inputs)
    return save_repair_result(
        task_id=task_id,
        repair_plan=plan,
        source_scan_updated_at=inputs["scan_updated_at"],
        source_assessment_updated_at=inputs["assessment_updated_at"],
        source_assessment_policy_version=inputs["assessment_policy_version"],
    )
