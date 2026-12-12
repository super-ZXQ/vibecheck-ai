"""Canonical repair plan serialization and persisted snapshot validation."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.core.config import settings
from app.services.repair_content import (
    RepairPlanInternalError,
    RepairPlanSerializationError,
    _generate_agent_prompt,
    _generate_verification_steps,
    _has_forbidden_unicode,
    _safe_masked_str,
    _sanitize_file_path,
    _strict_bool,
    _strict_int,
    _validate_rule_id_for_output,
    canonical_action_fields,
    validate_saved_agent_prompt,
)
from app.services.repair_policy import (
    ACTION_MANUAL_REVIEW_REQUIRED,
    ACTION_RERUN_SECURITY_SCAN,
    ACTION_RESOLVE_SCAN_ERROR,
    ACTION_REVIEW_SCAN_COVERAGE,
    CONFIDENCE_ORDER,
    POLICY_VERSION,
    REPAIR_SCHEMA_VERSION,
    REPAIR_SCOPE,
    SEVERITY_ORDER,
    is_supported_assessment_policy,
    is_valid_action_code,
)

_VERSION_FIELDS = {
    "schema_version": REPAIR_SCHEMA_VERSION,
    "policy_version": POLICY_VERSION,
    "repair_scope": REPAIR_SCOPE,
}
_TIMESTAMP_FIELDS = (
    "source_scan_updated_at", "source_assessment_updated_at", "created_at", "updated_at",
)
_IDENTITY_FIELDS = ("task_id", "source_assessment_policy_version", *_TIMESTAMP_FIELDS)
_COUNT_FIELDS = ("total_repair_groups", "blocking_repair_groups")
_TOP_FIELDS = _VERSION_FIELDS.keys() | set(_IDENTITY_FIELDS) | {
    "plan_status", "summary", "repair_groups", "verification_steps", "agent_prompt",
}
_GROUP_FIELDS = {
    "group_id", "action_code", "blocking", "highest_severity", "highest_confidence",
    "related_rule_ids", "related_files", "total_related_files", "returned_related_files",
    "related_files_truncated", "finding_count",
}
_PARTIAL_ACTIONS = {
    ACTION_MANUAL_REVIEW_REQUIRED, ACTION_REVIEW_SCAN_COVERAGE, ACTION_RESOLVE_SCAN_ERROR,
}
_TRUNCATION_ACTIONS = {ACTION_MANUAL_REVIEW_REQUIRED, ACTION_RERUN_SECURITY_SCAN}


def _validate_identity(identity: dict, error_cls: type[Exception]) -> None:
    for field in _IDENTITY_FIELDS:
        value = identity.get(field)
        if type(value) is not str or not value:
            raise error_cls(f"{field} is not a non-empty string")
    if _has_forbidden_unicode(identity["task_id"]):
        raise error_cls("task_id contains control characters")
    if not is_supported_assessment_policy(identity["source_assessment_policy_version"]):
        raise error_cls("source_assessment_policy_version is not supported")


def _plan_status(value: Any) -> str:
    if not isinstance(value, str) or value not in ("complete", "partial"):
        raise RepairPlanSerializationError("Invalid plan_status")
    return value


def _action_code(value: Any) -> str:
    if not isinstance(value, str) or not is_valid_action_code(value):
        raise RepairPlanSerializationError("Invalid action_code")
    return value


def _validate_group_metadata(group: dict, position: int) -> None:
    if group["group_id"] != f"RG{position:03d}":
        raise RepairPlanSerializationError("group_id does not match its position")
    for field, choices in (
        ("highest_severity", SEVERITY_ORDER), ("highest_confidence", CONFIDENCE_ORDER),
    ):
        value = group[field]
        if not isinstance(value, str) or value not in choices:
            raise RepairPlanSerializationError(f"{field} not in fixed enum")
    _strict_int(group["finding_count"], minimum=0)
    _strict_bool(group["blocking"])


def _rule_ids(values: Any) -> list[str]:
    if not isinstance(values, list):
        raise RepairPlanSerializationError("related_rule_ids must be a list")
    return sorted({_validate_rule_id_for_output(value) for value in values})


def _file_list(values: Any) -> list[str]:
    if not isinstance(values, list):
        raise RepairPlanSerializationError("related_files must be a list")
    paths: set[str] = set()
    for value in values:
        normalized = _sanitize_file_path(value)
        if not normalized:
            raise RepairPlanSerializationError("related_files contains empty path")
        if _sanitize_file_path(normalized) != normalized:
            raise RepairPlanSerializationError("related_files path is not canonical")
        paths.add(normalized)
    return sorted(paths)


def _validate_file_counts(group: dict, file_count: int) -> tuple[int, bool]:
    total = _strict_int(group.get("total_related_files", 0), minimum=0)
    returned = _strict_int(group.get("returned_related_files", 0), minimum=0)
    truncated = _strict_bool(group.get("related_files_truncated", False))
    if returned != file_count or total < returned or truncated != (total > returned):
        raise RepairPlanSerializationError("related_files counts are inconsistent")
    return total, truncated


def _serialize_repair_group(group: Any, position: int) -> dict:
    if not isinstance(group, dict):
        raise RepairPlanSerializationError("Repair group must be a dict")
    action_code = _action_code(_safe_masked_str(group.get("action_code")))
    original_files = group.get("related_files", [])
    files = _file_list(original_files)
    total, truncated = _validate_file_counts(group, len(original_files))
    safe_group = {
        "group_id": _safe_masked_str(group.get("group_id")),
        "action_code": action_code,
        "blocking": group.get("blocking", False),
        "highest_severity": _safe_masked_str(group.get("highest_severity")),
        "highest_confidence": _safe_masked_str(group.get("highest_confidence")),
        "related_rule_ids": _rule_ids(group.get("related_rule_ids", [])),
        "related_files": files,
        "total_related_files": total if truncated else len(files),
        "returned_related_files": len(files),
        "related_files_truncated": truncated,
        "finding_count": group.get("finding_count", 0),
        **canonical_action_fields(action_code),
    }
    _validate_group_metadata(safe_group, position)
    return safe_group


def _validate_saved_group(group: Any, position: int) -> None:
    if not isinstance(group, dict):
        raise RepairPlanInternalError("repair_group is not a dict")
    policy_fields = canonical_action_fields(_action_code(group.get("action_code")))
    if set(group) != _GROUP_FIELDS | policy_fields.keys():
        raise RepairPlanInternalError("repair_group field set mismatch")
    _validate_group_metadata(group, position)
    _strict_int(group["priority"])
    if any(group[field] != value for field, value in policy_fields.items()):
        raise RepairPlanInternalError("repair_group does not match frozen action policy")

    rules = group["related_rule_ids"]
    files = group["related_files"]
    if rules != _rule_ids(rules):
        raise RepairPlanInternalError("related_rule_ids not in sorted order or contains duplicates")
    if files != _file_list(files):
        raise RepairPlanInternalError("related_files not normalized or contains duplicates")
    _validate_file_counts(group, len(files))


def _build_summary(groups: list[dict], status: str, groups_truncated: bool) -> dict:
    return {
        "total_repair_groups": len(groups),
        "blocking_repair_groups": sum(group["blocking"] for group in groups),
        "manual_review_required": any(group["action_code"] == ACTION_MANUAL_REVIEW_REQUIRED for group in groups),
        "coverage_warning": status == "partial",
        "groups_truncated": groups_truncated,
    }


def _validate_repair_snapshot_semantics(
    plan_status: str, summary: dict, repair_groups: list[dict], error_cls: type[Exception],
) -> None:
    partial = plan_status == "partial"
    if summary["coverage_warning"] != partial:
        raise error_cls("coverage_warning does not match plan_status")
    actions = {group["action_code"] for group in repair_groups}
    truncated = summary["groups_truncated"] or any(group["related_files_truncated"] for group in repair_groups)
    if partial != bool(actions & _PARTIAL_ACTIONS or truncated):
        raise error_cls("plan_status does not match its partial conditions")
    if truncated and not _TRUNCATION_ACTIONS <= actions:
        raise error_cls("truncation requires MANUAL_REVIEW_REQUIRED and RERUN_SECURITY_SCAN")


def serialize_repair_plan(
    task_id: str,
    repair_plan: dict,
    source_scan_updated_at: str,
    source_assessment_updated_at: str,
    source_assessment_policy_version: str,
    created_at: str,
    updated_at: str,
) -> dict:
    """Whitelist all persisted fields and rebuild action text from the policy."""
    if not isinstance(repair_plan, dict):
        raise RepairPlanSerializationError("Repair plan must be a dict")
    identity = {
        "task_id": task_id,
        "source_scan_updated_at": source_scan_updated_at,
        "source_assessment_updated_at": source_assessment_updated_at,
        "source_assessment_policy_version": source_assessment_policy_version,
        "created_at": created_at,
        "updated_at": updated_at,
    }
    _validate_identity(identity, RepairPlanSerializationError)
    status = _plan_status(repair_plan.get("plan_status"))
    groups = repair_plan.get("repair_groups", [])
    if not isinstance(groups, list):
        raise RepairPlanSerializationError("repair_groups must be a list")
    safe_groups = [_serialize_repair_group(group, position) for position, group in enumerate(groups, 1)]

    raw_summary = repair_plan.get("summary", {})
    truncated = _strict_bool(raw_summary.get("groups_truncated", False)) if isinstance(raw_summary, dict) else False
    summary = _build_summary(safe_groups, status, truncated)
    _validate_repair_snapshot_semantics(status, summary, safe_groups, RepairPlanSerializationError)
    return {
        **_VERSION_FIELDS,
        **{field: _safe_masked_str(value) for field, value in identity.items()},
        "plan_status": status,
        "summary": summary,
        "repair_groups": safe_groups,
        "verification_steps": _generate_verification_steps(status, bool(summary["blocking_repair_groups"])),
        "agent_prompt": _generate_agent_prompt(
            safe_groups, status, max(1, int(settings.repair_max_agent_prompt_chars)),
        ),
    }


def _validate_saved_summary(summary: Any, groups: list[dict], status: str) -> None:
    if not isinstance(summary, dict):
        raise RepairPlanInternalError("summary is not a dict")
    expected = _build_summary(groups, status, _strict_bool(summary.get("groups_truncated")))
    if set(summary) != set(expected) or any(
        type(summary[key]) is not type(value) or summary[key] != value for key, value in expected.items()
    ):
        raise RepairPlanInternalError("summary does not match repair_groups and plan_status")
    _validate_repair_snapshot_semantics(status, summary, groups, RepairPlanInternalError)


def _iso_timestamp(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def _validate_against_row(result: dict, columns: dict) -> None:
    identity: dict[str, Any] = {field: columns.get(field) for field in _IDENTITY_FIELDS}
    for field in _TIMESTAMP_FIELDS:
        identity[field] = _iso_timestamp(identity[field])
    _validate_identity(identity, RepairPlanInternalError)

    for field in (*_VERSION_FIELDS, "task_id", "plan_status", "source_assessment_policy_version"):
        value = columns.get(field)
        if type(value) is not type(result[field]) or value != result[field]:
            raise RepairPlanInternalError(f"{field} JSON/DB mismatch")
    for field in _COUNT_FIELDS:
        if _strict_int(columns.get(field), minimum=0) != result["summary"][field]:
            raise RepairPlanInternalError(f"{field} JSON/DB mismatch")
    for field in _TIMESTAMP_FIELDS:
        if identity[field].strip().replace("Z", "+00:00") != result[field].strip().replace("Z", "+00:00"):
            raise RepairPlanInternalError(f"{field} JSON/DB mismatch")


def _validate_persisted_repair_plan(result: Any, task_id: str, db_columns: dict) -> dict:
    """Validate one immutable pair of JSON and database columns before returning it."""
    if not isinstance(result, dict) or set(result) != _TOP_FIELDS:
        raise RepairPlanInternalError("Repair plan top-level field set mismatch")
    for field, value in _VERSION_FIELDS.items():
        if type(result[field]) is not type(value) or result[field] != value:
            raise RepairPlanInternalError(f"{field} mismatch")
    _validate_identity(result, RepairPlanInternalError)
    if result["task_id"] != task_id:
        raise RepairPlanInternalError("task_id mismatch")
    status = _plan_status(result["plan_status"])

    groups = result["repair_groups"]
    if not isinstance(groups, list):
        raise RepairPlanInternalError("repair_groups is not a list")
    for position, group in enumerate(groups, 1):
        _validate_saved_group(group, position)
    summary = result["summary"]
    _validate_saved_summary(summary, groups, status)
    verification_steps = _generate_verification_steps(status, bool(summary["blocking_repair_groups"]))
    if result["verification_steps"] != verification_steps:
        raise RepairPlanInternalError("verification_steps does not match frozen policy")
    validate_saved_agent_prompt(result["agent_prompt"], groups, status)
    _validate_against_row(result, db_columns)
    return result
