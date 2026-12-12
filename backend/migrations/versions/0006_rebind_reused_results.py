"""Rebind historical report copies to their destination task and source versions."""

from __future__ import annotations

import json
import logging

import sqlalchemy as sa
from alembic import op

revision = "0006_rebind_reused_results"
down_revision = "0005_task_result_reuse"
branch_labels = None
depends_on = None

_REPORTS = (
    ("assessment_results", "assessment_json"),
    ("repair_results", "repair_json"),
    ("llm_analysis_results", "analysis_json"),
    ("quality_check_results", "quality_json"),
)


def _rebind_report(row, table: str) -> dict | None:
    try:
        payload = json.loads(row["payload"])
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("task_id"), str):
        return None

    payload["task_id"] = row["task_id"]
    values = {"scan_version": row["scan_version"].isoformat()}
    if table in ("assessment_results", "repair_results"):
        payload["created_at"] = row["created_at"].isoformat()
        payload["updated_at"] = row["updated_at"].isoformat()
    if table == "repair_results":
        assessment_version = row["assessment_version"]
        if assessment_version is None:
            return None
        values["assessment_version"] = assessment_version.isoformat()
        payload["source_scan_updated_at"] = values["scan_version"]
        payload["source_assessment_updated_at"] = values["assessment_version"]

    return {
        **values,
        "task_id": row["task_id"],
        "payload": json.dumps(payload, ensure_ascii=False),
    }


def upgrade() -> None:
    connection = op.get_bind()
    skipped = 0
    for table, payload_column in _REPORTS:
        rows_query = sa.text(f"""
            SELECT report.task_id, report.{payload_column} AS payload,
                   report.created_at, report.updated_at, scan.updated_at AS scan_version,
                   assessment.updated_at AS assessment_version
            FROM {table} AS report
            JOIN tasks AS task ON task.id = report.task_id
            JOIN scan_results AS scan ON scan.task_id = task.id
            LEFT JOIN assessment_results AS assessment ON assessment.task_id = task.id
            WHERE task.status = 'completed' AND task.reused_from_task_id IS NOT NULL
              AND report.task_id > :cursor
            ORDER BY report.task_id
            LIMIT 250
        """)
        assessment_column = ", source_assessment_updated_at = :assessment_version" if table == "repair_results" else ""
        write_report = sa.text(f"""
            UPDATE {table}
            SET {payload_column} = :payload, source_scan_updated_at = :scan_version{assessment_column}
            WHERE task_id = :task_id
        """)
        cursor = ""
        while rows := connection.execute(rows_query, {"cursor": cursor}).mappings().all():
            updates = []
            for row in rows:
                update = _rebind_report(row, table)
                if update is None:
                    skipped += 1
                else:
                    updates.append(update)
            if updates:
                connection.execute(write_report, updates)
            cursor = rows[-1]["task_id"]

    if skipped:
        logging.getLogger(__name__).warning("Skipped %d invalid reused reports during repair", skipped)


def downgrade() -> None:
    # This revision repairs incorrect data without changing the schema.
    pass
