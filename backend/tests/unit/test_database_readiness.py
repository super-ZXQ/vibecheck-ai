"""Readiness derives required schema from ORM metadata."""

from __future__ import annotations

import asyncio

import pytest

from app.db import session as db_session


class _FakeResult:
    def __init__(self, columns: set[tuple[str, str]]) -> None:
        self._rows = sorted(columns)

    def __iter__(self):
        return iter(self._rows)


class _FakeConnection:
    def __init__(self, columns: set[tuple[str, str]]) -> None:
        self._columns = columns

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None

    async def execute(self, statement):
        return _FakeResult(self._columns)


class _FakeEngine:
    def __init__(self, columns: set[tuple[str, str]]) -> None:
        self._columns = columns

    def connect(self):
        return _FakeConnection(self._columns)


def _required_columns() -> set[tuple[str, str]]:
    from app.db import models  # noqa: F401
    from app.db.base import Base

    return {
        (table.name, column.name)
        for table in Base.metadata.sorted_tables
        for column in table.columns
    }


def _check(monkeypatch, present: set[tuple[str, str]]) -> None:
    monkeypatch.setattr(
        db_session, "get_engine", lambda: _FakeEngine(present)
    )
    asyncio.run(db_session.check_database_ready())


def test_ready_when_all_metadata_columns_exist(monkeypatch):
    _check(monkeypatch, _required_columns())


def test_missing_migrated_table_fails_with_actionable_message(monkeypatch):
    present = {column for column in _required_columns() if column[0] != "quality_check_results"}
    with pytest.raises(RuntimeError, match="quality_check_results"):
        _check(monkeypatch, present)


def test_missing_column_on_existing_table_fails_readiness(monkeypatch):
    present = _required_columns() - {("tasks", "allow_result_reuse")}
    with pytest.raises(RuntimeError, match=r"tasks\.allow_result_reuse"):
        _check(monkeypatch, present)
    with pytest.raises(RuntimeError, match="alembic upgrade head"):
        _check(monkeypatch, present)
