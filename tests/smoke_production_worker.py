"""Verify a running production Compose stack with a synthetic ZIP upload."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import uuid
import zipfile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

API = f"http://127.0.0.1:{os.getenv('BACKEND_PORT', '8000')}"
COMPOSE = ["docker", "compose", "-f", "docker-compose.production.yml", *sys.argv[1:]]
CREDENTIAL_FIXTURE = "synthetic-task-credential"
SOURCE_FIXTURE = (
    'def check(order):\n    assert (order > 0, "positive only")\n'
    'limits = {(-1, "eu"): 1, (-1, "eu"): 2}\n'
)
TYPESCRIPT_FIXTURE = "export const policy = {\n  retries: 2,\n  retries: 2,\n};\n"


def compose(*args: str) -> None:
    subprocess.run([*COMPOSE, *args], check=True, timeout=45)


def get_json(path: str, key: str) -> dict:
    request = Request(API + path, headers={"X-Submitter-Key": key})
    with urlopen(request, timeout=3) as response:
        return json.load(response)


def submit_upload(key: str, source: str, credential: str | None = None, *, typescript: str | None = None) -> str:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as project:
        project.writestr("demo/check.py", source)
        if typescript is not None:
            project.writestr("demo/policy.ts", typescript)
    boundary = uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="demo.zip"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode() + archive.getvalue() + f"\r\n--{boundary}--\r\n".encode()
    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "X-Submitter-Key": key,
    }
    if credential is not None:
        # A partial override can verify storage without making an LLM request.
        headers["X-LLM-API-KEY"] = credential
    request = Request(API + "/api/check/upload", data=body, headers=headers)
    with urlopen(request, timeout=10) as response:
        assert response.status == 202
        task = json.load(response)
    assert task["status"] == "pending", task
    return str(uuid.UUID(task["task_id"]))


def wait_for_readiness(key: str) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            if get_json("/api/ready", key)["status"] == "ready":
                return
        except (URLError, OSError):
            pass
        time.sleep(1)
    raise TimeoutError("API did not recover from restart")


def wait_for_report(path: str, key: str) -> dict:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        task = get_json(path, key)
        if task["status"] == "completed":
            return get_json(f"{path}/quality-report", key)
        assert task["status"] in {"pending", "running"}, task
        time.sleep(1)
    raise TimeoutError("Worker did not complete the uploaded task")


def verify_database_restart(path: str, key: str) -> None:
    compose("stop", "--timeout", "2", "postgres")
    try:
        for endpoint in (path, f"{path}/quality-report"):
            try:
                get_json(endpoint, key)
            except HTTPError as error:
                assert error.code == 503 and error.headers["Retry-After"] == "2"
                assert json.load(error)["detail"]["error_code"] == "DATABASE_UNAVAILABLE"
            else:
                raise AssertionError(f"{endpoint} responded successfully with PostgreSQL stopped")

        # Liveness is independent of the database, but readiness must fail.
        compose("exec", "-T", "worker", "python", "-c", """
from urllib.error import HTTPError
from urllib.request import urlopen

try:
    urlopen('http://127.0.0.1:8001/ready', timeout=5).close()
except HTTPError as error:
    assert error.code == 503
else:
    raise AssertionError('Worker is ready with PostgreSQL stopped')
with urlopen('http://127.0.0.1:8001/health', timeout=5) as response:
    assert response.status == 200
""")
    finally:
        compose("start", "postgres")

    wait_for_readiness(key)
    assert get_json(path, key)["status"] == "completed"
    assert get_json(f"{path}/quality-report", key)["task_id"] == path.rsplit("/", 1)[-1]
    task_id = submit_upload(
        key, 'def check(order):\n    assert order > 0, "positive only"\n',
        typescript="export const policy = { retries: 2 };\n",
    )
    report = wait_for_report(f"/api/check/{task_id}", key)
    assert report["blocks"]["source_quality"]["items"] == []


def verify_pending_inputs(task_id: str) -> None:
    compose("run", "--rm", "--no-deps", "worker", "python", "-c", """
import asyncio
import secrets
import sys

from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import settings
from app.db.models import TaskInputRow
from app.db.session import get_session_factory
from app.services.task_input_service import load_task_credentials
from app.services.task_manager import claim_next_pending_async, has_incompatible_task_inputs_async

async def main():
    task_id, credential = sys.argv[1:]
    async with get_session_factory()() as session:
        rows = await session.scalars(
            select(TaskInputRow.ciphertext).where(TaskInputRow.task_id == task_id)
        )
        parts = list(rows)
    assert len(parts) > 2
    assert all(credential.encode() not in part and b"positive only" not in part for part in parts)
    assert await load_task_credentials(task_id) == {"api_key": credential, "base_url": "", "model": ""}
    settings.task_handoff_key = SecretStr(secrets.token_hex(32))
    assert await has_incompatible_task_inputs_async()
    assert await claim_next_pending_async("mismatched-key-smoke") is None

asyncio.run(main())
""", task_id, CREDENTIAL_FIXTURE)


def verify_recreated_services(key: str) -> str:
    compose("stop", "--timeout", "2", "worker")
    try:
        task_id = submit_upload(key, SOURCE_FIXTURE, CREDENTIAL_FIXTURE, typescript=TYPESCRIPT_FIXTURE)
        path = f"/api/check/{task_id}"
        assert get_json(path, key)["status"] == "pending"
        compose("rm", "--stop", "--force", "worker", "backend", "postgres")
        compose("up", "-d", "--wait", "--wait-timeout", "35", "backend")
        wait_for_readiness(key)
        assert get_json(path, key)["status"] == "pending"
        verify_pending_inputs(task_id)
    finally:
        compose("up", "-d", "--wait", "--wait-timeout", "35", "worker")
    return path


def main() -> None:
    key = uuid.uuid4().hex + uuid.uuid4().hex
    path = verify_recreated_services(key)
    task_id = path.rsplit("/", 1)[-1]

    report = wait_for_report(path, key)
    status = get_json(path, key)
    assert status["file_count"] == 2 and status["total_size"] == len((SOURCE_FIXTURE + TYPESCRIPT_FIXTURE).encode())
    assert status["top_level_dir"] == "demo"
    defects = report["blocks"]["source_quality"]["items"]
    assert {(defect["rule_id"], defect["evidence"][0]["line_start"]) for defect in defects} == {
        ("PY_ASSERT_TUPLE", 2), ("PY_DUPLICATE_KEY", 3), ("JS_DUPLICATE_PROPERTY", 3),
    }
    duplicate, = [defect for defect in defects if defect["rule_id"] == "JS_DUPLICATE_PROPERTY"]
    assert duplicate["fixability"] == "diff_only"
    assert [evidence["line_start"] for evidence in duplicate["evidence"]] == [3, 2]
    repair = get_json(f"{path}/repair-plan", key)
    assert repair["plan_status"] == "complete" and repair["repair_groups"] == []

    try:
        get_json(path, uuid.uuid4().hex + uuid.uuid4().hex)
    except HTTPError as error:
        assert error.code == 404
    else:
        raise AssertionError("Task was visible to a different submitter")

    count = subprocess.check_output([
        *COMPOSE, "exec", "-T", "postgres", "sh", "-ec",
        'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"',
        "verify-cleanup", f"SELECT count(*) FROM task_inputs WHERE task_id = '{task_id}'",
    ], text=True, timeout=10).strip()
    assert count == "0"
    verify_database_restart(path, key)
    print("Queued input survived API, Worker and PostgreSQL recreation; encryption, reports and cleanup verified.")


if __name__ == "__main__":
    main()
