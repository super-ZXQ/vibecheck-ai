"""Verify a running production Compose stack with a synthetic ZIP upload."""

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


def compose(*args: str) -> None:
    subprocess.run([*COMPOSE, *args], check=True, timeout=45)


def get_json(path: str, key: str) -> dict:
    request = Request(API + path, headers={"X-Submitter-Key": key})
    with urlopen(request, timeout=3) as response:
        return json.load(response)


def submit_upload(key: str, source: str) -> str:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as project:
        project.writestr("demo/check.py", source)
    boundary = uuid.uuid4().hex
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="demo.zip"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode() + archive.getvalue() + f"\r\n--{boundary}--\r\n".encode()
    request = Request(API + "/api/check/upload", data=body, headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "X-Submitter-Key": key,
    })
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


def verify_database_restart(key: str) -> None:
    compose("stop", "--timeout", "2", "postgres")
    try:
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
    task_id = submit_upload(key, 'def check(order):\n    assert order > 0, "positive only"\n')
    report = wait_for_report(f"/api/check/{task_id}", key)
    assert report["blocks"]["source_quality"]["items"] == []


def main() -> None:
    key = uuid.uuid4().hex + uuid.uuid4().hex
    compose("pause", "worker")
    try:
        task_id = submit_upload(
            key, 'def check(order):\n    assert (order > 0, "positive only")\nlimits = {(-1, "eu"): 1, (-1, "eu"): 2}\n',
        )
        path = f"/api/check/{task_id}"
        assert get_json(path, key)["status"] == "pending"
        compose("restart", "backend")
        wait_for_readiness(key)
        assert get_json(path, key)["status"] == "pending"
    finally:
        compose("unpause", "worker")

    report = wait_for_report(path, key)
    defects = report["blocks"]["source_quality"]["items"]
    assert {(defect["rule_id"], defect["evidence"][0]["line_start"]) for defect in defects} == {
        ("PY_ASSERT_TUPLE", 2), ("PY_DUPLICATE_KEY", 3),
    }
    repair = get_json(f"{path}/repair-plan", key)
    assert repair["plan_status"] == "complete" and repair["repair_groups"] == []

    try:
        get_json(path, uuid.uuid4().hex + uuid.uuid4().hex)
    except HTTPError as error:
        assert error.code == 404
    else:
        raise AssertionError("Task was visible to a different submitter")

    compose(
        "exec", "-T", "worker", "sh", "-ec",
        'for attempt in $(seq 1 15); do [ -e "$1" ] || exit 0; sleep 1; done; exit 1',
        "check-cleanup", f"/run/vibecheck-handoff/uploads/upload-{task_id}",
    )
    verify_database_restart(key)
    print("Worker completed uploads after API and PostgreSQL restarts; reports, ownership and cleanup verified.")


if __name__ == "__main__":
    main()
