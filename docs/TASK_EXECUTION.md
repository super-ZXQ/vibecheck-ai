# Task Execution Model

VibeCheck uses a bounded PostgreSQL task queue. PostgreSQL transactions and
`SELECT ... FOR UPDATE SKIP LOCKED` coordinate work across worker processes.

## Service boundaries

| Service | Responsibilities |
| --- | --- |
| API (`app.main:app`, role `api`) | Validate submissions, atomically admit tasks, request cancellation, serve persisted status and reports |
| Worker (`app.worker:app`, role `worker`) | Claim jobs, renew leases, scan sources, publish reports, recover expired leases, clean temporary resources |
| PostgreSQL | Durable task state, leases, concurrency limit, encrypted task inputs, results |

Production Compose runs the services separately. Both Python services verify
the migrated schema at startup. Each service has private scratch space and
uses PostgreSQL to exchange task inputs. The `combined` role can run the API
and worker in one process for local development.

The worker exposes internal `/health`, `/ready` and `/metrics`. A database
connection failure during a queue poll is retried. Once the connection is
back, the worker can claim tasks and recover expired leases again. Pending
uploads and completed reports survive service recreation as long as the
PostgreSQL volume and task input key are retained.

## Task input handoff

- The API validates uploaded archives and folder paths before admission.
- Validated entries are encrypted in bounded blocks with AES-256-GCM. Each
  block binds the task ID, purpose and sequence position. The Worker verifies
  the ordered stream and its end marker before scanning.
- The input rows and task commit in one transaction. The deferred foreign key
  lets uploads stream before taking the queue admission lock. A rejected
  admission rolls back its input rows.
- A retry builds a fresh scratch directory from the same stored input.
  Completion, failure, cancellation and exhausted leases delete the encrypted
  inputs in the transaction that changes the task status.
- Claiming checks the expected handoff key. A worker with a different key
  reports `key_mismatch` in readiness and leaves those tasks queued with their
  retry budget intact.

## Status machine

| Status | Meaning | API `status` |
| --- | --- | --- |
| `pending` | Queued or waiting for retry (`next_attempt_at`) | `pending` |
| `running` | Claimed by a worker with an active lease | `running` |
| `completed` | Pipeline finished; results persisted | `completed` |
| `failed` | Terminal failure (permanent error or retries exhausted) | `failed` |
| `cancelled` | Cancel requested; resources released | `failed` (`TASK_CANCELLED`) |
| `dead` | Lease expired after max attempts (crash recovery terminal) | `failed` |

Legal transitions (terminal states never return to `running`):

```
pending  → running | completed | failed | cancelled | dead
running  → running | completed | failed | cancelled | dead | pending (retry/recover)
completed/failed/cancelled/dead → ∅
```

## Schema authority

- **Alembic** owns the PostgreSQL schema (`alembic upgrade head`)
- `create_all` is reserved for isolated tests and combined local development
- The production database uses `postgresql+asyncpg://...`

## Atomic claim (PostgreSQL)

`claim_next_pending_async(worker_id)`:

1. Open an `AsyncSession` transaction and lock the shared running budget
2. Count running tasks and return when the shared `MAX_RUNNING_TASKS` limit is reached
3. `SELECT` one claimable task with `status = pending`, `cancelled_at IS NULL`, and
   `next_attempt_at` due — `ORDER BY next_attempt_at NULLS FIRST, created_at`
   with `FOR UPDATE SKIP LOCKED LIMIT 1`
4. Guarded `UPDATE` to `running` with `worker_id`, `lease_expires_at`,
   `last_heartbeat_at`, `attempt_count + 1`, `next_attempt_at = NULL`
5. Clear any report snapshots from the previous attempt and commit the claim

PostgreSQL enforces both unique claims and the shared limit across dispatcher processes.

## Lease, heartbeat, recovery

- Config: `TASK_LEASE_SECONDS`, `TASK_HEARTBEAT_SECONDS`, `LEASE_REAPER_SECONDS`
  (must be ≤ lease), `MAX_TASK_ATTEMPTS`, `RETRY_BASE_SECONDS`,
  `RETRY_MAX_SECONDS`, `MAX_RUNNING_TASKS`
- Times stored as `TIMESTAMPTZ` (timezone-aware UTC in Python)
- Workers `await touch_heartbeat_async()` to extend `lease_expires_at`; the
  update requires a running task, an unexpired lease and the current `worker_id`
- A report can be published only while the same attempt holds the task lock
  and has a valid lease. The result and its timestamps commit together.
- Startup and the runtime reaper call `recover_expired_tasks_async()` (never
  force-fails pending tasks):
  - lease not expired → leave `running`
  - lease expired + attempts remaining → `pending`
  - lease expired + attempts exhausted → `dead`
  - terminal statuses untouched
- Recovery selects `FOR UPDATE SKIP LOCKED`, so concurrent recoverers do not
  double-requeue the same task
- Unfinished tasks after a crash or graceful shutdown rely on lease expiry

## Deduplication

`tasks.deduplication_key` holds one of two shapes, and the switch happens at
completion (`mark_completed`):

- while queued/running: `normalized_repo_url|active|scanner_version|owner_scope`
  (`owner_scope` is the SHA-256 digest of the submitter key, or `public` when no key was sent)
- once completed: `normalized_repo_url|resolved_commit_sha|scanner_version`

- Partial unique index `uq_tasks_active_dedup` covers active rows only
  (`status IN ('pending','running') AND deduplication_key IS NOT NULL`), which
  is why the shared commit-level key must not be written earlier: two owners
  scanning one commit would collide
- Commit SHA comes from public GitHub metadata or archive redirects and headers.
  The commit-level key is published when the task is complete and allows reuse.
- Completed match: new task copies desensitized result rows, sets
  `reused_from_task_id`, metrics `vibecheck_deduplicated_tasks_total`
- Running match at submit: API returns the **existing** `task_id` (coalescing)
- Local uploads and submissions with a complete user LLM configuration
  get fresh results. The database records the cache policy with
  `allow_result_reuse`. The worker reads the task-specific model settings
  from encrypted inputs when supplied.
- `scanner_version` change invalidates reuse

## Task ownership (X-Submitter-Key)

A task id used to be the only credential: anyone who learned one could read
that report and cancel that job — and because active tasks coalesced per
repository, a second visitor was handed the first visitor's `task_id`.

- The browser generates one anonymous key (32 hex chars, `lib/submitter-key.mjs`,
  kept in localStorage) and sends it as `X-Submitter-Key` on every task request.
- `tasks.submitter_key` records its SHA-256 digest, never the raw key: a
  database dump alone cannot be replayed as a bearer credential, while the
  browser that holds the raw key still matches it exactly.
- Reads (`status`, `result`, `assessment`, `repair-plan`, `llm-analysis`)
  and `cancel` answer `404 TASK_NOT_FOUND` — identical to an unknown task id
  — when the key does not match.
- Active-task coalescing is scoped to the key, so concurrent submissions of
  the same repository from different browsers create separate tasks. The cost
  control that survives: repeats from the same browser still share one task,
  and keyless clients still share with each other.
- No key on submit means no owner is recorded; that task stays reachable by
  task id alone. The header is optional by design (API clients may opt out),
  and the browser always sends it.
- Completed-result reuse remains cross-browser for **public GitHub
  repositories**: the source is public and any visitor could rescan it, so
  copying a desensitized result is cost control, not a leak. Uploads never
  take this path (`build_deduplication_key` returns `None` for local URLs).
- The key is not an identity and is never returned by the API. Clearing site
  data (or private mode) loses access to tasks created beforehand.

## Retry policy

Failure categories in `app/services/task_errors.py`:

- **Retryable**: `DOWNLOAD_TIMEOUT`, `GITHUB_RATE_LIMITED`,
  `GITHUB_TEMPORARY_ERROR`, `LLM_RATE_LIMITED`, `LLM_TIMEOUT`,
  `SCAN_TIMEOUT`, `TEMP_STORAGE_EXHAUSTED`, `INTERNAL_TRANSIENT`
- **Permanent**: invalid repo/archive, path traversal, extraction limits,
  oversized downloads, permanent internal errors

Backoff: exponential with jitter, persisted in `next_attempt_at` (workers
never `sleep` a full backoff while holding a slot).

An upload retains its staged source while waiting for its next attempt. The
worker releases the source after the task reaches a terminal state.

## Concurrency

- Default `MAX_RUNNING_TASKS=2` (bounded)
- Dispatcher loop fills free slots continuously
- Claim, lease, heartbeat, status and cancel writes are awaited on the event
  loop; only CPU/IO-bound work (extract, scan, cleanup) runs via
  `asyncio.to_thread`
- `MAX_PENDING_TASKS` still enforces `429 QUEUE_FULL`
- Graceful shutdown: stop claiming → grace window → lease recovery later

## Cancel

`POST /api/check/{task_id}/cancel`

- `pending` → immediate `cancelled`; staged upload and BYOK credentials are released
- `running` → cooperative cancel between stages; temp + BYOK cleared
- terminal → idempotent no-op
- Path deletion only after verifying the target is under a temp root

## BYOK (user LLM keys)

- The database stores only authenticated ciphertext in encrypted handoff mode.
  Local development can use `llm_user_config` in process memory.
- Task credentials expire after four hours and are deleted at terminal status.
- Opened credentials are processed in service memory. Logs and metric labels
  exclude them.

## Report retention

Startup and dispatcher maintenance remove expired reports and their tasks.
The dispatcher checks every five minutes, including while the queue is idle.
The default retention period is 72 hours. Set `REPORT_TTL_HOURS=0` to retain reports.

## Observability

`GET /metrics` (Prometheus text). Examples:

- `vibecheck_queue_depth`, `vibecheck_active_tasks`
- `vibecheck_tasks_total{status=...}`
- `vibecheck_task_duration_seconds`, `vibecheck_stage_duration_seconds{stage=...}`
- `vibecheck_retries_total{category=...}`, `vibecheck_recoveries_total`
- `vibecheck_deduplicated_tasks_total`, `vibecheck_cancelled_tasks_total`
- `vibecheck_cleanup_failures_total`

Forbidden labels: `repo_url`, `owner`, `repo_name`, `task_id`, paths, secrets.

`GET /api/ready` checks **database** readiness; LLM outage is reported under
`dependencies.llm` and does not fail readiness.

## ADR-001: Stage boundary for crash recovery

**Decision.** After a crash, a task that already persisted `scan_results`
still re-runs download/extract/scan/assess/repair when re-queued, unless the
same `commit_sha + scanner_version` already has a **completed** task to reuse.

**Rationale.** Intermediate stage reuse across different task IDs is complex
and easy to get wrong (stale assessment vs new scan). Completed-result reuse
via dedup is the safe, testable boundary. We do **not** silently re-hit
GitHub more than needed for SHA resolution when a completed twin exists.

## Concurrency correctness (P1 hardening)

- **Atomic admission**: `admit_repo_task` / `admit_upload_task` count and
  insert inside one transaction, serialized by
  `pg_advisory_xact_lock(747123)` and backed by a partial unique index on
  `deduplication_key` for the coalesce race.
- **Claim token fencing**: each `claim_next_pending_async()` writes a unique
  `worker_id` token; heartbeat and stage/completion updates require it.
- **Conditional updates**: `mark_*` / `fail_or_retry` use `WHERE` predicates
  including `status` / `worker_id` / `cancelled_at IS NULL` and check
  `rowcount`.
- **Runtime reaper**: dispatcher periodically calls
  `recover_expired_tasks_async()` (`LEASE_REAPER_SECONDS`, must be ≤ lease).
- **Cleanup boundary**: task-owned encrypted rows and VibeCheck-named scratch
  directories.
- **Streaming download**: GitHub tarball uses `httpx.AsyncClient.stream()`.

## Deployment scope

- Independently deployed API and workers with a shared database and
  concurrency budget
- **Multi-worker-safe database claiming** (`SKIP LOCKED` + lease fencing)
- **Anonymous per-browser task ownership** (`X-Submitter-Key`); the browser
  must keep its key private
- Load and fault tests use synthetic repositories and simulated failures
