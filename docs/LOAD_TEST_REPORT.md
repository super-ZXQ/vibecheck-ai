# Load & Fault Experiment Report

## 2026-12-12 双 Worker 并发与恢复验收

在同一台 macOS Docker 主机上启动生产 Compose 的 Web、API、PostgreSQL 和两个 Worker 容器。仅提交含 Python 和 TypeScript 缺陷的合成 ZIP。队列上限设为 2 个执行任务和 5 个待处理任务。测试配置关闭提交限流以观察队列背压，并将 Worker 租约设为 10 秒、心跳设为 1 秒以加速故障演练。

| 场景 | 实测结果 |
| --- | --- |
| 两个 Worker 暂停时同时提交 12 个任务 | 接收 5 个，另 7 个返回 HTTP 429 `QUEUE_FULL`。取消其中一个后，加密输入被删除，释放的名额可提交新任务并取得报告。 |
| 8 个并发客户端持续提交 120 秒 | 含收尾共 122.1 秒。完成 440 个任务，两个 Worker 分别完成 222 和 218 个。675 次提交按预期收到 `QUEUE_FULL`，没有重复完成或遗留的待处理任务、运行中任务或加密输入。 |
| 正在扫描的 Worker 被强制终止 | 租约到期后另一 Worker 接手，同一个任务第 2 次执行成功，报告包含预期缺陷，加密输入余量为 0。 |
| PostgreSQL 停止和重启 | 浏览器分别在任务排队和报告加载时收到 HTTP 503 `DATABASE_UNAVAILABLE`。两次重启恢复后，原页面无需刷新即可显示同一任务的缺陷报告。新提交的无缺陷对照样例也正常完成。 |

| 延迟（毫秒） | 样本数 | P50 | P95 | P99 |
| --- | ---: | ---: | ---: | ---: |
| 从上传到客户端取得并核对报告 | 440 | 1959.2 | 2396.0 | 2590.3 |
| 客户端请求任务状态 | 4381 | 2.8 | 5.5 | 7.5 |

并发测试中，每个客户端在任务完成后继续提交，遇到队列满时短暂退避。客户端按约 210 毫秒的间隔轮询，核对每份报告的三个缺陷位置。通过两个 Worker 各自的 `/metrics` 读取完成计数，并与 API 返回的唯一任务 ID 数量比较。生产 CI 的 `tests/smoke_production_worker.py` 覆盖容器重建、数据库重启、加密输入及正反缺陷样例。

本次结果适用于单主机上的小型合成 ZIP。多主机部署、长时稳定性、大仓库容量以及真实 GitHub 和 LLM 调用仍未纳入本次验收。

## 早期 Windows 验证记录

Environment used for the initial tests:

- OS: Windows (developer machine)
- Python: 3.12.6
- Config under test: `MAX_RUNNING_TASKS=2`, `MAX_PENDING_TASKS=5`,
  `MAX_TASK_ATTEMPTS=3` (unless a scenario overrides)
- Load target: in-process / local API via tests — **not** public GitHub

### Fixtures

- `tests/fixtures/load_repositories/` — synthetic mini-repositories
- `load/locustfile.py` — Locust scenarios (local base URL only)
- Mock GitHub errors injected in pytest (`GITHUB_RATE_LIMITED`, timeout)

### Scenario matrix

| # | Scenario | Method | Status |
| --- | --- | --- | --- |
| 1 | 20–50 concurrent submissions | pytest + TestClient / load script | 见下方实测 |
| 2 | Queue full → 429 | `test_queue_full_429` / API tests | **已执行** |
| 3 | Two dispatchers claim race | `test_concurrent_claims_unique` ThreadPool | **已执行** |
| 4 | Duplicate repo submit | dedup/coalesce tests | **已执行** |
| 5 | GitHub 429 mock | `test_github_rate_limit_maps...` | **已执行** |
| 6 | GitHub timeout/reset mock | error classification unit tests | **已执行** |
| 7 | Corrupt archive | existing safe_extract tests | **已执行**（既有） |
| 8 | Path traversal / symlink | existing extract security tests | **已执行**（既有） |
| 9 | Extract limit exceeded | existing extract limit tests | **已执行**（既有） |
| 10 | Scan timeout | error category mapping + pipeline timeout tests | **已执行**（既有+分类） |
| 11 | Temp space insufficient | `TEMP_STORAGE_EXHAUSTED` mapping unit | **已执行**（单元） |
| 12 | LLM 429/timeout/invalid | llm_service non-blocking tests | **已执行**（既有） |
| 13 | Simulated service restart | lease recovery tests | **已执行** |
| 14 | Lease expiry recovery | `recover_expired_tasks` tests | **已执行** |
| 15 | Cancel running task | cancel API/pipeline tests | **已执行** |
| 16 | Temp cleanup after complete/fail/cancel | cleanup tests | **已执行** |

### Measured results (pytest / local)

Recorded from backend suite on this machine (no external traffic):

| Metric | Value | Source |
| --- | --- | --- |
| Backend pytest | **1931 passed, 9 skipped** | `python -m pytest tests/ -q` |
| Backend ruff | All checks passed | `ruff check app tests` |
| Backend mypy | Success, 42 source files | `mypy app` |
| Frontend unit | 25 passed | `npm run test:unit` |
| Frontend build | success | `npm run build` |
| Playwright e2e | **63 passed** (2.3m) | `npx playwright test` |
| Claim uniqueness | 20 tasks / 8 threads — 20 unique claims | `TestAtomicClaim` |
| Bounded concurrency | max concurrent downloads ≤ 2 | `TestBoundedConcurrency` |
| Recovery requeue | expired lease → pending | `TestLeaseRecovery` |
| Dedup counter | incremented on reuse | `TestDeduplication` |
| Queue full | HTTP 429 QUEUE_FULL | `TestQueueFullAPI` |
| BYOK not in DB bytes | secret absent from database rows | `TestBYOKSecurity` |

#### Locust (optional)

```bash
cd backend
pip install locust
# Start API locally first (mocked/fake GitHub in tests; do not hammer github.com)
locust -f ../load/locustfile.py --host http://127.0.0.1:8000
```

**Locust full distributed run:** 未执行（本环境未对本地服务起完整 Locust 主从压测）。

#### Event loop latency

Covered by `TestEventLoopNotBlocked.test_api_polling_during_scan`:
poll iterations complete while a 300ms scan runs in a worker thread;
max poll latency asserted < 250ms in-test.

#### P50/P95/P99 task duration

这组 Windows 测试未测量任务耗时的百分位。上方双 Worker 验收记录了独立的实测结果。

### How to reproduce

```bash
cd backend
python -m pytest tests/test_production_task_execution.py tests/test_service_restart.py -v
python -m pytest tests/ -q
```
