# VibeCheck

**AI-powered code quality and security analysis platform with PostgreSQL-backed task execution.**

项目上线体检工具 — 面向 Vibe Coding 与 AI 编程初学者。

用户提交公开 GitHub 仓库地址或上传本地项目，系统从五个维度检查代码与文档，给出上线判定、优先修复项和可复制的修复指令。

**Stack:** Next.js · FastAPI · PostgreSQL 16 · SQLAlchemy 2 Async · Alembic · Docker

## 功能特性

- **五个扫描维度**：敏感信息安全、未完成内容、可部署性与生产配置、基础安全、文档一致性。
- **上线判定与复检**。敏感信息阻断、Dockerfile 缺少有效 `FROM` 和支持的部署配置无法解析会阻断上线。证据不完整时提示人工核查。优先项附定位和验证方法。提交修复版后，可按文件和规则查看已解决、仍存在和新增的阻断项。
- **敏感信息评分**。0–100 分，按敏感信息安全维度的阻断风险计算，报告提供明细和封顶依据。上线判定基于静态扫描，实际部署仍需验证构建和运行。
- **检测流程可视化**：下载 → 解压 → 扫描 → 评估 → 修复 → 分析，六步进度指示 + 实时百分比与文件/大小统计。
- **发现问题清单**：按严重程度分级，支持按维度筛选、按严重性筛选、关键词搜索与分页。
- **安全评估**：默认折叠的评分明细与评分上限，逐条可展开查看依据。
- **源码缺陷检查**。定位 Python、JavaScript 和 TypeScript 的语法问题和超长函数，检查 Python 恒真断言、重复字典键、同名方法覆盖和 JS/TS 重复对象属性。可预览元组断言及相邻同值字面量属性的修复补丁，报告会标出覆盖缺口。
- **修复计划**：按维度分组的可复制修复指令，支持一键复制整段 Agent Prompt，并提供「不会自动执行」免责声明。
- **LLM 分析**：基于非阻断式分析生成修复建议，结果不可用时自动回退到模板。
- **每用户 LLM 配置**：用户可在页头填写自己的 LLM API Key / Base URL / 模型。浏览器从 localStorage 读取凭据，随检测请求以 `X-LLM-*` 请求头发送。生产后端通过私有内存卷交给 Worker，仅用于本次检测，任务结束即清理。
- **检测历史**：浏览器本地持久化的检测记录卡片化展示，失败任务标注「检测失败」。
- **结果导出**：将检测结果导出为 JSON 报告文件（含扫描、评估、修复计划与 AI 分析）。
- **本地上传通道**：支持上传 `.zip` / `.tar.gz` 压缩包或本地文件夹替代 GitHub 下载（压缩包 ≤ 50 MB，解压总量 ≤ 200 MB，单文件 ≤ 25 MB，文件数 ≤ 2000）。
- **超限引导**：GitHub 检测因仓库超限失败（`DOWNLOAD_TOO_LARGE` / `EXTRACTION_LIMIT_EXCEEDED`）时，失败页显示「改用本地上传」引导，一键回到首页并高亮上传卡片。
- **浅色玻璃拟态界面**：无外部 CSS/JS/字体依赖，纯 CSS 渐变、玻璃拟态与内联 SVG。

## 技术栈

**Next.js + FastAPI + PostgreSQL + SQLAlchemy 2 Async + Alembic + Docker**

| 层 | 技术 |
| --- | --- |
| 前端 | Next.js (App Router) + React + TypeScript |
| 前端测试 | Playwright (e2e) + Node 内置测试运行器 (单元) |
| 后端 | FastAPI + Pydantic + **SQLAlchemy 2 async** |
| 数据库 | **PostgreSQL 16**（`asyncpg`） |
| Schema 迁移 | **Alembic**（生产 schema 唯一权威） |
| 后端测试 | pytest（PostgreSQL service container） |
| 任务执行 | **PostgreSQL-backed durable bounded task execution** |
| Claim | `SELECT ... FOR UPDATE SKIP LOCKED` + lease/heartbeat |
| 运行 | Docker Compose（生产部署含 frontend、API、Worker 和 PostgreSQL） |

## 核心架构：可靠任务执行链路

API 服务提交任务与读取报告，Worker 服务执行扫描与恢复过期任务。两者通过 PostgreSQL 交接任务状态，用事务和行锁协调 Worker 的领取与重试。

```
任务队列
  ↓
PostgreSQL 原子 Claim
  ↓
FOR UPDATE SKIP LOCKED
  ↓
Lease / Heartbeat / Fencing
  ↓
Retry / Recovery / Cancel / Dedup
```

| 环节 | 做法 |
| --- | --- |
| 入队 | 有界 pending / running；满则 `429 QUEUE_FULL`；同仓运行中任务 coalesce |
| Claim | PostgreSQL 事务锁统一分配并发名额，`FOR UPDATE SKIP LOCKED` 领取任务并生成独立租约令牌 |
| 存活 | lease 超时 + heartbeat；dispatcher 周期 reaper 回收过期任务 |
| 纠错 | 结果写入和租约校验在同一事务。重新领取任务时清理上次报告，避免混用不同次的结果 |
| 读写路径 | Route → Service → Repository → SQLAlchemy 2 AsyncSession → PostgreSQL |
| Schema | Alembic 为唯一权威；生产路径不 `create_all` |

## 任务执行能力

- **multi-worker-safe database task claiming**（PostgreSQL `SKIP LOCKED` + lease fencing）
- 有界并发、原子领取、lease/心跳/恢复、有界重试、去重、取消、Prometheus
- **Alembic** 管理生产 Schema，API 与 Worker 启动时分别验证迁移结果
- 上传源码和任务级 LLM 配置加密后与任务一同写入 PostgreSQL，API 和 Worker 各用独立的临时目录

### 数据库与任务配置

| 环境变量 | 默认/说明 |
| --- | --- |
| `DATABASE_URL` | `postgresql+asyncpg://user:pass@host:5432/db` |
| `MAX_PENDING_TASKS` | 5，满则 `429 QUEUE_FULL` |
| `MAX_RUNNING_TASKS` | 2，同一 PostgreSQL 数据库内所有调度进程共享的执行上限 |
| `TASK_LEASE_SECONDS` / `TASK_HEARTBEAT_SECONDS` | lease / 心跳 |
| `MAX_TASK_ATTEMPTS` | 3 |
| `LEASE_REAPER_SECONDS` | 30，运行期 lease 回收 |
| `RATE_LIMIT_IP_PER_MINUTE` / `RATE_LIMIT_IP_BURST` | 10 / 5，单 IP 令牌桶，超限返回 `429 RATE_LIMITED` |
| `RATE_LIMIT_SUBMITTER_PER_MINUTE` / `RATE_LIMIT_SUBMITTER_BURST` | 3 / 2，单浏览器归属键令牌桶 |

开发 Compose 保留 `combined` 模式，由同一进程提供 API 和执行任务。生产 Compose 单独运行 `api` 和 `worker` 角色。
迁移：`cd backend && alembic upgrade head`。

**兼容层说明**：`database._get_connection()` 等仅为测试/过渡兼容 facade，生产主路径是 Route → Service → Repository → SQLAlchemy AsyncSession → PostgreSQL。

**Windows 本地 Docker 限制**：在部分 Windows + Docker Desktop 环境，`uvicorn`/asyncpg 可能出现 event loop/proactor 启动问题；此时可用 compose 启动 PostgreSQL，再在主机进程内运行 backend 完成业务验证。CI 与 Linux 容器环境不受此限制。

## 本地修复与维护性门禁

在 `backend` 目录运行 `python -m app.quality.fix_source /path/to/file.py` 或将路径换成 JS/TS 源文件，预览修复补丁。Python 补丁会重新编译并核对断言，JS/TS 补丁会重新解析并核对重复定义是否消失。JS/TS 补丁适用于相邻且键和值完全一致的字面量属性。核对补丁后可加 `--apply` 写入。

CI 会对比目标分支，阻止已确认的源码缺陷、新增越层导入，以及超出 100 行预算的函数继续增长。现有超长函数按各文件的长度基线逐步收紧。本地可在安装 `app/quality/analyzers/frontend_analyzer` 的锁定依赖后运行 `python -m app.quality.maintainability origin/main`。

公开仓库修复前后的定位与补丁对比见 [源码缺陷验证](docs/source-quality-evaluation.md)。

## 快速开始

```bash
# 1. 复制环境变量配置
cp .env.example .env

# 2. 一键启动前后端
docker compose up --build

# 3. 访问
# 前端: http://localhost:3000
# 后端 API: http://localhost:8000/api/health
```

## Docker 部署

### 开发模式

```bash
docker compose up --build
```

开发模式挂载源代码并启用热重载，适合本地开发调试。

### 生产模式

生产模式使用独立的只读、非 root 多阶段镜像，不挂载源代码，也不会启动
Next.js 开发服务器。

```bash
# 1. 复制并检查公开地址、CORS 与 Host 白名单
cp production.env.example production.env
# 编辑 production.env，替换 PostgreSQL 占位密码并填入生成的 TASK_HANDOFF_KEY
python3 -c 'import secrets; print(secrets.token_hex(32))'

# 2. 启动 PostgreSQL，等待数据库就绪
docker compose \
  --env-file production.env \
  -f docker-compose.production.yml \
  up -d --wait postgres

# 3. 首次部署和升级时先运行迁移
docker compose \
  --env-file production.env \
  -f docker-compose.production.yml \
  run --build --rm backend alembic upgrade head

# 4. 启动并验证 API、Worker 和前端
docker compose \
  --env-file production.env \
  -f docker-compose.production.yml \
  up --build -d --wait backend worker frontend
curl http://localhost:8000/api/ready
curl http://localhost:3000/health
```

`NEXT_PUBLIC_API_BASE_URL` 会在前端镜像构建时固化，部署地址变化后必须重新
构建前端镜像。面向非本机访问时，应在服务前放置 TLS 反向代理，并把
`CORS_ALLOWED_ORIGINS` 改成实际 HTTPS Origin，并将公网 Host 追加到
`TRUSTED_HOSTS`。不得删除 `127.0.0.1`，否则后端会在启动时拒绝配置，容器
健康检查也无法通过。

API 由 `app.main:app` 提供公开端点。Worker 由 `app.worker:app` 启动，容器内部提供 `/health`、`/ready`、`/metrics`，端口仅供容器网络访问。Compose 可用 `--scale worker=N` 启动多个 Worker，共用 PostgreSQL 的 `MAX_RUNNING_TASKS` 并发上限。独立部署的服务需连接同一数据库并使用同一个 `TASK_HANDOFF_KEY`。

API 和每个 Worker 分别拥有内存中的 `/tmp`，由 `BACKEND_TMPFS_SIZE` 配置，默认 `640m`。Worker 的容量应覆盖同时处理的下载压缩包（每个最多 50 MB）、解压内容（每个最多 200 MB）及运行开销。API 的容量应覆盖并发上传的缓冲和临时解压内容。

单个仓库文件的解压上限默认为 25 MB，可通过 `MAX_SINGLE_FILE_SIZE` 下调或
上调，但硬上限为 50 MB。超过独立 1 MB 扫描上限的文件只会安全解压并记录为
跳过，不会读入规则扫描；压缩包 50 MB 与解压总量 200 MB 的限制保持不变。

API 校验上传后按块加密源码，和任务记录一起提交。Worker 从数据库恢复源码，重试期间保留暂存，任务进入终态时在同一事务中删除暂存记录。保留 PostgreSQL 数据卷和交接密钥时，API、Worker 和数据库容器重建后仍能处理已接收的上传。数据库容量应覆盖排队和执行中上传的总大小以及 PostgreSQL 的 WAL 开销。

从共享内存卷版本升级时，先处理旧版本队列中的本地上传，再停止旧 API 和 Worker，应用 `0007_task_inputs` 迁移后启动新服务。[生产部署说明](docs/PUBLIC_DEPLOYMENT.md)

生产响应会发送 HSTS 头，但浏览器只会在服务经过 HTTPS 反向代理访问时执行
HSTS；本机 HTTP 验收仅用于确认响应头存在，不能替代真实 TLS 部署验证。

## API 文档

### 提交检测

`POST /api/check`

```json
{ "repo_url": "https://github.com/owner/repo" }
```

响应：`{ "task_id": "...", "status": "queued", "check_url": "/check/{task_id}" }`

非法 URL 返回 `400 INVALID_REPO_URL`；队列已满返回 `429 QUEUE_FULL`。

### 本地上传

`POST /api/check/upload`（multipart/form-data）

- `mode=archive`：单个 `file` 字段，支持 `.zip` / `.tar.gz` / `.tgz`，内容按魔数识别。
- `mode=folder`：多个 `file` 字段，文件名携带相对路径（`webkitRelativePath`），后端按该路径重建目录结构。

限制：压缩包 ≤ 50 MB、解压总量 ≤ 200 MB、单文件 ≤ 25 MB（可经
`MAX_SINGLE_FILE_SIZE` 下调/上调，硬上限 50 MB）、文件数 ≤ 2000。

响应：`{ "task_id": "...", "status": "pending", "check_url": "/check/{task_id}" }`

超限返回 `413 UPLOAD_TOO_LARGE`；格式非法或包含不安全内容（路径穿越、符号链接）返回 `400 INVALID_UPLOAD`；队列已满返回 `429 QUEUE_FULL`。上传任务与 GitHub 检测共用同一处理队列，任务目录随任务结束一并清理。

### 每用户 LLM 配置

`POST /api/check` 与 `POST /api/check/upload` 均可携带以下可选请求头，将用户自己的 LLM 凭据绑定到本次任务（前端在「LLM 设置」弹窗中填写并存储于浏览器本地）：

| 请求头 | 说明 |
| --- | --- |
| `X-LLM-API-KEY` | 用户自己的 LLM API Key（≤ 1000 字符） |
| `X-LLM-BASE-URL` | 公网 HTTPS 的 OpenAI 兼容端点地址（禁止内嵌凭据，≤ 500 字符） |
| `X-LLM-MODEL` | 模型名称（≤ 200 字符） |

安全约束：凭据仅存于服务端进程内存（TTL 4 小时兜底），不落库、不写日志、不返回；任务完成或失败后立即释放。API Key / Base URL / 模型三者都填才会覆盖服务端配置（此时即使服务端未启用 LLM 也会使用用户凭据生成 AI 分析）；只填一部分则忽略并回退服务端配置或模板。

使用个人模型配置提交的任务会重新检测，个人模型生成的结果不会供其他任务复用。自定义端点只连接已验证的公网地址，服务端不会跟随其 HTTP 重定向。

### 任务归属（可选请求头）

所有任务端点均可携带 `X-Submitter-Key`（16–64 位字母/数字/`_`/`-`）。前端在首次使用时生成一个匿名 key 并存于浏览器本地，之后每个任务请求都携带它：

- 提交时携带：任务只记录该 key 的 SHA-256 摘要，之后只有同一 key 能读取结果或取消任务（浏览器无感知）。
- 提交时不携带：任务不记录归属，仍可用 task_id 直接访问（供脚本类客户端使用，网站前端始终携带）。
- key 不匹配或缺失：返回与「任务不存在」完全相同的 `404 TASK_NOT_FOUND`，不暴露任务是否存在。
- 进行中任务的合并（同一仓库只跑一次）按 key 分组：不同浏览器提交同一仓库会得到各自的任务。

它是匿名归属，不是账号：不含任何身份信息，也不会被接口返回；数据库只存摘要、不存明文 key，因此仅拿到数据库读权限也无法直接冒充浏览器；清除浏览器数据即失去对该浏览器历史任务的访问。

### 轮询任务状态

`GET /api/check/{task_id}`

返回 `status`（`queued` / `running` / `completed` / `failed`）、`stage`、
`progress`、`file_count`、`total_size`、`score`、`scan_summary` 等。
`status = failed` 时返回 `error_code` 与脱敏后的 `error_message`。
任务状态或报告因数据库短时不可用而返回 `503 DATABASE_UNAVAILABLE` 时，网页会在原任务的轮询时限内继续查询并加载报告。

### 拉取各阶段结果

| 端点 | 内容 |
| --- | --- |
| `GET /api/check/{task_id}/result` | 扫描结果（findings 与五维度计数） |
| `GET /api/check/{task_id}/assessment` | 安全评估（评分、评分明细、评分上限） |
| `GET /api/check/{task_id}/repair-plan` | 修复计划（分组修复指令 + Agent Prompt） |
| `GET /api/check/{task_id}/llm-analysis` | LLM 分析（非阻断，409 表示不可用并回退模板） |

### 取消任务

`POST /api/check/{task_id}/cancel`

- `pending`/`running` 可取消；`completed`/`failed`/`cancelled`/`dead` 重复取消幂等。
- API 层将 `cancelled`/`dead` 映射为 `failed`（前端兼容），并附带 `TASK_CANCELLED` 等 `error_code`。
- 取消会清理任务临时目录与内存中的用户 LLM 凭据。

### 健康检查与指标

| 端点 | 用途 |
| --- | --- |
| `GET /api/health` | 存活探针 |
| `GET /api/ready` | 就绪探针（检查数据库；LLM 不可用单独展示，不导致整体 not_ready） |
| `GET /metrics` | Prometheus 文本指标（禁止高基数 label：repo/task/路径/密钥） |

所有错误均返回脱敏后的 `error_code`（如 `GITHUB_RATE_LIMITED`、
`DOWNLOAD_TOO_LARGE`、`SCAN_TIMEOUT`、`REPAIR_PLAN_NOT_READY`）与对应的
用户可读中文消息，不含 token、绝对路径、堆栈或原始异常内容。

## 项目结构

```
vibecheck/
├── frontend/               # Next.js 前端
│   ├── app/
│   │   ├── page.tsx             # 首页（提交表单 / 示例仓库 / 历史记录）
│   │   ├── check/[task_id]/     # 检测结果页（轮询 + 结果展示）
│   │   ├── globals.css          # 视觉体系（玻璃拟态设计令牌）
│   │   └── layout.tsx           # 背景装饰层 / 顶部导航 / 页脚
│   ├── components/              # CheckProgress / ScoreSummary / ResultTabs /
│   │                             # ScanResults / AssessmentDetails /
│   │                             # RepairPlan / LLMAnalysis 等
│   ├── hooks/                   # use-count-up 等
│   ├── lib/                     # API 客户端 / 类型 / 导出 / 历史记录
│   ├── e2e/                     # Playwright 端到端测试
│   └── Dockerfile(.production)
├── backend/                 # FastAPI 后端
│   ├── app/
│   │   ├── main.py              # FastAPI 入口
│   │   ├── api/                 # 路由（check / status / 各阶段结果 / 健康）
│   │   ├── core/
│   │   │   ├── config.py        # 配置与安全限制
│   │   │   ├── error_codes.py   # 脱敏错误码与文案
│   │   │   ├── github.py        # GitHub URL 校验与安全下载
│   │   │   ├── safe_extract.py  # 安全解压（防穿越/拒链接/限大小）
│   │   │   ├── zip_extract.py   # 安全 ZIP 解压
│   │   │   └── security/        # 脱敏（统一赋值解析与掩码）
│   │   ├── db/                  # SQLAlchemy 2 async + Alembic + repositories
│   │   ├── scanner/             # 扫描规则（基础/部署/文档/敏感信息等）
│   │   ├── services/            # 任务流水线（下载/解压/扫描/评估/修复/LLM）
│   │   └── ...
│   ├── tests/                   # pytest 安全与回归测试
│   └── Dockerfile(.production)
├── docker-compose.yml           # 开发模式
├── docker-compose.production.yml # 生产加固模式
├── .env.example / production.env.example
└── README.md
```

## 开发指南

```bash
# 前端：安装依赖
cd frontend
npm install

# 前端：单元测试（Node 内置测试运行器）
npm run test:unit

# 前端：端到端测试（先构建，再用生产服务器启动）
npm run build
npx playwright test

# 后端：运行测试
cd backend
pip install -r requirements.txt
pytest -v
```

提交前请确保：`npm run build` 通过、单元测试全绿、Playwright 端到端全绿、
后端 `pytest` 全绿。改动不得破坏 e2e 依赖的类名与 `data-testid`，也不得
修改后端核心逻辑、API、schema 或 CI。

## 安全设计

- 生产上传内容只在服务私有临时目录中以明文处理，任务交接在 PostgreSQL 中使用加密暂存。LLM 分析使用脱敏结果，任务结束时删除暂存记录并清理临时文件。
- 所有密钥检测测试使用无权限合成测试字符串，不使用任何真实有效密钥。
- 安全下载仅接受 github.com 标准地址，跳转白名单仅 github.com 与 codeload.github.com。
- 解压时拒绝路径穿越、符号链接、硬链接、设备文件、FIFO、Socket 及异常路径。
- 前端通过 CSP 限制脚本、样式、字体与图片来源；API 响应绝不写入 localStorage / sessionStorage / IndexedDB，错误消息一律脱敏。

## License

MIT
