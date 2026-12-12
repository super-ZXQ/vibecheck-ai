"""Error codes for VibeCheck task processing.

All error codes are machine-readable strings. The corresponding
error_message stored in the database is always desensitized — it must
NOT contain tokens, full repo content, temp directory absolute paths,
or internal exception stacks.
"""

# --- URL validation ---
INVALID_REPO_URL = "INVALID_REPO_URL"

# --- Download errors ---
REPOSITORY_NOT_FOUND = "REPOSITORY_NOT_FOUND"
PRIVATE_REPOSITORY = "PRIVATE_REPOSITORY"
GITHUB_RATE_LIMITED = "GITHUB_RATE_LIMITED"
DOWNLOAD_TOO_LARGE = "DOWNLOAD_TOO_LARGE"
DOWNLOAD_FAILED = "DOWNLOAD_FAILED"

# --- Extraction errors ---
UNSAFE_ARCHIVE = "UNSAFE_ARCHIVE"
EXTRACTION_LIMIT_EXCEEDED = "EXTRACTION_LIMIT_EXCEEDED"

# --- Stage timeout errors (P2-3) ---
# Each stage has its own timeout error code so callers can identify
# which stage hung. All messages are desensitized.
EXTRACT_TIMEOUT = "EXTRACT_TIMEOUT"
SCAN_TIMEOUT = "SCAN_TIMEOUT"
ASSESSMENT_TIMEOUT = "ASSESSMENT_TIMEOUT"
REPAIR_PLAN_TIMEOUT = "REPAIR_PLAN_TIMEOUT"

# --- Upload errors ---
UPLOAD_TOO_LARGE = "UPLOAD_TOO_LARGE"
INVALID_UPLOAD = "INVALID_UPLOAD"
UPLOAD_INPUT_EXPIRED = "UPLOAD_INPUT_EXPIRED"
TASK_HANDOFF_UNAVAILABLE = "TASK_HANDOFF_UNAVAILABLE"

# --- Task ownership ---
INVALID_SUBMITTER_KEY = "INVALID_SUBMITTER_KEY"

# --- Queue errors ---
QUEUE_FULL = "QUEUE_FULL"

# --- Request throttling ---
RATE_LIMITED = "RATE_LIMITED"

# --- Scan errors (P0-5) ---
SCAN_INTERNAL_ERROR = "SCAN_INTERNAL_ERROR"
SCAN_RESULT_PERSIST_FAILED = "SCAN_RESULT_PERSIST_FAILED"
SCAN_RESULT_NOT_READY = "SCAN_RESULT_NOT_READY"
SCAN_RESULT_TOO_LARGE = "SCAN_RESULT_TOO_LARGE"
SCAN_RESULT_MISSING = "SCAN_RESULT_MISSING"

# --- Assessment errors (P0-6) ---
ASSESSMENT_NOT_READY = "ASSESSMENT_NOT_READY"
ASSESSMENT_NOT_AVAILABLE = "ASSESSMENT_NOT_AVAILABLE"
ASSESSMENT_INTERNAL_ERROR = "ASSESSMENT_INTERNAL_ERROR"
ASSESSMENT_PERSIST_FAILED = "ASSESSMENT_PERSIST_FAILED"
ASSESSMENT_RESULT_TOO_LARGE = "ASSESSMENT_RESULT_TOO_LARGE"

# --- Repair plan errors (P0-7) ---
REPAIR_PLAN_NOT_READY = "REPAIR_PLAN_NOT_READY"
REPAIR_PLAN_NOT_AVAILABLE = "REPAIR_PLAN_NOT_AVAILABLE"
REPAIR_PLAN_INTERNAL_ERROR = "REPAIR_PLAN_INTERNAL_ERROR"
REPAIR_PLAN_PERSIST_FAILED = "REPAIR_PLAN_PERSIST_FAILED"
REPAIR_PLAN_TOO_LARGE = "REPAIR_PLAN_TOO_LARGE"

# --- LLM analysis errors (P1-4) ---
# LLM analysis is non-blocking: failures fall back to templates.
# These codes are used for logging and internal tracking only.
LLM_ANALYSIS_NOT_READY = "LLM_ANALYSIS_NOT_READY"
LLM_ANALYSIS_NOT_AVAILABLE = "LLM_ANALYSIS_NOT_AVAILABLE"
LLM_ANALYSIS_INTERNAL_ERROR = "LLM_ANALYSIS_INTERNAL_ERROR"
LLM_ANALYSIS_PERSIST_FAILED = "LLM_ANALYSIS_PERSIST_FAILED"
LLM_ANALYSIS_TOO_LARGE = "LLM_ANALYSIS_TOO_LARGE"

# --- Quality report errors (non-scoring, default-on) ---
QUALITY_REPORT_NOT_READY = "QUALITY_REPORT_NOT_READY"
QUALITY_REPORT_NOT_AVAILABLE = "QUALITY_REPORT_NOT_AVAILABLE"
QUALITY_REPORT_INTERNAL_ERROR = "QUALITY_REPORT_INTERNAL_ERROR"

# --- Service lifecycle ---
SERVICE_RESTARTED = "SERVICE_RESTARTED"
DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"

# --- Task lifecycle (production-like execution) ---
TASK_CANCELLED = "TASK_CANCELLED"
DEAD_TASK = "DEAD_TASK"
MAX_ATTEMPTS_EXCEEDED = "MAX_ATTEMPTS_EXCEEDED"
DOWNLOAD_TIMEOUT = "DOWNLOAD_TIMEOUT"
TEMP_STORAGE_EXHAUSTED = "TEMP_STORAGE_EXHAUSTED"
INVALID_ARCHIVE = "INVALID_ARCHIVE"
INVALID_REPOSITORY = "INVALID_REPOSITORY"

# --- Catch-all ---
INTERNAL_ERROR = "INTERNAL_ERROR"


# --- Desensitized error message templates ---

_ERROR_MESSAGES = {
    INVALID_REPO_URL: "仓库地址格式无效，请输入合法的 GitHub 公开仓库地址。",
    REPOSITORY_NOT_FOUND: "仓库不存在或无法访问，请确认地址正确。",
    PRIVATE_REPOSITORY: "仓库不存在或为私有仓库，无法下载。",
    GITHUB_RATE_LIMITED: "GitHub API 速率限制，请稍后重试。",
    DOWNLOAD_TOO_LARGE: "仓库压缩包超过大小限制，无法下载。",
    DOWNLOAD_FAILED: "下载失败，请稍后重试。",
    UNSAFE_ARCHIVE: "压缩包包含不安全内容，已拒绝解压。",
    EXTRACTION_LIMIT_EXCEEDED: "解压内容超过限制（文件数量或总大小），已中止。",
    EXTRACT_TIMEOUT: "解压阶段超时，已中止。",
    SCAN_TIMEOUT: "扫描阶段超时，已中止。",
    ASSESSMENT_TIMEOUT: "安全评估阶段超时，已中止。",
    REPAIR_PLAN_TIMEOUT: "修复计划生成阶段超时，已中止。",
    UPLOAD_TOO_LARGE: "上传内容超过大小限制（压缩包 50MB / 解压总量 200MB / 单文件 25MB / 文件数 2000），已拒绝。",
    INVALID_UPLOAD: "上传文件格式无效或包含不安全内容，请选择有效的压缩包或文件夹。",
    UPLOAD_INPUT_EXPIRED: "本次上传的临时文件已失效，请重新上传项目。",
    TASK_HANDOFF_UNAVAILABLE: "任务临时存储暂不可用，请稍后重试。",
    INVALID_SUBMITTER_KEY: "提交者标识格式无效，需为 16-64 位字母、数字、下划线或短横线。",
    QUEUE_FULL: "检测队列已满，请稍后重试。",
    RATE_LIMITED: "提交过于频繁，请稍后重试。",
    SCAN_INTERNAL_ERROR: "扫描过程中发生内部错误，请稍后重试。",
    SCAN_RESULT_PERSIST_FAILED: "扫描结果保存失败，请稍后重试。",
    SCAN_RESULT_NOT_READY: "扫描结果尚未生成，请稍后重试。",
    SCAN_RESULT_TOO_LARGE: "扫描结果数据量过大，无法保存。",
    SCAN_RESULT_MISSING: "扫描结果缺失，请重新提交检测。",
    ASSESSMENT_NOT_READY: "安全评估尚未完成，请稍后重试。",
    ASSESSMENT_NOT_AVAILABLE: "安全评估结果不可用，请重新提交检测。",
    ASSESSMENT_INTERNAL_ERROR: "安全评估过程中发生内部错误，请稍后重试。",
    ASSESSMENT_PERSIST_FAILED: "安全评估结果保存失败，请稍后重试。",
    ASSESSMENT_RESULT_TOO_LARGE: "安全评估结果数据量过大，无法保存。",
    REPAIR_PLAN_NOT_READY: "修复计划尚未生成，请稍后轮询。",
    REPAIR_PLAN_NOT_AVAILABLE: "修复计划不可用，请重新提交检测以生成修复计划。",
    REPAIR_PLAN_INTERNAL_ERROR: "修复计划生成过程中发生内部错误，请稍后重试。",
    REPAIR_PLAN_PERSIST_FAILED: "修复计划保存失败，请稍后重试。",
    REPAIR_PLAN_TOO_LARGE: "修复计划数据量过大，无法保存。",
    LLM_ANALYSIS_NOT_READY: "LLM 分析尚未完成，请稍后轮询。",
    LLM_ANALYSIS_NOT_AVAILABLE: "LLM 分析结果不可用，已使用回退模板。",
    LLM_ANALYSIS_INTERNAL_ERROR: "LLM 分析过程中发生内部错误，已使用回退模板。",
    LLM_ANALYSIS_PERSIST_FAILED: "LLM 分析结果保存失败，已使用回退模板。",
    LLM_ANALYSIS_TOO_LARGE: "LLM 分析结果数据量过大，已使用回退模板。",
    QUALITY_REPORT_NOT_READY: "质量检查尚未完成，请稍后轮询。",
    QUALITY_REPORT_NOT_AVAILABLE: "质量检查报告不可用（任务在质量检查阶段上线前完成，或未生成报告）。",
    QUALITY_REPORT_INTERNAL_ERROR: "质量检查报告读取过程中发生内部错误，请稍后重试。",
    SERVICE_RESTARTED: "服务在任务执行期间重启，请重新提交检测。",
    DATABASE_UNAVAILABLE: "数据库暂不可用，请稍后重试。",
    TASK_CANCELLED: "任务已取消。",
    DEAD_TASK: "任务多次失败后已终止，不再自动重试。",
    MAX_ATTEMPTS_EXCEEDED: "任务达到最大尝试次数，已终止。",
    DOWNLOAD_TIMEOUT: "下载超时，请稍后重试。",
    TEMP_STORAGE_EXHAUSTED: "临时存储空间不足，请稍后重试。",
    INVALID_ARCHIVE: "压缩包格式无效，已拒绝处理。",
    INVALID_REPOSITORY: "仓库地址无效或无法访问。",
    INTERNAL_ERROR: "内部错误，请稍后重试。",
}


def get_error_message(error_code: str) -> str:
    """Return a desensitized, user-facing error message for the given code.

    If the code is unknown, returns a generic internal error message.
    Never includes sensitive information.
    """
    return _ERROR_MESSAGES.get(error_code, _ERROR_MESSAGES[INTERNAL_ERROR])
