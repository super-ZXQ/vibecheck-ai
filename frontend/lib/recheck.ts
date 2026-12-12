import type { ReleaseIssue, TaskStatusResponse } from "@/lib/types";

export const TASK_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function readComparisonTaskId(params: URLSearchParams): string | null {
  const taskId = params.get("compare");
  return taskId && TASK_ID_PATTERN.test(taskId) ? taskId.toLowerCase() : null;
}

export function resultHref(taskId: string, baseline: string | null): string {
  const path = `/check/${taskId}`;
  return baseline ? `${path}?${new URLSearchParams({ compare: baseline })}` : path;
}

export function recheckHref(task: TaskStatusResponse, compare: boolean): string {
  const params = new URLSearchParams();
  if (compare) params.set("compare", task.task_id);
  if (isLocalUpload(task)) {
    params.set("upload", "1");
  } else if (task.owner && task.repo_name) {
    params.set("repo", `https://github.com/${task.owner}/${task.repo_name}`);
  }
  const query = params.toString();
  return query ? `/?${query}` : "/";
}

export function isLocalUpload(task: TaskStatusResponse): boolean {
  return task.owner === "local" && task.repo_name === "上传项目";
}

export function sameCheckSource(current: TaskStatusResponse, previous: TaskStatusResponse): boolean {
  if (isLocalUpload(current)) return isLocalUpload(previous);
  return Boolean(
    current.owner && current.repo_name &&
    current.owner.toLowerCase() === previous.owner?.toLowerCase() &&
    current.repo_name.toLowerCase() === previous.repo_name?.toLowerCase(),
  );
}

export function issueKey(issue: ReleaseIssue): string {
  return JSON.stringify([issue.rule_id, issue.file_path]);
}

export function compareBlockers(previous: ReleaseIssue[], current: ReleaseIssue[]) {
  const previousKeys = new Set(previous.map(issueKey));
  const currentKeys = new Set(current.map(issueKey));
  return {
    resolved: previous.filter((issue) => !currentKeys.has(issueKey(issue))),
    remaining: current.filter((issue) => previousKeys.has(issueKey(issue))),
    added: current.filter((issue) => !previousKeys.has(issueKey(issue))),
  };
}
