import { expect, test, type Page } from "@playwright/test";

import type { ReleaseAssessment, ReleaseIssue } from "../lib/types";
import {
  API_BASE,
  TEST_TASK_ID,
  mockAllResults,
  mockCompletedStatus,
  mockScanResult,
  mockTaskStatusSequence,
} from "./fixtures";

const FIXED_TASK_ID = "550e8400-e29b-41d4-a716-446655440001";

const brokenDockerfile: ReleaseIssue = {
  rule_id: "D006_DOCKER_MISSING_FROM",
  rule_name: "Dockerfile missing base image",
  file_path: "Dockerfile",
  line_start: null,
  count: 1,
};

const blocked: ReleaseAssessment = {
  policy_version: 1,
  status: "blocked",
  blocker_count: 1,
  blockers: [brokenDockerfile],
  blockers_truncated: false,
  review_count: 0,
  review_items: [],
  coverage_complete: true,
};

const fixed: ReleaseAssessment = {
  ...blocked,
  status: "no_blockers_found",
  blocker_count: 0,
  blockers: [],
};

async function mockReports(page: Page, source: { owner: string; repo_name: string }, current: ReleaseAssessment) {
  const status = { ...mockCompletedStatus, ...source, security_score: 100, security_verdict: "pass" };
  await mockTaskStatusSequence(page, [status]);
  await mockAllResults(page, { scanResultBody: { ...mockScanResult, release_assessment: blocked } });
  await page.route(`${API_BASE}/api/check/${FIXED_TASK_ID}`, (route) => route.fulfill({
    json: { ...status, task_id: FIXED_TASK_ID },
  }));
  await page.route(`${API_BASE}/api/check/${FIXED_TASK_ID}/**`, (route) => route.fulfill({
    status: 409,
    json: { detail: { error_code: "SCAN_RESULT_NOT_READY" } },
  }));
  await page.route(`${API_BASE}/api/check/${FIXED_TASK_ID}/result`, (route) => route.fulfill({
    json: { ...mockScanResult, release_assessment: current },
  }));
}

test("local upload recheck shows the resolved Dockerfile blocker", async ({ page }) => {
  await mockReports(page, { owner: "local", repo_name: "上传项目" }, fixed);
  await page.route(`${API_BASE}/api/check/upload`, (route) => route.fulfill({
    status: 202,
    json: { task_id: FIXED_TASK_ID, status: "pending" },
  }));

  await page.goto(`/check/${TEST_TASK_ID}`);
  const release = page.getByRole("region", { name: "上线判定" });
  await expect(release.getByText("阻断上线", { exact: true })).toBeVisible();
  await expect(release.getByText("Dockerfile", { exact: true })).toBeVisible();
  await expect(release.getByText(/镜像构建成功后复检/)).toBeVisible();
  await expect(page.getByRole("img", { name: "敏感信息评分 100 分" })).toBeVisible();

  await release.getByRole("link", { name: "复检并对比" }).click();
  await expect(page).toHaveURL(new RegExp(`compare=${TEST_TASK_ID}&upload=1`));
  await page.getByLabel("上传压缩包").setInputFiles({
    name: "fixed.zip",
    mimeType: "application/zip",
    buffer: Buffer.from("mock upload"),
  });
  await page.getByRole("button", { name: "上传检测" }).click();

  await expect(page).toHaveURL(new RegExp(`/check/${FIXED_TASK_ID}\\?compare=${TEST_TASK_ID}`));
  await expect(release.getByText("未发现上线阻断", { exact: true })).toBeVisible();
  await release.getByText("已解决 1 · 仍存在 0 · 新增 0", { exact: true }).click();
  await expect(release.getByText("Dockerfile 缺少有效的 FROM", { exact: true })).toBeVisible();
});

test("GitHub recheck prefills the repository and reports incomplete coverage", async ({ page }) => {
  await mockReports(page, { owner: "demo", repo_name: "project" }, {
    ...fixed,
    status: "review_required",
    coverage_complete: false,
  });
  await page.route(`${API_BASE}/api/check`, async (route) => {
    expect(route.request().postDataJSON()).toEqual({ repo_url: "https://github.com/demo/project" });
    await route.fulfill({ status: 202, json: { task_id: FIXED_TASK_ID, status: "pending" } });
  });

  await page.goto(`/check/${TEST_TASK_ID}`);
  const release = page.getByRole("region", { name: "上线判定" });
  await release.getByRole("link", { name: "复检并对比" }).click();
  await expect(page.getByRole("textbox", { name: "GitHub 仓库地址" })).toHaveValue("https://github.com/demo/project");
  await page.getByRole("button", { name: "开始检测" }).click();

  await expect(release.getByText("待人工核查", { exact: true })).toBeVisible();
  await expect(release.getByText(/无法确认哪些阻断已解决/)).toBeVisible();
  await expect(release.locator("summary")).toHaveCount(0);
});

test("recheck matches unchanged blockers when lines move and identifies new ones", async ({ page }) => {
  const composeIssue: ReleaseIssue = {
    rule_id: "D010_INVALID_DEPLOYMENT_CONFIG",
    rule_name: "Invalid deployment configuration",
    file_path: "compose.yaml",
    line_start: null,
    count: 1,
  };
  await mockReports(page, { owner: "demo", repo_name: "project" }, {
    ...blocked,
    blocker_count: 2,
    blockers: [{ ...brokenDockerfile, line_start: 12 }, composeIssue],
  });

  await page.goto(`/check/${FIXED_TASK_ID}?compare=${TEST_TASK_ID}`);
  const release = page.getByRole("region", { name: "上线判定" });
  await release.getByText("已解决 0 · 仍存在 1 · 新增 1", { exact: true }).click();
  await expect(release.locator("details").getByText("compose.yaml", { exact: true })).toBeVisible();
});
