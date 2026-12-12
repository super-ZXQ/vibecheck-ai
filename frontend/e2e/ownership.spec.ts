/**
 * E2E tests: anonymous task ownership key.
 *
 * Covers:
 * 1. Submission sends X-Submitter-Key and the same browser keeps using it
 *    when it polls the task it created.
 * 2. The key survives a reload (it is the only thing that lets this browser
 *    read its own tasks later).
 * 3. The key stays in the request header — never in the URL or the page.
 */

import { expect, test, type Page } from "@playwright/test";

import { SUBMITTER_KEY_STORAGE } from "../lib/submitter-key.mjs";
import { API_BASE, TEST_TASK_ID, mockPendingStatus } from "./fixtures";

const SUBMIT_URL = API_BASE + "/api/check";
const STATUS_URL = SUBMIT_URL + "/" + TEST_TASK_ID;

async function submitCheck(page: Page) {
  await page.goto("/");
  await page.getByLabel("GitHub 仓库地址").fill("https://github.com/owner/repo");
  const [submission] = await Promise.all([
    page.waitForRequest((request) => request.url() === SUBMIT_URL && request.method() === "POST"),
    page.getByRole("button", { name: "开始检测" }).click(),
  ]);
  await page.waitForURL("/check/" + TEST_TASK_ID);
  return submission.headers()["x-submitter-key"];
}

test.describe("task ownership key", () => {
  test.beforeEach(async ({ page }) => {
    await page.route(SUBMIT_URL, (route) =>
      route.fulfill({
        status: 202,
        json: {
          task_id: TEST_TASK_ID,
          status: "pending",
          check_url: "/api/check/" + TEST_TASK_ID,
        },
      }),
    );
    await page.route(STATUS_URL, (route) => route.fulfill({ status: 200, json: mockPendingStatus }));
  });

  test("submit and poll carry the same anonymous key", async ({ page }) => {
    const [response, submitted] = await Promise.all([
      page.waitForResponse((response) => response.url() === STATUS_URL && response.request().method() === "GET"),
      submitCheck(page),
    ]);

    // Well-formed for the backend pattern (16-64 URL-safe characters).
    expect(submitted).toMatch(/^[a-z0-9]{16,64}$/);
    expect(response.request().headers()["x-submitter-key"]).toBe(submitted);
    await expect(page.locator(".progress-stage-name")).toHaveText("排队中");
  });

  test("the key is stored locally and survives a reload", async ({ page }) => {
    const submittedKey = await submitCheck(page);
    await page.reload({ waitUntil: "domcontentloaded" });
    const stored = await page.evaluate(
      (key) => window.localStorage.getItem(key),
      SUBMITTER_KEY_STORAGE,
    );
    expect(stored).toBe(submittedKey);
  });

  test("the key never reaches the URL or the page content", async ({ page }) => {
    const submittedKey = await submitCheck(page);
    await expect(page.locator(".progress-stage-name")).toHaveText("排队中");

    expect(submittedKey.length).toBeGreaterThan(0);
    expect(page.url()).not.toContain(submittedKey);
    expect(await page.content()).not.toContain(submittedKey);
  });
});
