import { expect, test } from "@playwright/test";

const TEST_EMAIL = process.env.PLAYWRIGHT_TEST_EMAIL ?? "";
const TEST_PASSWORD = process.env.PLAYWRIGHT_TEST_PASSWORD ?? "";

test.describe("AEGIS Phase 4 Investigation Live-Stack Smoke Test", () => {
  test.skip(
    !TEST_EMAIL || !TEST_PASSWORD,
    "Set PLAYWRIGHT_TEST_EMAIL and PLAYWRIGHT_TEST_PASSWORD to run live smoke test."
  );

  test("login -> incidents -> test incident -> start investigation -> terminal state -> hypotheses & evidence -> feedback -> logout", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    // 1. Login
    await page.goto("/login", { waitUntil: "load" });
    await page.getByLabel("Email").fill(TEST_EMAIL);
    await page.getByLabel("Password").fill(TEST_PASSWORD);
    const [authResp] = await Promise.all([
      page.waitForResponse(
        (res) => res.url().includes("/auth/login") && res.request().method() === "POST",
        { timeout: 30_000 }
      ),
      page.getByRole("button", { name: "Sign in" }).click(),
    ]);
    expect(authResp.status(), `Page errors: ${pageErrors.join("; ")}`).toBe(200);
    await expect(page.getByRole("heading", { name: "Operations Overview" })).toBeVisible({
      timeout: 30_000,
    });

    // 2. Open Investigations list first and verify real rows render
    await page.getByRole("link", { name: "Investigations" }).click();
    await expect(page.getByRole("heading", { name: "Investigations" })).toBeVisible();
    await expect(page.locator("tbody tr td a").first()).toBeVisible({ timeout: 30_000 });
    await page.screenshot({ path: "test-results/smoke-p4-1-investigations-list.png", fullPage: true });

    // 3. Open test incident #436 (demo-shop null-ref test incident) and start investigation
    await page.goto("/incidents/436", { waitUntil: "load" });
    const investigateBtn = page.getByRole("button", { name: "Investigate" });
    await expect(investigateBtn).toBeVisible({ timeout: 30_000 });

    const [trigResp] = await Promise.all([
      page.waitForResponse(
        (res) =>
          res.url().includes("/api/v1/incidents/436/investigate") &&
          res.request().method() === "POST",
        { timeout: 30_000 }
      ),
      investigateBtn.click(),
    ]);
    expect([202, 409]).toContain(trigResp.status());

    // Open the newly queued (or already-active) investigation link
    const openInvLink = page.getByRole("link", { name: /Open Investigation #\d+/i });
    await expect(openInvLink).toBeVisible({ timeout: 15_000 });
    await openInvLink.click();

    // 4. Wait for terminal COMPLETED state via polling and inspect hypotheses, evidence, handoff
    await expect(page.getByRole("heading", { name: /Investigation #\d+/i })).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByText("COMPLETED").first()).toBeVisible({ timeout: 45_000 });
    await expect(page.getByText(/Ranked Hypotheses/i)).toBeVisible();
    await expect(page.getByText(/Evidence \(\d+\)/i)).toBeVisible();
    await expect(
      page.getByText("Read-only handoff for a future phase. Nothing is applied.")
    ).toBeVisible();

    // 5. Submit feedback and verify human-annotation notice
    await page.getByLabel("Feedback Type").selectOption("USEFUL");
    await page.getByLabel(/Comment/i).fill("Verified via Playwright production smoke test");
    await page.getByRole("button", { name: "Submit Feedback" }).click();
    await expect(page.getByText(/Feedback recorded \(USEFUL\)/i)).toBeVisible({ timeout: 15_000 });
    await page.screenshot({ path: "test-results/smoke-p4-2-investigation-detail.png", fullPage: true });

    // 6. Logout
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible({ timeout: 15_000 });
    expect(pageErrors).toEqual([]);
  });
});
