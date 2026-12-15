import { expect, test } from "@playwright/test";

const TEST_EMAIL = process.env.PLAYWRIGHT_TEST_EMAIL ?? "";
const TEST_PASSWORD = process.env.PLAYWRIGHT_TEST_PASSWORD ?? "";

test.describe("AEGIS Dashboard Live-Stack Smoke Test", () => {
  test.skip(
    !TEST_EMAIL || !TEST_PASSWORD,
    "Set PLAYWRIGHT_TEST_EMAIL and PLAYWRIGHT_TEST_PASSWORD to run live smoke test."
  );

  test("login -> overview -> incident list -> detail -> acknowledge test incident -> logout", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    // 1. Verify security headers on /login response.
    const loginResp = await page.goto("/login", { waitUntil: "load" });
    expect(loginResp).not.toBeNull();
    const headers = loginResp!.headers();
    expect(headers["content-security-policy"] ?? "").toContain("default-src 'self'");
    expect(headers["content-security-policy"] ?? "").toContain("frame-ancestors 'none'");
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["referrer-policy"]).toBe("strict-origin-when-cross-origin");

    // 2. Sign in and wait for /auth/login response.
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

    // 3. Overview page + verify token storage policy (sessionStorage only, never localStorage).
    await expect(page.getByRole("heading", { name: "Operations Overview" })).toBeVisible({
      timeout: 60_000,
    });
    expect(new URL(page.url()).pathname).toBe("/");

    const storageCheck = await page.evaluate(() => ({
      localCount: window.localStorage.length,
      hasSessionToken: Boolean(window.sessionStorage.getItem("aegis_auth_token")),
    }));
    expect(storageCheck.localCount).toBe(0);
    expect(storageCheck.hasSessionToken).toBe(true);
    expect(page.url()).not.toContain("token=");

    await page.screenshot({ path: "test-results/smoke-1-overview.png", fullPage: true });

    // 4. Incident list -> enable include_test and filter DETECTED.
    await page.goto("/incidents");
    await expect(page.getByRole("heading", { name: "Incidents" })).toBeVisible();

    const includeTestCheckbox = page.getByLabel(/Include test incidents/i);
    await includeTestCheckbox.check();
    await page.getByLabel("Status").selectOption("DETECTED");

    // Wait for at least one DETECTED incident link in the table body.
    const firstIncidentLink = page.locator("tbody tr td a").first();
    await expect(firstIncidentLink).toBeVisible();
    await page.screenshot({ path: "test-results/smoke-2-incidents.png", fullPage: true });

    // 5. Incident detail.
    await firstIncidentLink.click();
    await expect(page.getByRole("button", { name: "Acknowledge" })).toBeVisible({
      timeout: 30_000,
    });
    expect(new URL(page.url()).pathname).toMatch(/^\/incidents\/\d+$/);
    await page.screenshot({ path: "test-results/smoke-3-detail.png", fullPage: true });

    // 6. Acknowledge the test incident.
    await page.getByRole("button", { name: "Acknowledge" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    const reasonInput = dialog.locator("textarea, input[type='text']").first();
    if (await reasonInput.isVisible()) {
      await reasonInput.fill("Playwright D6 smoke test");
    }
    await dialog.getByRole("button", { name: /Confirm|Acknowledge/i }).click();

    await expect(dialog).toBeHidden();
    await expect(page.getByText("ACKNOWLEDGED").first()).toBeVisible();
    await page.screenshot({ path: "test-results/smoke-4-acknowledged.png", fullPage: true });

    // 7. Sign out and verify sessionStorage cleared.
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible({
      timeout: 20_000,
    });
    expect(new URL(page.url()).pathname).toBe("/login");

    const afterLogout = await page.evaluate(() => ({
      localCount: window.localStorage.length,
      sessionToken: window.sessionStorage.getItem("aegis_auth_token"),
    }));
    expect(afterLogout.localCount).toBe(0);
    expect(afterLogout.sessionToken).toBeNull();
    await page.screenshot({ path: "test-results/smoke-5-logged-out.png", fullPage: true });
  });
});
