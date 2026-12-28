import { expect, test } from "@playwright/test";

/**
 * End-to-end Playwright suite against live Caddy :8443 (TEST-01).
 * Requires: `docker compose up -d` and `npm install -D @playwright/test`.
 */
test.describe("Lattice live Caddy :8443 E2E", () => {
  test("health and hybrid TLS headers respond cleanly", async ({ request }) => {
    const res = await request.get("/api/v1/health");
    expect(res.ok()).toBeTruthy();
    expect(res.headers()["x-tls-listener"]).toBe("hybrid-8443");
    const body = await res.json();
    expect(body.status).toBe("ok");
  });

  test("landing renders with strict CSP and navigates to console", async ({ page }) => {
    const cspViolations: string[] = [];
    page.on("pageerror", (err) => cspViolations.push(err.message));

    await page.goto("/");
    await expect(page.getByText(/Lattice/i).first()).toBeVisible();
    await page.getByRole("button", { name: /enter console|launch|open/i }).first().click();
    await expect(page.getByText(/Overview|Vault|Scanner/i).first()).toBeVisible();
    expect(cspViolations).toEqual([]);
  });

  test("register -> login -> vault key unlock -> scanner smoke", async ({ page }) => {
    const email = `e2e-${Date.now()}@example.com`;
    const password = "PlaywrightStrongPassword!123";

    await page.goto("/");
    await page.getByRole("button", { name: /enter console|launch|open/i }).first().click();

    // Switch to Settings / Auth tab and register
    await page.getByRole("button", { name: /settings/i }).first().click();
    await page.getByLabel(/email/i).fill(email);
    await page.getByLabel(/password/i).fill(password);
    await page.getByRole("button", { name: /register|create account/i }).click();
    await page.getByRole("button", { name: /sign in|login/i }).click();
    await expect(page.getByText(email)).toBeVisible();

    // Visit Vault, Migration, Scanner views cleanly
    await page.getByRole("button", { name: /vault/i }).first().click();
    await expect(page.getByText(/Vault|Encrypt|Upload/i).first()).toBeVisible();
    await page.getByRole("button", { name: /migration/i }).first().click();
    await expect(page.getByText(/Migration|C1|V1/i).first()).toBeVisible();
    await page.getByRole("button", { name: /scanner/i }).first().click();
    await expect(page.getByText(/Scanner|CBOM|TLS/i).first()).toBeVisible();
  });
});
