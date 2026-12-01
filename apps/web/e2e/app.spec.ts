import { expect, test } from "@playwright/test";
import { demoPassword, expectAccessible, login, trackConsole } from "./helpers";

test.describe("authentication", () => {
    test("rejects a wrong password, then signs in and lands on ?next", async ({ page }) => {
        const errors = trackConsole(page);
        await page.goto("/logs/dns?action=blocked");
        await expect(page).toHaveURL(/\/login\?next=/);
        await expectAccessible(page, "login");

        await page.getByLabel("Username").fill("demo-admin");
        await page.getByLabel("Password", { exact: true }).fill("definitely-not-the-password");
        await page.getByRole("button", { name: "Sign in" }).click();
        await expect(page.getByRole("alert")).toHaveText(/Wrong username or password/);
        await expect(page.getByLabel("Password", { exact: true })).toHaveValue("");

        await page.getByLabel("Password", { exact: true }).fill(demoPassword("demo-admin"));
        await page.getByRole("button", { name: "Sign in" }).click();
        await expect(page).toHaveURL(/\/logs\/dns\?action=blocked$/);
        // The failed attempt is a 401 the browser logs; nothing else may error.
        expect(errors.filter((e) => !/401/.test(e))).toEqual([]);
    });

    test("logout ends the session", async ({ page }) => {
        await login(page);
        await page.getByRole("button", { name: /Account menu/ }).click();
        await page.getByRole("menuitem", { name: "Log out" }).click();
        await expect(page).toHaveURL(/\/login$/);
        await page.goto("/account");
        await expect(page).toHaveURL(/\/login\?next=%2Faccount/);
    });
});

test.describe("monitoring pages", () => {
    test.beforeEach(async ({ page }) => login(page));

    test("overview shows real numbers from the fake engine", async ({ page }) => {
        const errors = trackConsole(page);
        await page.goto("/?range=1h");
        await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
        await expect
            .poll(
                async () => Number((await page.getByTestId("kpi-queries").innerText()).replace(/\D/g, "")),
                {
                    timeout: 30_000,
                },
            )
            .toBeGreaterThan(0);
        await expect(page.getByTestId("engine-pill")).toHaveAttribute("data-health", "online");
        await expect(
            page.getByRole("list", { name: "Top queried domains" }).getByRole("listitem").first(),
        ).toBeVisible();
        await expectAccessible(page, "overview");
        expect(errors).toEqual([]);
    });

    test("live table receives rows and can pause", async ({ page }) => {
        await page.goto("/live");
        await expect(page.getByTestId("live-connection")).toHaveAttribute("data-state", "open");
        await expect(page.getByTestId("live-row").first()).toBeVisible({ timeout: 20_000 });
        await page.getByRole("button", { name: "Pause" }).click();
        await expect(page.getByText("Paused: the table is frozen")).toBeVisible();
        await page.getByTestId("live-row").first().click();
        await expect(page.getByRole("dialog")).toContainText("Raw event");
        await page.keyboard.press("Escape");
        await expectAccessible(page, "live");
    });

    test("logs filters live in the URL and change the results", async ({ page }) => {
        await page.goto("/logs/dns");
        await expect(page.getByRole("table", { name: "dns logs" })).toBeVisible({ timeout: 20_000 });
        await page.getByRole("combobox", { name: "Action" }).click();
        await page.getByRole("option", { name: "Blocked" }).click();
        await expect(page).toHaveURL(/action=blocked/);
        const rows = page.getByRole("table", { name: "dns logs" }).locator("tbody tr");
        await expect(rows.first()).toBeVisible();
        const actions = await rows.locator("td:nth-child(5)").allInnerTexts();
        expect(actions.length).toBeGreaterThan(0);
        expect(new Set(actions.map((a) => a.trim().toLowerCase()))).toEqual(new Set(["blocked"]));
        await page.getByRole("textbox", { name: "Domain" }).fill("no-such-domain.invalid");
        await expect(page).toHaveURL(/domain=no-such-domain\.invalid/);
        await expect(page.getByText("No events match these filters")).toBeVisible();
        await expectAccessible(page, "logs");
    });

    test("every page renders without serious accessibility violations", async ({ page }) => {
        const errors = trackConsole(page);
        for (const path of [
            "/logs/proxy",
            "/logs/certs",
            "/logs/engine",
            "/clients",
            "/account",
            "/blocklists",
            "/adaptive",
            "/policies",
            "/dns",
            "/proxy",
            "/users",
            "/audit",
            "/system",
        ]) {
            await page.goto(path);
            await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
            await page.waitForLoadState("networkidle").catch(() => undefined);
            await expectAccessible(page, path);
        }
        await page.goto("/clients");
        const firstClient = page.getByRole("table", { name: "Clients" }).locator("tbody tr").first();
        await firstClient.click();
        await expect(page).toHaveURL(/\/clients\/\d+\.\d+\.\d+\.\d+/);
        await expect(page.getByRole("heading", { name: "Recent DNS queries" })).toBeVisible();
        await expectAccessible(page, "client detail");
        expect(errors).toEqual([]);
    });
});

test("viewer does not see admin navigation", async ({ page }) => {
    await login(page, "demo-viewer");
    const nav = page.getByRole("navigation", { name: "Main" });
    await expect(nav.getByRole("link", { name: "Overview" })).toBeVisible();
    for (const name of ["Users", "Audit", "System"])
        await expect(nav.getByRole("link", { name })).toHaveCount(0);
    await page.goto("/users");
    await expect(page.getByText("Admins only")).toBeVisible();
    await page.goto("/logs/dns");
    await expect(page.getByRole("button", { name: "Export" })).toHaveCount(0);
});
