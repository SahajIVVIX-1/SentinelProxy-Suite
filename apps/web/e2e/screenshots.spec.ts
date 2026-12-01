import path from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { login } from "./helpers";

/**
 * Visual review captures (not a pixel-diff test): every Step 5a page in dark and light at 1440 px,
 * plus Overview and Live at 390 px. Output: docs/screenshots/v2/.
 */
const OUT = path.resolve(import.meta.dirname, "../../../docs/screenshots/v2");

const PAGES: { name: string; path: string; ready: (page: Page) => Promise<void> }[] = [
    {
        name: "overview",
        path: "/?range=1h",
        ready: async (p) => {
            await expect(p.getByTestId("kpi-queries")).not.toHaveText("—");
            await expect(p.locator(".recharts-surface").first()).toBeVisible();
        },
    },
    {
        name: "live",
        path: "/live",
        ready: async (p) => expect(p.getByTestId("live-row").nth(8)).toBeVisible(),
    },
    {
        name: "logs-dns",
        path: "/logs/dns",
        ready: async (p) => expect(p.getByRole("table", { name: "dns logs" })).toBeVisible(),
    },
    {
        name: "logs-proxy",
        path: "/logs/proxy",
        ready: async (p) => expect(p.getByRole("table", { name: "proxy logs" })).toBeVisible(),
    },
    {
        name: "logs-certs",
        path: "/logs/certs",
        ready: async (p) => expect(p.getByRole("table", { name: "certs logs" })).toBeVisible(),
    },
    {
        name: "logs-engine",
        path: "/logs/engine",
        ready: async (p) => expect(p.getByRole("table", { name: "engine logs" })).toBeVisible(),
    },
    {
        name: "clients",
        path: "/clients",
        ready: async (p) => expect(p.getByRole("table", { name: "Clients" })).toBeVisible(),
    },
    {
        name: "client-detail",
        path: "/clients/192.168.1.21?range=1h",
        ready: async (p) => {
            await expect(p.getByRole("heading", { name: "Recent DNS queries" })).toBeVisible();
            await expect(p.locator(".recharts-surface").first()).toBeVisible();
        },
    },
    {
        name: "account",
        path: "/account",
        ready: async (p) => expect(p.getByRole("list", { name: "Sessions" })).toBeVisible(),
    },
    {
        name: "placeholder",
        path: "/blocklists",
        ready: async (p) => expect(p.getByText("Built in Step 5b")).toBeVisible(),
    },
];

async function setTheme(page: Page, theme: "dark" | "light") {
    await page.addInitScript((t) => localStorage.setItem("sentinel-theme", t), theme);
    await page.emulateMedia({ colorScheme: theme, reducedMotion: "reduce" });
}

async function settle(page: Page) {
    await page.waitForLoadState("networkidle").catch(() => undefined);
    await page.mouse.move(0, 0);
    await page.waitForTimeout(400);
}

for (const theme of ["dark", "light"] as const) {
    test(`desktop ${theme}`, async ({ page }) => {
        test.setTimeout(180_000);
        await page.setViewportSize({ width: 1440, height: 900 });
        await setTheme(page, theme);
        await page.goto("/login");
        await settle(page);
        await page.screenshot({ path: path.join(OUT, `login-${theme}-1440.png`), fullPage: true });
        await login(page);
        for (const target of PAGES) {
            await page.goto(target.path);
            await target.ready(page);
            await settle(page);
            await page.screenshot({
                path: path.join(OUT, `${target.name}-${theme}-1440.png`),
                fullPage: true,
            });
        }
    });
}

test("mobile 390", async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: 390, height: 844 });
    for (const theme of ["dark", "light"] as const) {
        await setTheme(page, theme);
        await login(page);
        for (const target of PAGES.filter((p) => p.name === "overview" || p.name === "live")) {
            await page.goto(target.path);
            await target.ready(page);
            await settle(page);
            const width = await page.evaluate(() => document.documentElement.scrollWidth);
            expect(width, `${target.name} overflows horizontally at 390 px`).toBeLessThanOrEqual(390);
            await page.screenshot({
                path: path.join(OUT, `${target.name}-${theme}-390.png`),
                fullPage: true,
            });
        }
        await page.context().clearCookies();
    }
});
