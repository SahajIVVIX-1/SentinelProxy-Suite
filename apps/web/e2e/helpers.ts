import { readFileSync } from "node:fs";
import path from "node:path";
import { AxeBuilder } from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

export function demoPassword(user: "demo-admin" | "demo-viewer"): string {
    const dir = process.env.E2E_DATA_DIR;
    if (!dir) throw new Error("E2E_DATA_DIR is not set (see playwright.config.ts)");
    const text = readFileSync(path.join(dir, "credentials.txt"), "utf8");
    const line = text.split(/\r?\n/).find((l) => l.startsWith(`${user}:`));
    if (!line) throw new Error(`${user} missing from credentials.txt`);
    return line.slice(user.length + 1).trim();
}

export async function login(
    page: Page,
    user: "demo-admin" | "demo-viewer" = "demo-admin",
    next = "/",
): Promise<void> {
    await page.goto(`/login${next === "/" ? "" : `?next=${encodeURIComponent(next)}`}`);
    await page.getByLabel("Username").fill(user);
    await page.getByLabel("Password", { exact: true }).fill(demoPassword(user));
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).not.toHaveURL(/\/login/);
}

/** Fails on any serious/critical axe violation (WCAG 2.x A/AA rules). */
export async function expectAccessible(page: Page, label: string): Promise<void> {
    const results = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
        .analyze();
    const serious = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    const summary = serious.map(
        (v) =>
            `${v.id} (${v.impact}): ${v.help}\n  ${v.nodes
                .map((n) => n.target.join(" "))
                .slice(0, 5)
                .join("\n  ")}`,
    );
    expect(serious, `${label}: ${summary.join("\n")}`).toEqual([]);
}

/** Collects console errors and page errors; assert empty at the end of a test. */
export function trackConsole(page: Page): string[] {
    const errors: string[] = [];
    page.on("console", (msg) => {
        if (msg.type() === "error") errors.push(msg.text());
    });
    page.on("pageerror", (err) => errors.push(err.message));
    return errors;
}
