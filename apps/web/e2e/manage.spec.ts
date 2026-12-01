import { expect, type Page, test } from "@playwright/test";
import { expectAccessible, login, trackConsole } from "./helpers";

const run = Date.now().toString(36);

async function toast(page: Page, text: string | RegExp) {
    await expect(page.locator("[data-sonner-toast]").filter({ hasText: text }).first()).toBeVisible();
}

test.describe("management (admin)", () => {
    test.beforeEach(async ({ page }) => login(page));

    test("blocklist entries: bulk add and bulk remove with exact counts", async ({ page }) => {
        await page.goto("/blocklists?tab=entries");
        await page.getByRole("button", { name: "Add entries" }).click();
        const dialog = page.getByRole("dialog");
        await dialog
            .getByLabel("Domains to add")
            .fill(
                [
                    `a-${run}.e2e-bulk.example`,
                    `0.0.0.0 b-${run}.e2e-bulk.example`,
                    `||c-${run}.e2e-bulk.example^`,
                    "not valid!",
                    "# comment",
                ].join("\n"),
            );
        await expect(dialog.getByTestId("bulk-preview")).toContainText("3 valid");
        await expect(dialog.getByTestId("bulk-preview")).toContainText("1 invalid");
        await dialog.getByRole("button", { name: "Add 3 domains" }).click();
        await toast(page, "3 added · 0 already listed");
        await page.getByRole("textbox", { name: "Search domains" }).fill(run);
        const table = page.getByRole("table", { name: "Blocklist entries" });
        await expect(table.locator("tbody tr")).toHaveCount(3);
        await expectAccessible(page, "blocklists entries");
        await page.getByRole("checkbox", { name: "Select all custom entries on this page" }).click();
        await page.getByRole("button", { name: "Remove 3 selected" }).click();
        await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
        await toast(page, "3 removed");
        await expect(page.getByText("No entries match")).toBeVisible();
    });

    test("import a hosts file, watch the job finish, then check a domain", async ({ page }) => {
        await page.goto("/blocklists");
        await page.getByRole("button", { name: "Add source" }).click();
        await page.getByRole("dialog").getByLabel("Name").fill(`e2e-file-${run}`);
        await page.getByRole("dialog").getByRole("button", { name: "Add source" }).click();
        await toast(page, "Source added");
        await page.getByRole("button", { name: `Actions for e2e-file-${run}` }).click();
        await page.getByRole("menuitem", { name: "Import file" }).click();
        const dialog = page.getByRole("dialog");
        await dialog.locator('input[type="file"]').setInputFiles({
            name: "hosts.txt",
            mimeType: "text/plain",
            buffer: Buffer.from(
                `# e2e\n0.0.0.0 one-${run}.e2e-file.example\n0.0.0.0 two-${run}.e2e-file.example\nbad line here\n`,
            ),
        });
        await dialog.getByRole("button", { name: "Import" }).click();
        await expect(dialog.getByTestId("import-progress")).toContainText("Import finished", {
            timeout: 20_000,
        });
        await expect(dialog.getByTestId("import-progress")).toContainText("2 added");
        await dialog.getByRole("button", { name: "Close" }).last().click();
        await expectAccessible(page, "blocklists sources");

        await page.getByLabel("Domain to check").fill(`www.one-${run}.e2e-file.example`);
        await page.getByRole("button", { name: "Check" }).click();
        const result = page.getByTestId("check-result");
        await expect(result).toContainText("DNS blocked");
        await expect(result).toContainText(`from source “e2e-file-${run}”`);
    });

    test("accept an adaptive suggestion and see the entry appear", async ({ page }) => {
        await page.goto("/adaptive");
        const table = page.getByRole("table", { name: "Adaptive suggestions" });
        await expect(table.locator("tbody tr").first()).toBeVisible({ timeout: 30_000 });
        await expectAccessible(page, "adaptive");
        const firstBox = table.locator("tbody").getByRole("checkbox").first();
        const domain = ((await firstBox.getAttribute("aria-label")) ?? "").replace(/^Select /, "");
        expect(domain).toMatch(/\./);
        await firstBox.click();
        await page.getByRole("button", { name: "Accept" }).click();
        await toast(page, /1 suggestion accepted/);
        await page.goto(`/blocklists?tab=entries&q=${encodeURIComponent(domain)}`);
        await expect(page.getByRole("table", { name: "Blocklist entries" })).toContainText(domain);

        await page.goto("/adaptive");
        await page.getByLabel("Domain to test").fill("ads.example.xyz");
        await page.getByRole("button", { name: "Test" }).click();
        await expect(page.getByTestId("evaluate-result")).toContainText("Tracker keyword");
    });

    test("create a profile with a schedule and assign a recent client", async ({ page }) => {
        await page.goto("/policies?profile=new");
        await page.getByLabel("Name", { exact: true }).fill(`e2e-${run}`);
        const grid = page.getByTestId("schedule-grid");
        // Centre the grid so the sticky save bar does not cover the cells we drag across.
        await grid.evaluate((el) => el.scrollIntoView({ block: "center" }));
        const from = grid.locator('[data-cell][data-day="0"][data-slot="16"]');
        const to = grid.locator('[data-cell][data-day="4"][data-slot="39"]');
        const a = (await from.boundingBox())!;
        const b = (await to.boundingBox())!;
        await page.mouse.move(a.x + a.width / 2, a.y + a.height / 2);
        await page.mouse.down();
        await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps: 8 });
        await page.mouse.up();
        await expect(grid.locator('[data-cell][data-day="2"][data-slot="30"]')).toHaveAttribute(
            "data-on",
            "1",
        );
        await page.getByRole("button", { name: "Create profile" }).click();
        await toast(page, `e2e-${run} created`);
        await expect(
            page.getByRole("button", { name: new RegExp(`e2e-${run}.*5 days, 60 h/week allowed`) }),
        ).toBeVisible();
        await expectAccessible(page, "policies");

        await page.getByRole("button", { name: "Assign device" }).click();
        const dialog = page.getByRole("dialog");
        await dialog.getByTestId("recent-clients").getByRole("button").first().click();
        await expect(dialog.getByLabel("IP address")).not.toHaveValue("");
        await dialog.getByLabel("Label").fill(`e2e device ${run}`);
        await dialog.getByLabel("Profile").click();
        await page.getByRole("option", { name: `e2e-${run}` }).click();
        await dialog.getByRole("button", { name: "Assign" }).click();
        await toast(page, "Device assigned");
        await expect(page.getByRole("table", { name: "Device assignments" })).toContainText(
            `e2e device ${run}`,
        );
        await page.getByRole("switch", { name: `Privacy shield for e2e device ${run}` }).click();
        await toast(page, /Privacy shield on/);
    });

    test("reorder upstreams and the order persists after reload", async ({ page }) => {
        await page.goto("/dns");
        const octet = 1 + (Date.now() % 200); // TEST-NET-1 addresses, unique per run
        const names = [`First ${run}`, `Second ${run}`];
        for (const [i, name] of names.entries()) {
            await page.getByRole("button", { name: "Add upstream" }).click();
            const dialog = page.getByRole("dialog");
            await dialog.getByLabel("Name").fill(name);
            await dialog.getByLabel("Address").fill(`192.0.2.${octet + i}`);
            await dialog.getByRole("button", { name: "Add" }).click();
            await toast(page, `${name} added`);
        }
        const order = async () =>
            (await page.getByTestId("upstream-name").allInnerTexts()).filter((n) => n.endsWith(run));
        await expect.poll(order).toEqual(names);
        await page.getByRole("button", { name: `Move Second ${run} up` }).click();
        await toast(page, "Failover order saved");
        await page.reload();
        await expect.poll(order).toEqual([...names].reverse());
        await expectAccessible(page, "dns");
        // Clean up so repeated runs start from the same list
        for (const name of names) {
            await page.getByRole("button", { name: `Delete ${name}` }).click();
            await page.getByRole("dialog").getByRole("button", { name: "Delete upstream" }).click();
            await toast(page, `${name} deleted`);
        }
    });

    test("enabling TLS interception requires a typed confirmation", async ({ page }) => {
        const errors = trackConsole(page);
        await page.goto("/proxy");
        const toggle = page.getByTestId("tls-toggle");
        await expect(toggle).toBeVisible();
        if ((await toggle.getAttribute("aria-checked")) === "true") {
            // A previous run left it on: restore the safe default first.
            await toggle.click();
            await page.getByRole("button", { name: "Save changes" }).click();
            await toast(page, "Proxy settings saved");
        }
        await expect(toggle).toHaveAttribute("aria-checked", "false");
        await toggle.click();
        const dialog = page.getByRole("dialog", { name: "Enable TLS interception?" });
        const confirm = dialog.getByRole("button", { name: "Enable interception" });
        await expect(confirm).toBeDisabled();
        await dialog.getByLabel(/Type/).fill("INTERCEPT");
        await confirm.click();
        await expect(toggle).toHaveAttribute("aria-checked", "true");
        await page.getByRole("button", { name: "Save changes" }).click();
        await toast(page, "Proxy settings saved");
        await expectAccessible(page, "proxy (interception on)");
        // Back to the safe default
        await toggle.click();
        await page.getByRole("button", { name: "Save changes" }).click();
        await expect(page.getByRole("button", { name: "Save changes" })).toHaveCount(0);
        await page.reload();
        await expect(page.getByTestId("tls-toggle")).toHaveAttribute("aria-checked", "false");
        expect(errors).toEqual([]);
    });

    test("kill switch FULL requires a typed confirmation (set back to off)", async ({ page }) => {
        await page.goto("/system");
        await expect(page.getByTestId("self-audit")).toBeVisible();
        await expectAccessible(page, "system");
        await page.getByRole("radio", { name: "Full" }).click();
        const dialog = page.getByRole("dialog", { name: "Turn the kill switch to FULL?" });
        await expect(dialog.getByRole("button", { name: "Set to full" })).toBeDisabled();
        await dialog.getByLabel(/Type/).fill("FULL");
        await dialog.getByRole("button", { name: "Set to full" }).click();
        await expect(page.getByRole("radio", { name: "Full" })).toBeChecked();
        await page.getByRole("button", { name: "Save changes" }).click();
        await toast(page, "System settings saved");
        await page.getByRole("radio", { name: "Off" }).click();
        await page.getByRole("button", { name: "Save changes" }).click();
        await expect(page.getByRole("radio", { name: "Off" })).toBeChecked();
        await page.reload();
        await expect(page.getByRole("radio", { name: "Off" })).toBeChecked();
    });

    test("user lifecycle: create → reset password → revoke sessions → delete", async ({ page }) => {
        const name = `e2e-${run}`.slice(0, 32);
        await page.goto("/users");
        await page.getByRole("button", { name: "Add user" }).click();
        const create = page.getByRole("dialog");
        await create.getByLabel("Username").fill(name);
        await create.getByLabel("Password").fill("a-long-e2e-password-1");
        await create.getByRole("button", { name: "Create user" }).click();
        await toast(page, `${name} created`);
        await expectAccessible(page, "users");

        await page.getByRole("button", { name: `Actions for ${name}` }).click();
        await page.getByRole("menuitem", { name: "Reset password" }).click();
        await page.getByRole("dialog").getByLabel("New password").fill("another-e2e-password-2");
        await page.getByRole("dialog").getByRole("button", { name: "Reset password" }).click();
        await toast(page, `Password reset for ${name}`);

        // Login device binding (v1 MAC allowlist)
        await page.getByRole("button", { name: "Bind a device" }).click();
        const bind = page.getByRole("dialog");
        await bind.getByLabel("User").click();
        await page.getByRole("option", { name }).click();
        await bind.getByLabel("MAC address").fill("02:aa:bb:cc:dd:ee");
        await bind.getByRole("button", { name: "Bind device" }).click();
        await toast(page, "Device bound");
        await expect(page.getByRole("table", { name: "Login device bindings" })).toContainText(name);

        await page.getByRole("button", { name: `Actions for ${name}` }).click();
        await page.getByRole("menuitem", { name: "Sessions…" }).click();
        await expect(page.getByRole("dialog").getByText("No active sessions")).toBeVisible();
        await page.keyboard.press("Escape");

        await page.getByRole("button", { name: `Actions for ${name}` }).click();
        await page.getByRole("menuitem", { name: "Delete user" }).click();
        const confirm = page.getByRole("dialog", { name: `Delete ${name}?` });
        await expect(confirm.getByRole("button", { name: "Delete user" })).toBeDisabled();
        await confirm.getByLabel(/Type/).fill(name);
        await confirm.getByRole("button", { name: "Delete user" }).click();
        await toast(page, `${name} deleted`);
        await expect(page.getByTestId(`user-row-${name}`)).toHaveCount(0);

        await page.goto("/audit?action=user.*");
        await expect(page.getByRole("table", { name: "Audit events" })).toContainText("user.");
        await expectAccessible(page, "audit");
    });
});

test("viewer: management pages are read-only, admin pages are refused", async ({ page }) => {
    await login(page, "demo-viewer");
    for (const path of ["/blocklists", "/adaptive", "/policies", "/dns", "/proxy"]) {
        await page.goto(path);
        await expect(page.getByTestId("read-only-banner")).toBeVisible();
        await expectAccessible(page, `viewer ${path}`);
    }
    await page.goto("/blocklists");
    await expect(page.getByRole("button", { name: "Add source" })).toHaveCount(0);
    await page.goto("/dns");
    await expect(page.getByRole("button", { name: "Add upstream" })).toHaveCount(0);
    await expect(page.getByLabel("Listen port")).toBeDisabled();
    for (const path of ["/users", "/audit", "/system"]) {
        await page.goto(path);
        await expect(page.getByText("Admins only")).toBeVisible();
    }
    const nav = page.getByRole("navigation", { name: "Main" });
    for (const name of ["Users", "Audit", "System"])
        await expect(nav.getByRole("link", { name })).toHaveCount(0);
});
