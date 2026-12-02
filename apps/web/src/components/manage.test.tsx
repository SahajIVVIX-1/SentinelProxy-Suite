import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { GatewaySection } from "@/components/app/gateway-settings";
import { HostTrialBanner, partsLabel } from "@/components/app/host-trial";
import { ScheduleEditor } from "@/components/data/schedule-editor";
import { moveItem, SortableList } from "@/components/data/sortable-list";
import { TagInput } from "@/components/data/tag-input";
import type { Schedule } from "@/lib/schedule";
import { auditQuery } from "@/pages/audit";
import DnsPage, { rewriteProvider } from "@/pages/dns";
import { DRIFT_HELP, sortChecks } from "@/pages/system";
import { protection } from "@/pages/users";
import { server } from "@/test/server";
import { renderRoute } from "@/test/utils";

function ScheduleHarness({ initial = {} }: { initial?: Schedule }) {
    const [value, setValue] = useState<Schedule>(initial);
    return (
        <>
            <ScheduleEditor value={value} onChange={setValue} />
            <output data-testid="value">{JSON.stringify(value)}</output>
        </>
    );
}

const cell = (day: number, slot: number) =>
    document.querySelector<HTMLElement>(`[data-cell][data-day="${day}"][data-slot="${slot}"]`)!;

describe("ScheduleEditor", () => {
    it("paints a block by dragging across the grid", () => {
        render(<ScheduleHarness />);
        // jsdom has no layout: point elementFromPoint at the target cell for the move event.
        const target = cell(1, 19);
        document.elementFromPoint = vi.fn(() => target);
        fireEvent.pointerDown(cell(0, 16), { button: 0, clientX: 1, clientY: 1 });
        fireEvent.pointerMove(cell(0, 16), { clientX: 5, clientY: 5 });
        fireEvent.pointerUp(screen.getByTestId("schedule-grid"));
        expect(JSON.parse(screen.getByTestId("value").textContent!)).toEqual({
            mon: [{ start: "08:00", end: "10:00" }],
            tue: [{ start: "08:00", end: "10:00" }],
        });
    });

    it("starting on an allowed cell erases", () => {
        render(<ScheduleHarness initial={{ mon: [{ start: "08:00", end: "10:00" }] }} />);
        document.elementFromPoint = vi.fn(() => cell(0, 17));
        fireEvent.pointerDown(cell(0, 16), { button: 0 });
        fireEvent.pointerMove(cell(0, 16), {});
        fireEvent.pointerUp(screen.getByTestId("schedule-grid"));
        expect(JSON.parse(screen.getByTestId("value").textContent!)).toEqual({
            mon: [{ start: "09:00", end: "10:00" }],
        });
    });

    it("offers a keyboard list: add, edit, remove windows, with overlap errors", async () => {
        render(<ScheduleHarness initial={{ wed: [{ start: "09:00", end: "12:00" }] }} />);
        await userEvent.click(screen.getByRole("radio", { name: "List" }));
        await userEvent.click(screen.getByRole("button", { name: "Add to Mon–Fri" }));
        const value = () => JSON.parse(screen.getByTestId("value").textContent!) as Schedule;
        expect(value().mon).toEqual([{ start: "08:00", end: "20:00" }]);
        expect(screen.getByRole("alert")).toHaveTextContent("Wednesday: 09:00–12:00 overlaps 08:00–20:00");
        await userEvent.click(screen.getByRole("button", { name: "Remove Wednesday 09:00–12:00" }));
        expect(screen.queryByRole("alert")).toBeNull();
        const start = screen.getByLabelText("Monday window 1 start");
        await userEvent.clear(start);
        await userEvent.type(start, "21:00");
        expect(screen.getByRole("alert")).toHaveTextContent("Monday: End must be after start");
        await userEvent.click(screen.getByRole("button", { name: "Add window" }));
        expect(value().mon).toHaveLength(2);
    });
});

describe("TagInput", () => {
    it("adds on Enter/comma/paste, validates, removes", async () => {
        function Harness() {
            const [tags, setTags] = useState<string[]>(["zip"]);
            return (
                <TagInput
                    label="TLDs"
                    value={tags}
                    onChange={setTags}
                    validate={(v) => (/^[a-z]+$/.test(v) ? null : "letters only")}
                />
            );
        }
        render(<Harness />);
        const input = screen.getByLabelText("Add to TLDs");
        await userEvent.type(input, "Top{Enter}xyz,");
        expect(
            within(screen.getByRole("list", { name: "TLDs" }))
                .getAllByRole("listitem")
                .map((li) => li.textContent),
        ).toEqual(["zip", "top", "xyz"]);
        await userEvent.type(input, "b4d{Enter}");
        expect(screen.getByRole("alert")).toHaveTextContent("b4d: letters only");
        await userEvent.clear(input);
        await userEvent.click(screen.getByRole("button", { name: "Remove zip" }));
        await userEvent.type(input, "{Backspace}");
        expect(
            within(screen.getByRole("list", { name: "TLDs" }))
                .getAllByRole("listitem")
                .map((li) => li.textContent),
        ).toEqual(["top"]);
        await userEvent.click(input);
        await userEvent.paste("aa bb\ncc");
        expect(within(screen.getByRole("list", { name: "TLDs" })).getAllByRole("listitem")).toHaveLength(4);
    });
});

describe("SortableList", () => {
    it("moves items with buttons (keyboard alternative to dragging)", async () => {
        const onReorder = vi.fn();
        const items = [
            { id: 1, name: "A" },
            { id: 2, name: "B" },
            { id: 3, name: "C" },
        ];
        render(
            <SortableList
                label="Upstreams"
                items={items}
                getId={(i) => i.id}
                getLabel={(i) => i.name}
                render={(i) => i.name}
                onReorder={onReorder}
            />,
        );
        expect(screen.getByRole("button", { name: "Move A up" })).toBeDisabled();
        await userEvent.click(screen.getByRole("button", { name: "Move A down" }));
        expect(onReorder).toHaveBeenLastCalledWith([items[1], items[0], items[2]]);
        const rows = screen.getAllByTestId("sortable-item");
        fireEvent.dragStart(rows[2]!.querySelector("[draggable]")!, {
            dataTransfer: { setData: () => {}, effectAllowed: "" },
        });
        fireEvent.dragOver(rows[0]!);
        fireEvent.drop(rows[0]!);
        expect(onReorder).toHaveBeenLastCalledWith([items[2], items[0], items[1]]);
        expect(moveItem([1, 2, 3], 0, 9)).toEqual([2, 3, 1]);
    });
});

describe("page helpers", () => {
    it("protects self and the last admin", () => {
        expect(protection({ id: 1, role: "admin", disabled: false }, 1, 2).remove).toMatch(/own account/);
        expect(protection({ id: 2, role: "admin", disabled: false }, 1, 1).demote).toMatch(
            /last active admin/,
        );
        expect(protection({ id: 3, role: "viewer", disabled: false }, 1, 1)).toEqual({
            demote: null,
            disable: null,
            remove: null,
        });
    });

    it("groups SafeSearch rewrites by provider", () => {
        expect(
            rewriteProvider({
                host: "www.google.co.in",
                target: "forcesafesearch.google.com",
                builtin: true,
            }),
        ).toBe("Google");
        expect(
            rewriteProvider({ host: "www.youtube.com", target: "restrict.youtube.com", builtin: true }),
        ).toBe("YouTube");
        expect(rewriteProvider({ host: "x.example", target: "safe.example", builtin: false })).toBe("Custom");
        expect(rewriteProvider({ host: "x.example", target: "y.example", builtin: true })).toBe("Other");
    });

    it("orders self-audit checks fail → warn → ok and explains drift fields", () => {
        const sorted = sortChecks([
            { id: "b", status: "ok", message: "", fix: null },
            { id: "a", status: "warn", message: "", fix: null },
            { id: "c", status: "fail", message: "", fix: null },
        ]);
        expect(sorted.map((c) => c.status)).toEqual(["fail", "warn", "ok"]);
        expect(DRIFT_HELP.config_version).toMatch(/older configuration/);
    });

    it("builds audit queries from URL filters", () => {
        const q = auditQuery(
            { actor: "bob", action: "config.*", since: "1h", offset: "50" },
            Date.parse("2026-12-01T12:00:00Z"),
        );
        expect(q).toEqual({
            actor: "bob",
            action: "config.*",
            target: undefined,
            result: undefined,
            from: "2026-12-01T11:00:00.000Z",
            limit: 50,
            offset: 50,
        });
    });
});

describe("viewer mode", () => {
    it("shows management pages read-only: banner, disabled inputs, no mutation buttons", async () => {
        document.cookie = "sp_csrf=t; path=/";
        server.use(
            http.get("*/api/v1/auth/me", () =>
                HttpResponse.json({
                    user: {
                        id: 2,
                        username: "viewer",
                        role: "viewer",
                        disabled: false,
                        created_at: "",
                        updated_at: "",
                        last_login_at: null,
                        password_changed_at: null,
                        has_password: true,
                    },
                    session: {},
                }),
            ),
            http.get("*/api/v1/dns/settings", () =>
                HttpResponse.json({
                    enabled: true,
                    listen_port: 53,
                    block_response: "block_page",
                    query_logging: true,
                    cache_enabled: true,
                    cache_max_entries: 10000,
                    cache_min_ttl_seconds: 0,
                    cache_max_ttl_seconds: 86400,
                }),
            ),
            http.get("*/api/v1/gateway/settings", () =>
                HttpResponse.json({
                    https_port: 5955,
                    http_port: 5956,
                    use_standard_ports: false,
                    dashboard_url: "https://sentinel.local:5955/",
                }),
            ),
            http.get("*/api/v1/dns/upstreams", () =>
                HttpResponse.json([
                    {
                        id: 1,
                        name: "Cloudflare",
                        address: "1.1.1.1",
                        port: 53,
                        protocol: "udp",
                        priority: 10,
                        enabled: true,
                        selected: false,
                    },
                ]),
            ),
            http.get("*/api/v1/safesearch", () =>
                HttpResponse.json({
                    enabled: true,
                    rewrites: [
                        {
                            id: 1,
                            host: "www.google.com",
                            target: "forcesafesearch.google.com",
                            enabled: true,
                            builtin: true,
                            comment: "",
                        },
                    ],
                }),
            ),
        );
        renderRoute(<DnsPage />, { path: "/dns", route: "/dns" });
        expect(await screen.findByTestId("read-only-banner")).toHaveTextContent("Read-only — viewer");
        expect(await screen.findByLabelText("Listen port")).toBeDisabled();
        expect(await screen.findByText("Cloudflare")).toBeInTheDocument();
        expect(screen.queryByRole("button", { name: /Add upstream/ })).toBeNull();
        expect(screen.queryByRole("button", { name: /Test/ })).toBeNull();
        expect(screen.queryByRole("button", { name: /Move Cloudflare/ })).toBeNull();
        expect(screen.getByRole("switch", { name: /rewrite for www.google.com/ })).toBeDisabled();
        expect(screen.queryByRole("button", { name: /Save changes/ })).toBeNull();
        // block_page without the standard ports is explained
        expect(
            await screen.findByText(/block page needs the dashboard gateway on the standard ports/),
        ).toBeVisible();
    });
});

describe("GatewaySection", () => {
    it("shows the dashboard address, saves ports and shows the API's block_page refusal", async () => {
        document.cookie = "sp_csrf=t; path=/";
        let current = {
            https_port: 5955,
            http_port: 5956,
            use_standard_ports: true,
            dashboard_url: "https://sentinel.local/",
        };
        const patches: unknown[] = [];
        server.use(
            http.get("*/api/v1/gateway/settings", () => HttpResponse.json(current)),
            http.patch("*/api/v1/gateway/settings", async ({ request }) => {
                const body = (await request.json()) as Record<string, unknown>;
                patches.push(body);
                if (body.use_standard_ports === false) {
                    return HttpResponse.json(
                        {
                            error: {
                                code: "validation_error",
                                message: "Invalid settings",
                                details: [
                                    {
                                        loc: ["body", "use_standard_ports"],
                                        msg: "The block page only works with 80/443",
                                        type: "block_page_ports",
                                    },
                                ],
                            },
                        },
                        { status: 422 },
                    );
                }
                current = { ...current, ...body, dashboard_url: "https://sentinel.local/" };
                return HttpResponse.json(current);
            }),
        );
        renderRoute(<GatewaySection />, { path: "/system", route: "/system" });
        expect(await screen.findByText("https://sentinel.local/")).toBeInTheDocument();
        const httpsPort = screen.getByLabelText("HTTPS port");
        await userEvent.clear(httpsPort);
        await userEvent.type(httpsPort, "5956");
        await userEvent.click(screen.getByRole("button", { name: /Save changes/ }));
        expect(await screen.findByText("Must differ from the HTTPS port")).toBeVisible();
        expect(patches).toHaveLength(0);
        await userEvent.clear(httpsPort);
        await userEvent.type(httpsPort, "5965");
        await userEvent.click(screen.getByRole("switch", { name: /standard ports 443 and 80/ }));
        await userEvent.click(screen.getByRole("button", { name: /Save changes/ }));
        expect(await screen.findByText("The block page only works with 80/443")).toBeVisible();
        expect(patches[0]).toMatchObject({ https_port: 5965, use_standard_ports: false });
    });
});

describe("HostTrialBanner", () => {
    const me = (role: string) =>
        http.get("*/api/v1/auth/me", () =>
            HttpResponse.json({
                user: {
                    id: 1,
                    username: role,
                    role,
                    disabled: false,
                    created_at: "",
                    updated_at: "",
                    last_login_at: null,
                    password_changed_at: null,
                    has_password: true,
                },
                session: {},
            }),
        );
    const status = (trial: Record<string, unknown> | null) => ({
        online: true,
        last_heartbeat_at: new Date().toISOString(),
        seconds_since_heartbeat: 1,
        engine_version: "2.0.0-dev",
        uptime_seconds: 10,
        components: {},
        counters: {},
        last_errors: [],
        applied_config_version: 1,
        applied_blocklist_versions: {},
        desired: { config_version: 1, blocklist_versions: { dns: 0, proxy: 0 } },
        drift: [],
        host_trial: trial,
    });

    it("names the parts", () => {
        expect(partsLabel(["dns"])).toBe("system DNS");
        expect(partsLabel(["dns", "proxy", "killSwitch"])).toBe("system DNS, system proxy and kill switch");
    });

    it("shows the countdown and keeps the changes", async () => {
        document.cookie = "sp_csrf=t; path=/";
        const trial = {
            id: "t-1",
            deadline: new Date(Date.now() + 125_000).toISOString(),
            seconds_left: 125,
            parts: ["dns"],
            confirm_requested: false,
        };
        const posted: unknown[] = [];
        server.use(
            me("admin"),
            http.get("*/api/v1/engine/status", () => HttpResponse.json(status(trial))),
            http.post("*/api/v1/engine/host-trial/confirm", async ({ request }) => {
                posted.push(await request.json());
                return HttpResponse.json(status({ ...trial, confirm_requested: true }));
            }),
        );
        renderRoute(<HostTrialBanner />, { path: "/system", route: "/system" });
        expect(await screen.findByText(/changed this computer's system DNS/)).toBeVisible();
        expect(screen.getByText(/undone automatically in 2:0[45]/)).toBeVisible();
        await userEvent.click(await screen.findByRole("button", { name: /Keep these changes/ }));
        expect(await screen.findByText(/Confirmed\. The engine keeps the changes/)).toBeVisible();
        expect(posted).toEqual([{ id: "t-1" }]);
        expect(screen.getByRole("button", { name: /Keep these changes/ })).toBeDisabled();
    });

    it("viewers see the notice without the button; nothing pending shows nothing", async () => {
        const trial = {
            id: "t-2",
            deadline: new Date(Date.now() + 60_000).toISOString(),
            seconds_left: 60,
            parts: ["proxy"],
            confirm_requested: false,
        };
        server.use(
            me("viewer"),
            http.get("*/api/v1/engine/status", () => HttpResponse.json(status(trial))),
        );
        const { unmount } = renderRoute(<HostTrialBanner />, { path: "/system", route: "/system" });
        expect(await screen.findByText(/An admin can keep them/)).toBeVisible();
        expect(screen.queryByRole("button", { name: /Keep these changes/ })).toBeNull();
        unmount();
        server.use(http.get("*/api/v1/engine/status", () => HttpResponse.json(status(null))));
        const { container } = renderRoute(<HostTrialBanner />, { path: "/system", route: "/system" });
        await new Promise((r) => setTimeout(r, 50));
        expect(container.querySelector("[role=alert]")).toBeNull();
    });
});
