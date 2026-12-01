import type { ColumnDef } from "@tanstack/react-table";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { DataTable } from "@/components/data/data-table";
import { BarList } from "@/components/data/bar-list";
import { ActionBadge } from "@/components/data/cells";
import { JsonViewer } from "@/components/data/json-viewer";
import { StatCard } from "@/components/data/stat-card";
import { TimeRangePicker } from "@/components/data/time-range-picker";
import { passwordChecks } from "@/pages/account";
import { filterLive } from "@/pages/live";
import LoginPage, { safeNext } from "@/pages/login";
import { sinceToFrom, toApiQuery } from "@/lib/log-query";
import { halfOverHalf } from "@/pages/overview";
import { server } from "@/test/server";
import { Providers, renderRoute } from "@/test/utils";

describe("StatCard", () => {
    it("renders value, hint and a colored delta", () => {
        render(
            <StatCard
                label="Queries"
                value="1,234"
                hint="last 24h"
                delta={{ value: 12.5, goodWhen: "down", label: "vs before" }}
            />,
        );
        expect(screen.getByText("1,234")).toBeInTheDocument();
        const delta = screen.getByText("+12.5%");
        expect(delta.closest("span")).toHaveClass("text-blocked");
        expect(screen.getByText("vs before")).toHaveClass("sr-only");
    });

    it("shows a skeleton while loading and flat deltas as 0%", () => {
        const { container, rerender } = render(<StatCard label="X" value="1" loading />);
        expect(container.querySelector('[data-slot="skeleton"]')).not.toBeNull();
        rerender(<StatCard label="X" value="1" delta={{ value: 0.01 }} />);
        expect(screen.getByText("0%")).toBeInTheDocument();
    });
});

describe("TimeRangePicker", () => {
    it("is a keyboard-operable radio group", async () => {
        const onChange = vi.fn();
        render(<TimeRangePicker value="24h" onChange={onChange} />);
        const checked = screen.getByRole("radio", { checked: true });
        expect(checked).toHaveAccessibleName("24 hours");
        checked.focus();
        await userEvent.keyboard("{ArrowRight}");
        expect(onChange).toHaveBeenLastCalledWith("7d");
        await userEvent.click(screen.getByRole("radio", { name: "1 hour" }));
        expect(onChange).toHaveBeenLastCalledWith("1h");
    });
});

describe("ConfirmDialog", () => {
    it("requires the typed confirmation before enabling the action", async () => {
        const onConfirm = vi.fn();
        render(
            <ConfirmDialog
                open
                onOpenChange={() => {}}
                title="Delete user?"
                confirmText="alice"
                confirmLabel="Delete"
                onConfirm={onConfirm}
            />,
        );
        const button = screen.getByRole("button", { name: "Delete" });
        expect(button).toBeDisabled();
        await userEvent.type(screen.getByLabelText(/Type/), "alic");
        expect(button).toBeDisabled();
        await userEvent.type(screen.getByLabelText(/Type/), "e");
        expect(button).toBeEnabled();
        await userEvent.click(button);
        expect(onConfirm).toHaveBeenCalledOnce();
    });
});

describe("DataTable", () => {
    type Row = { id: number; name: string };
    const columns: ColumnDef<Row, unknown>[] = [
        { id: "name", header: "Name", cell: ({ row }) => row.original.name },
        { id: "extra", header: "Extra", cell: () => "x" },
    ];

    it("shows loading, empty, error and data states", async () => {
        const onRetry = vi.fn();
        const { rerender, unmount } = render(
            <Providers>
                <DataTable
                    label="t"
                    columns={columns}
                    data={undefined}
                    getRowId={(r) => String(r.id)}
                    loading
                />
            </Providers>,
        );
        expect(screen.getByLabelText("Loading")).toBeInTheDocument();
        rerender(
            <Providers>
                <DataTable
                    label="t"
                    columns={columns}
                    data={[]}
                    getRowId={(r) => String(r.id)}
                    empty={{ title: "Nothing yet" }}
                />
            </Providers>,
        );
        expect(screen.getByText("Nothing yet")).toBeInTheDocument();
        rerender(
            <Providers>
                <DataTable
                    label="t"
                    columns={columns}
                    data={undefined}
                    getRowId={(r) => String(r.id)}
                    error={new Error("down")}
                    onRetry={onRetry}
                />
            </Providers>,
        );
        await userEvent.click(screen.getByRole("button", { name: /Try again/ }));
        expect(onRetry).toHaveBeenCalled();
        const onRowClick = vi.fn();
        const onNext = vi.fn();
        unmount();
        render(
            <Providers>
                <DataTable
                    label="t"
                    columns={columns}
                    data={[{ id: 1, name: "row one" }]}
                    getRowId={(r) => String(r.id)}
                    onRowClick={onRowClick}
                    initialHidden={["extra"]}
                    pagination={{
                        page: 1,
                        hasNext: true,
                        hasPrev: false,
                        onNext,
                        onPrev: () => {},
                        onFirst: () => {},
                    }}
                />
            </Providers>,
        );
        const table = screen.getByRole("table", { name: "t" });
        expect(within(table).queryByText("Extra")).toBeNull();
        await userEvent.click(screen.getByText("row one"));
        expect(onRowClick).toHaveBeenCalledWith({ id: 1, name: "row one" });
        expect(screen.getByRole("button", { name: /Newer/ })).toBeDisabled();
        await userEvent.click(screen.getByRole("button", { name: /Older/ }));
        expect(onNext).toHaveBeenCalled();
    });
});

describe("small components", () => {
    it("BarList ranks items with proportional bars", () => {
        render(
            <BarList
                label="Top"
                items={[
                    { key: "a.com", count: 10 },
                    { key: "b.com", count: 5 },
                ]}
            />,
        );
        const items = screen.getAllByRole("listitem");
        expect(items).toHaveLength(2);
        expect((items[1]!.querySelector("[aria-hidden]") as HTMLElement).style.width).toBe("50%");
        render(<BarList label="Empty" items={[]} emptyTitle="Nothing" />);
        expect(screen.getByText("Nothing")).toBeInTheDocument();
    });

    it("ActionBadge and JsonViewer render text safely", () => {
        render(<ActionBadge action="blocked" />);
        expect(screen.getByText("Blocked")).toBeInTheDocument(); // sentence case, not CSS capitalize
        render(<JsonViewer value={{ html: "<img src=x onerror=alert(1)>", n: 1, ok: true, list: [null] }} />);
        expect(document.querySelector("img")).toBeNull();
        expect(screen.getByText('"<img src=x onerror=alert(1)>"')).toBeInTheDocument();
    });
});

describe("page helpers", () => {
    it("safeNext only allows same-app paths", () => {
        expect(safeNext("/logs/dns?domain=a")).toBe("/logs/dns?domain=a");
        for (const bad of [null, "https://evil.example", "//evil.example", "/\\evil", "/login?next=/"]) {
            expect(safeNext(bad)).toBe("/");
        }
    });

    it("password policy hints mirror the API", () => {
        const checks = (pw: string) =>
            passwordChecks(pw, "alice")
                .filter((c) => !c.ok)
                .map((c) => c.id);
        expect(checks("short")).toEqual(["length"]);
        expect(checks("alice")).toEqual(["length", "username"]);
        expect(checks("a-long-enough-password")).toEqual([]);
        expect(checks("x".repeat(129))).toEqual(["max"]);
    });

    it("filterLive applies client, action and text filters", () => {
        const events = [
            {
                channel: "live.dns" as const,
                ts: "",
                data: { client_ip: "192.168.1.5", action: "blocked", qname: "ads.example" },
            },
            {
                channel: "live.dns" as const,
                ts: "",
                data: { client_ip: "10.0.0.2", action: "allowed", qname: "news.example" },
            },
        ];
        const run = (f: { client: string; action: string; text: string }) =>
            filterLive(events, f, (d) => d.qname).map((e) => e.data.qname);
        expect(run({ client: "", action: "all", text: "" })).toHaveLength(2);
        expect(run({ client: "192.168", action: "all", text: "" })).toEqual(["ads.example"]);
        expect(run({ client: "", action: "allowed", text: "" })).toEqual(["news.example"]);
        expect(run({ client: "", action: "all", text: "ADS" })).toEqual(["ads.example"]);
    });

    it("toApiQuery resolves `since` to an absolute from and drops empty values", () => {
        const now = Date.parse("2026-12-01T12:00:00Z");
        expect(toApiQuery({ since: "1h", domain: "a", action: "", cursor: "c1" }, now)).toEqual({
            domain: "a",
            from: "2026-12-01T11:00:00.000Z",
            cursor: "c1",
            limit: 50,
        });
        expect(toApiQuery({ limit: 25 }, now)).toEqual({ limit: 25 });
        expect(toApiQuery({ since: "forever" }, now)).toEqual({ limit: 50 });
        expect(sinceToFrom(undefined)).toBeUndefined();
    });

    it("halfOverHalf compares the halves of the series", () => {
        const p = (n: number) => ({
            bucket: "",
            dns_total: n,
            dns_blocked: 0,
            dns_rewritten: 0,
            proxy_total: 0,
            proxy_blocked: 0,
        });
        expect(halfOverHalf([p(10), p(10), p(15), p(15)])).toBe(50);
        expect(halfOverHalf([p(0), p(0), p(5), p(5)])).toBeNull();
        expect(halfOverHalf(undefined)).toBeNull();
    });
});

describe("LoginPage", () => {
    const user = {
        id: 1,
        username: "demo-admin",
        role: "admin",
        disabled: false,
        created_at: "",
        updated_at: "",
        last_login_at: null,
        password_changed_at: null,
    };

    it("shows a generic error on wrong credentials and keeps the user on the page", async () => {
        server.use(
            http.get("*/api/v1/auth/me", () =>
                HttpResponse.json({ error: { code: "unauthenticated", message: "x" } }, { status: 401 }),
            ),
            http.post("*/api/v1/auth/login", () =>
                HttpResponse.json(
                    { error: { code: "invalid_credentials", message: "Invalid" } },
                    { status: 401 },
                ),
            ),
        );
        renderRoute(<LoginPage />, { path: "/login", route: "/login" });
        await userEvent.click(await screen.findByRole("button", { name: "Sign in" }));
        expect(await screen.findByText("Enter your username")).toBeInTheDocument();
        await userEvent.type(screen.getByLabelText("Username"), "demo-admin");
        await userEvent.type(screen.getByLabelText("Password", { selector: "input" }), "wrong-password");
        await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
        expect(await screen.findByRole("alert")).toHaveTextContent("Wrong username or password.");
        expect(screen.getByLabelText("Password", { selector: "input" })).toHaveValue("");
    });

    it("shows the rate-limit countdown and disables the button", async () => {
        server.use(
            http.get("*/api/v1/auth/me", () =>
                HttpResponse.json({ error: { code: "unauthenticated", message: "x" } }, { status: 401 }),
            ),
            http.post("*/api/v1/auth/login", () =>
                HttpResponse.json(
                    { error: { code: "rate_limited", message: "Too many" } },
                    { status: 429, headers: { "Retry-After": "120" } },
                ),
            ),
        );
        renderRoute(<LoginPage />, { path: "/login", route: "/login" });
        await userEvent.type(await screen.findByLabelText("Username"), "demo-admin");
        await userEvent.type(screen.getByLabelText("Password", { selector: "input" }), "whatever-123");
        await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
        expect(await screen.findByRole("alert")).toHaveTextContent("Try again in 2 minutes");
        expect(screen.getByRole("button", { name: "Sign in" })).toBeDisabled();
    });

    it("does not call /auth/me without a session cookie", async () => {
        let calls = 0;
        server.use(
            http.get("*/api/v1/auth/me", () => {
                calls += 1;
                return HttpResponse.json({ user, session: {} });
            }),
        );
        renderRoute(<LoginPage />, { path: "/login", route: "/login" });
        expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
        expect(calls).toBe(0);
    });

    it("redirects to ?next after a successful sign-in", async () => {
        let body: unknown;
        server.use(
            http.get("*/api/v1/auth/me", () =>
                HttpResponse.json({ error: { code: "unauthenticated", message: "x" } }, { status: 401 }),
            ),
            http.post("*/api/v1/auth/login", async ({ request }) => {
                body = await request.json();
                return HttpResponse.json({ user, session: {}, csrf_token: "t" });
            }),
        );
        const { router } = renderRoute(<LoginPage />, {
            path: "/login",
            route: "/login?next=%2Flogs%2Fdns%3Fdomain%3Da",
        });
        await userEvent.type(await screen.findByLabelText("Username"), "demo-admin");
        await userEvent.type(
            screen.getByLabelText("Password", { selector: "input" }),
            "correct-horse-battery",
        );
        await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
        await waitFor(() => expect(router.state.location.pathname).toBe("/logs/dns"));
        expect(router.state.location.search).toBe("?domain=a");
        expect(body).toEqual({ username: "demo-admin", password: "correct-horse-battery" });
    });
});
