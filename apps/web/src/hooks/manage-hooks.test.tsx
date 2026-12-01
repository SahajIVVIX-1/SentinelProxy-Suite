import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, renderHook, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { createMemoryRouter, Link, RouterProvider } from "react-router";
import { toast } from "sonner";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { UnsavedChangesDialog } from "@/components/data/form";
import { keys } from "@/lib/api/keys";
import { LiveSocket } from "@/lib/live-socket";
import { FakeSocket } from "@/test/fake-socket";
import { describeConfigAction, useConfigEvents } from "./use-config-events";
import { useUnsavedGuard } from "./use-unsaved-guard";

beforeEach(() => FakeSocket.reset());

describe("useConfigEvents", () => {
    function setup(me = "alice") {
        const socket = new LiveSocket({
            url: "ws://t",
            createSocket: (u) => new FakeSocket(u) as unknown as WebSocket,
            setTimer: () => 0,
            clearTimer: () => {},
        });
        const client = new QueryClient();
        const invalidate = vi.spyOn(client, "invalidateQueries");
        const wrapper = ({ children }: { children: ReactNode }) => (
            <QueryClientProvider client={client}>{children}</QueryClientProvider>
        );
        renderHook(() => useConfigEvents(me, socket), { wrapper });
        const ws = FakeSocket.latest();
        act(() => ws.open());
        const invalidated = () =>
            invalidate.mock.calls.map((c) => (c[0] as { queryKey: readonly unknown[] }).queryKey[0]);
        return { ws, invalidated, invalidate };
    }

    it("subscribes to config, jobs and adaptive", () => {
        const { ws } = setup();
        expect(ws.sent).toEqual([{ action: "subscribe", channels: ["adaptive", "config", "jobs"] }]);
    });

    it("invalidates affected queries and toasts changes made by someone else", () => {
        const info = vi.spyOn(toast, "info").mockImplementation(() => 1);
        const { ws, invalidated } = setup("alice");
        act(() =>
            ws.batch([
                {
                    channel: "config",
                    data: {
                        event: "config_changed",
                        version: 7,
                        actor: "bob",
                        action: "config.dns.upstream.update",
                    },
                },
            ]),
        );
        expect(invalidated()).toEqual(expect.arrayContaining(["dns", "system", "engine"]));
        expect(info).toHaveBeenCalledWith(
            "DNS upstreams updated by bob",
            expect.objectContaining({ id: "config-7" }),
        );
        info.mockClear();
        act(() =>
            ws.batch([
                {
                    channel: "config",
                    data: {
                        event: "config_changed",
                        version: 8,
                        actor: "alice",
                        action: "config.proxy.update",
                    },
                },
            ]),
        );
        expect(info).not.toHaveBeenCalled(); // my own change
        act(() =>
            ws.batch([
                {
                    channel: "config",
                    data: { event: "config_changed", version: 9, actor: null, action: null },
                },
            ]),
        );
        expect(info).toHaveBeenCalledWith("settings updated by the system", expect.anything());
    });

    it("refreshes jobs, blocklists and adaptive data", () => {
        const { ws, invalidate } = setup();
        act(() =>
            ws.batch([
                { channel: "config", data: { event: "blocklist_changed", applies_to: "dns", version: 3 } },
                { channel: "jobs", data: { job_id: "j", status: "running" } },
                { channel: "jobs", data: { job_id: "j", status: "succeeded" } },
                { channel: "adaptive", data: { new_suggestions: ["a.example"], count: 1 } },
            ]),
        );
        const calledWith = invalidate.mock.calls.map((c) =>
            JSON.stringify((c[0] as { queryKey: unknown }).queryKey),
        );
        for (const key of [keys.blocklists.all, keys.jobs.all, keys.adaptive.all])
            expect(calledWith).toContain(JSON.stringify(key));
    });

    it("describes actions for humans", () => {
        expect(describeConfigAction("config.dns.update")).toBe("DNS settings");
        expect(describeConfigAction("config.policy.assignment.create")).toBe("device assignments");
        expect(describeConfigAction("config.blocklist.source.update")).toBe("blocklist sources");
        expect(describeConfigAction("config.adaptive.update")).toBe("adaptive settings");
        expect(describeConfigAction("config.adaptive.accept")).toBe("adaptive suggestions");
        expect(describeConfigAction("config.unknown.x")).toBe("settings");
    });
});

describe("useUnsavedGuard", () => {
    function Editor({ dirty }: { dirty: boolean }) {
        const blocker = useUnsavedGuard(dirty);
        return (
            <>
                <Link to="/elsewhere">Leave</Link>
                <UnsavedChangesDialog blocker={blocker} />
            </>
        );
    }

    function mount(dirty: boolean) {
        const router = createMemoryRouter(
            [
                { path: "/", element: <Editor dirty={dirty} /> },
                { path: "/elsewhere", element: <p>Elsewhere</p> },
            ],
            { initialEntries: ["/"] },
        );
        render(<RouterProvider router={router} />);
        return router;
    }

    it("asks before leaving a dirty form; Keep editing stays, Discard leaves", async () => {
        const router = mount(true);
        await userEvent.click(screen.getByRole("link", { name: "Leave" }));
        expect(await screen.findByRole("dialog", { name: "Discard unsaved changes?" })).toBeInTheDocument();
        await userEvent.click(screen.getByRole("button", { name: "Keep editing" }));
        expect(router.state.location.pathname).toBe("/");
        await userEvent.click(screen.getByRole("link", { name: "Leave" }));
        await userEvent.click(await screen.findByRole("button", { name: "Discard changes" }));
        expect(await screen.findByText("Elsewhere")).toBeInTheDocument();
    });

    it("lets clean forms navigate freely and registers beforeunload only when dirty", async () => {
        const add = vi.spyOn(window, "addEventListener");
        const router = mount(false);
        expect(add.mock.calls.some(([type]) => type === "beforeunload")).toBe(false);
        await userEvent.click(screen.getByRole("link", { name: "Leave" }));
        expect(router.state.location.pathname).toBe("/elsewhere");
        add.mockRestore();
        const add2 = vi.spyOn(window, "addEventListener");
        mount(true);
        const handler = add2.mock.calls.find(([type]) => type === "beforeunload")?.[1] as (e: Event) => void;
        const event = new Event("beforeunload", { cancelable: true });
        handler(event);
        expect(event.defaultPrevented).toBe(true);
        add2.mockRestore();
    });
});
