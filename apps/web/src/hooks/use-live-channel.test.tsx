import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { LiveSocket } from "@/lib/live-socket";
import { FakeSocket } from "@/test/fake-socket";
import { useLiveChannel } from "./use-live-channel";

function setup(capacity = 5) {
    const socket = new LiveSocket({
        url: "ws://test",
        createSocket: (url) => new FakeSocket(url) as unknown as WebSocket,
        setTimer: () => 0,
        clearTimer: () => {},
    });
    const hook = renderHook(() => useLiveChannel<{ n: number }>(["live.dns"], { socket, capacity }));
    const ws = FakeSocket.latest();
    act(() => ws.open());
    const send = (from: number, count: number, dropped = 0) =>
        act(() =>
            ws.batch(
                Array.from({ length: count }, (_, i) => ({ channel: "live.dns", data: { n: from + i } })),
                dropped,
            ),
        );
    return { hook, ws, send };
}

beforeEach(() => FakeSocket.reset());

describe("useLiveChannel", () => {
    it("shows newest first and reports connection state", () => {
        const { hook, send } = setup();
        expect(hook.result.current.state).toBe("open");
        send(1, 3);
        expect(hook.result.current.events.map((e) => e.data.n)).toEqual([3, 2, 1]);
        expect(hook.result.current.received).toBe(3);
    });

    it("bounds the buffer and counts evicted + server-dropped events", () => {
        const { hook, send } = setup(5);
        send(1, 4, 10);
        send(5, 4);
        expect(hook.result.current.events).toHaveLength(5);
        expect(hook.result.current.events[0]?.data.n).toBe(8);
        expect(hook.result.current.dropped).toBe(10 + 3);
    });

    it("freezes while paused and catches up on resume", () => {
        const { hook, send } = setup(10);
        send(1, 2);
        act(() => hook.result.current.pause());
        send(3, 3);
        expect(hook.result.current.paused).toBe(true);
        expect(hook.result.current.events.map((e) => e.data.n)).toEqual([2, 1]);
        expect(hook.result.current.pendingWhilePaused).toBe(3);
        act(() => hook.result.current.resume());
        expect(hook.result.current.events.map((e) => e.data.n)).toEqual([5, 4, 3, 2, 1]);
        expect(hook.result.current.pendingWhilePaused).toBe(0);
    });

    it("clears and unsubscribes on unmount", () => {
        const { hook, send, ws } = setup();
        send(1, 2);
        act(() => hook.result.current.clear());
        expect(hook.result.current.events).toEqual([]);
        expect(hook.result.current.received).toBe(0);
        hook.unmount();
        expect(ws.closedWith).toBe(1000);
    });
});
