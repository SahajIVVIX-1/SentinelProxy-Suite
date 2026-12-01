import { beforeEach, describe, expect, it, vi } from "vitest";
import { FakeSocket } from "@/test/fake-socket";
import {
    backoffDelay,
    defaultLiveUrl,
    LiveSocket,
    sharedLiveSocket,
    setSharedLiveSocket,
} from "./live-socket";

function make() {
    const timers: { fn: () => void; ms: number }[] = [];
    const socket = new LiveSocket({
        url: "ws://test/api/v1/ws",
        createSocket: (url) => new FakeSocket(url) as unknown as WebSocket,
        random: () => 0.5,
        setTimer: (fn, ms) => {
            timers.push({ fn, ms });
            return timers.length;
        },
        clearTimer: () => {},
    });
    return { socket, timers };
}

beforeEach(() => FakeSocket.reset());

describe("helpers", () => {
    it("builds ws/wss URLs from the page location", () => {
        expect(defaultLiveUrl({ protocol: "http:", host: "127.0.0.1:5173" })).toBe(
            "ws://127.0.0.1:5173/api/v1/ws",
        );
        expect(defaultLiveUrl({ protocol: "https:", host: "sentinel.local" })).toBe(
            "wss://sentinel.local/api/v1/ws",
        );
    });

    it("backs off exponentially with a cap", () => {
        const delays = [0, 1, 2, 3, 10].map((a) => backoffDelay(a, 1000, 30_000, () => 1));
        expect(delays).toEqual([1000, 2000, 4000, 8000, 30_000]);
        expect(backoffDelay(0, 1000, 30_000, () => 0)).toBe(500);
    });

    it("shares one socket app-wide", () => {
        setSharedLiveSocket(null);
        expect(sharedLiveSocket()).toBe(sharedLiveSocket());
    });
});

describe("LiveSocket", () => {
    it("connects on first listener, subscribes, and routes events by channel", () => {
        const { socket } = make();
        const states: string[] = [];
        socket.onState((s) => states.push(s));
        const dns = vi.fn();
        const status = vi.fn();
        socket.subscribe({ channels: ["live.dns"], onEvents: dns });
        socket.subscribe({ channels: ["engine.status"], onEvents: status });
        const ws = FakeSocket.latest();
        expect(FakeSocket.instances).toHaveLength(1);
        ws.open();
        expect(ws.sent).toEqual([{ action: "subscribe", channels: ["engine.status", "live.dns"] }]);
        ws.batch([{ channel: "live.dns", data: { qname: "a.example" } }], 3);
        expect(dns).toHaveBeenCalledWith([expect.objectContaining({ data: { qname: "a.example" } })], 3);
        expect(status).not.toHaveBeenCalled();
        expect(states).toEqual(["connecting", "open"]);
    });

    it("ignores junk messages", () => {
        const { socket } = make();
        const fn = vi.fn();
        socket.subscribe({ channels: ["live.dns"], onEvents: fn });
        const ws = FakeSocket.latest();
        ws.open();
        ws.onmessage?.({ data: "not json" });
        ws.onmessage?.({ data: JSON.stringify({ type: "subscribed", channels: [] }) });
        ws.onmessage?.({ data: 42 });
        expect(fn).not.toHaveBeenCalled();
    });

    it("unsubscribes channels no listener needs, and closes with the last listener", () => {
        const { socket } = make();
        const offDns = socket.subscribe({ channels: ["live.dns"], onEvents: () => {} });
        const offProxy = socket.subscribe({ channels: ["live.proxy"], onEvents: () => {} });
        const ws = FakeSocket.latest();
        ws.open();
        offDns();
        expect(ws.sent.at(-1)).toEqual({ action: "unsubscribe", channels: ["live.dns"] });
        offProxy();
        expect(ws.closedWith).toBe(1000);
        expect(socket.state).toBe("idle");
    });

    it("reconnects with backoff and re-subscribes", () => {
        const { socket, timers } = make();
        socket.subscribe({ channels: ["live.dns"], onEvents: () => {} });
        FakeSocket.latest().open();
        FakeSocket.latest().serverClose(1006);
        expect(socket.state).toBe("reconnecting");
        expect(timers[0]?.ms).toBe(750); // attempt 0, equal jitter at random 0.5
        timers[0]?.fn();
        const second = FakeSocket.latest();
        expect(FakeSocket.instances).toHaveLength(2);
        second.serverClose(1006);
        expect(timers[1]?.ms).toBe(1500);
        timers[1]?.fn();
        const third = FakeSocket.latest();
        third.open();
        expect(third.sent).toEqual([{ action: "subscribe", channels: ["live.dns"] }]);
        expect(socket.state).toBe("open");
    });

    it("stops on auth failures and recovers on reconnect()", () => {
        const { socket, timers } = make();
        socket.subscribe({ channels: ["live.dns"], onEvents: () => {} });
        FakeSocket.latest().serverClose(1008);
        expect(socket.state).toBe("unauthorized");
        expect(timers).toHaveLength(0);
        socket.reconnect();
        expect(FakeSocket.instances).toHaveLength(2);
        FakeSocket.latest().serverClose(4401);
        expect(socket.state).toBe("unauthorized");
    });

    it("goes idle when closed after the last listener left", () => {
        const { socket } = make();
        const off = socket.subscribe({ channels: ["jobs"], onEvents: () => {} });
        const ws = FakeSocket.latest();
        off();
        ws.serverClose(1006);
        expect(socket.state).toBe("idle");
    });
});
