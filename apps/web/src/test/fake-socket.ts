/** Minimal controllable WebSocket for LiveSocket / useLiveChannel tests. */
export class FakeSocket {
    static instances: FakeSocket[] = [];
    readyState = 0;
    sent: unknown[] = [];
    closedWith: number | null = null;
    onopen: (() => void) | null = null;
    onmessage: ((event: { data: unknown }) => void) | null = null;
    onclose: ((event: { code: number }) => void) | null = null;

    constructor(public url: string) {
        FakeSocket.instances.push(this);
    }

    send(data: string) {
        this.sent.push(JSON.parse(data));
    }

    close(code = 1000) {
        this.closedWith = code;
        this.readyState = 3;
    }

    // ---- server side
    open() {
        this.readyState = 1;
        this.onopen?.();
    }

    batch(events: { channel: string; data: unknown }[], dropped = 0) {
        this.onmessage?.({
            data: JSON.stringify({
                type: "batch",
                events: events.map((e) => ({ ts: "2026-12-01T00:00:00Z", ...e })),
                dropped,
            }),
        });
    }

    serverClose(code: number) {
        this.readyState = 3;
        this.onclose?.({ code });
    }

    static latest(): FakeSocket {
        const s = FakeSocket.instances.at(-1);
        if (!s) throw new Error("no socket created");
        return s;
    }

    static reset() {
        FakeSocket.instances = [];
    }
}
