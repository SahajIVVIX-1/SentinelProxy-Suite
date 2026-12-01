import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { RingBuffer } from "@/lib/ring-buffer";
import {
    type ConnectionState,
    type LiveChannel,
    type LiveEvent,
    type LiveSocket,
    sharedLiveSocket,
} from "@/lib/live-socket";

export interface UseLiveChannelOptions {
    /** Max events kept (oldest are evicted). Default 2000. */
    capacity?: number;
    /** Socket to use (tests). Defaults to the app-wide shared socket. */
    socket?: LiveSocket;
}

export interface LiveChannelState<T> {
    /** Newest first. Frozen while paused. */
    events: LiveEvent<T>[];
    state: ConnectionState;
    paused: boolean;
    pause: () => void;
    resume: () => void;
    clear: () => void;
    /** Events the server sampled away + events evicted from the buffer. */
    dropped: number;
    /** Events received while paused (shown on resume). */
    pendingWhilePaused: number;
    /** Total events received since mount / clear. */
    received: number;
}

/**
 * Subscribe to one or more live channels. Events go into a bounded ring buffer; the component
 * re-renders at most once per server batch (500 ms). Pausing freezes what is shown while the
 * buffer keeps filling, so resuming shows the latest events immediately.
 */
export function useLiveChannel<T = Record<string, unknown>>(
    channels: readonly LiveChannel[],
    options: UseLiveChannelOptions = {},
): LiveChannelState<T> {
    const capacity = options.capacity ?? 2000;
    const socket = options.socket ?? sharedLiveSocket();
    const channelKey = [...channels].sort().join(",");

    const buffer = useRef(new RingBuffer<LiveEvent<T>>(capacity));
    const [snapshot, setSnapshot] = useState<LiveEvent<T>[]>([]);
    const [paused, setPaused] = useState(false);
    const pausedRef = useRef(false);
    const [counters, setCounters] = useState({ dropped: 0, pending: 0, received: 0 });

    useEffect(() => {
        if (buffer.current.capacity !== capacity) buffer.current = new RingBuffer<LiveEvent<T>>(capacity);
    }, [capacity]);

    useEffect(() => {
        const list = channelKey.split(",").filter(Boolean) as LiveChannel[];
        if (list.length === 0) return;
        return socket.subscribe({
            channels: list,
            onEvents: (events, serverDropped) => {
                const before = buffer.current.evicted;
                buffer.current.push(...(events as LiveEvent<T>[]));
                const evicted = buffer.current.evicted - before;
                setCounters((c) => ({
                    dropped: c.dropped + serverDropped + (pausedRef.current ? 0 : evicted),
                    pending: pausedRef.current ? Math.min(capacity, c.pending + events.length) : 0,
                    received: c.received + events.length,
                }));
                if (!pausedRef.current) setSnapshot(buffer.current.newestFirst());
            },
        });
    }, [socket, channelKey, capacity]);

    const state = useSyncExternalStore(
        useCallback((onChange) => socket.onState(onChange), [socket]),
        () => socket.state,
        () => "idle" as ConnectionState,
    );

    const pause = useCallback(() => {
        pausedRef.current = true;
        setPaused(true);
    }, []);
    const resume = useCallback(() => {
        pausedRef.current = false;
        setPaused(false);
        setCounters((c) => ({ ...c, pending: 0 }));
        setSnapshot(buffer.current.newestFirst());
    }, []);
    const clear = useCallback(() => {
        buffer.current.clear();
        setCounters({ dropped: 0, pending: 0, received: 0 });
        setSnapshot([]);
    }, []);

    return useMemo(
        () => ({
            events: snapshot,
            state,
            paused,
            pause,
            resume,
            clear,
            dropped: counters.dropped,
            pendingWhilePaused: counters.pending,
            received: counters.received,
        }),
        [snapshot, state, paused, pause, resume, clear, counters],
    );
}
