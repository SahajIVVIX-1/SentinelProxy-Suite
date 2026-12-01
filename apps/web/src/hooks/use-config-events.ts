import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { toast } from "sonner";
import { keys, keysForConfigAction } from "@/lib/api/keys";
import { type LiveEvent, type LiveSocket, sharedLiveSocket } from "@/lib/live-socket";

interface ConfigEvent {
    event?: string;
    version?: number;
    actor?: string | null;
    action?: string | null;
    applies_to?: string;
}

interface JobEvent {
    id?: string;
    status?: string;
    type?: string;
    source_id?: number | null;
    progress?: number;
    counts?: Record<string, number>;
    error?: string | null;
}

/** "config.dns.upstream.update" → "DNS upstreams" (for the toast). */
export function describeConfigAction(action: string | null | undefined): string {
    const parts = (action ?? "").split(".");
    const domain = parts[1] ?? "";
    const labels: Record<string, string> = {
        dns: parts[2] === "upstream" ? "DNS upstreams" : "DNS settings",
        proxy: "proxy settings",
        system: "system settings",
        safesearch: "SafeSearch",
        policy: parts[2] === "assignment" ? "device assignments" : "policy profiles",
        blocklist: parts[2] === "source" ? "blocklist sources" : "blocklist entries",
        adaptive: parts[2] === "update" ? "adaptive settings" : "adaptive suggestions",
    };
    return labels[domain] ?? "settings";
}

/**
 * App-wide live sync (mounted once in the shell):
 * - `config`: refetch the affected queries; if someone else made the change, a subtle toast.
 * - `jobs`: refresh job lists/progress and blocklist data when a job finishes.
 * - `adaptive`: refresh suggestions and the pending count.
 */
export function useConfigEvents(me: string | undefined, socket: LiveSocket = sharedLiveSocket()): void {
    const queryClient = useQueryClient();
    const meRef = useRef(me);
    useEffect(() => {
        meRef.current = me;
    }, [me]);

    const signedIn = me !== undefined;
    useEffect(() => {
        if (!signedIn) return; // no session yet: the WebSocket would be refused (403)
        const invalidate = (prefix: readonly unknown[]) =>
            queryClient.invalidateQueries({ queryKey: prefix });
        return socket.subscribe({
            channels: ["config", "jobs", "adaptive"],
            onEvents: (events: LiveEvent[]) => {
                let toastShown = false;
                for (const { channel, data } of events) {
                    if (channel === "config") {
                        const event = data as ConfigEvent;
                        if (event.event === "blocklist_changed") {
                            void invalidate(keys.blocklists.all);
                            continue;
                        }
                        for (const prefix of keysForConfigAction(event.action)) void invalidate(prefix);
                        void invalidate(keys.system.version());
                        void invalidate(keys.engine.all);
                        if (!toastShown && event.actor !== meRef.current) {
                            toastShown = true;
                            const who = event.actor ? `by ${event.actor}` : "by the system";
                            toast.info(`${describeConfigAction(event.action)} updated ${who}`, {
                                id: `config-${event.version ?? ""}`,
                                duration: 4000,
                            });
                        }
                    } else if (channel === "jobs") {
                        const job = data as JobEvent;
                        void invalidate(keys.jobs.all);
                        if (job.status === "succeeded" || job.status === "failed")
                            void invalidate(keys.blocklists.all);
                    } else if (channel === "adaptive") {
                        void invalidate(keys.adaptive.all);
                    }
                }
            },
        });
    }, [queryClient, socket, signedIn]);
}
