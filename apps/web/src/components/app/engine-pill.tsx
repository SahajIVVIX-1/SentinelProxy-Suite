import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { formatDuration, formatRelative } from "@/lib/format";
import { ENGINE_HEALTH_LABEL, engineHealth, type EngineHealth } from "@/lib/status";
import { cn } from "@/lib/utils";
import { useIsAdmin } from "@/queries/auth";
import { useEngineStatus } from "@/queries/monitor";

const PILL: Record<EngineHealth, string> = {
    online: "text-online border-online/35 bg-online/10",
    offline: "text-offline border-offline/35 bg-offline/10",
    drift: "text-drift border-drift/35 bg-drift/10",
    unknown: "text-muted-foreground border-border bg-muted",
};
const DOT: Record<EngineHealth, string> = {
    online: "bg-online",
    offline: "bg-offline",
    drift: "bg-drift",
    unknown: "bg-muted-foreground",
};
const SHORT: Record<EngineHealth, string> = {
    online: "Online",
    offline: "Offline",
    drift: "Drift",
    unknown: "…",
};

/** Topbar engine status: live via the engine.status channel, details in a popover. */
export function EnginePill() {
    const { data, isError } = useEngineStatus();
    const isAdmin = useIsAdmin();
    const health: EngineHealth = isError ? "unknown" : engineHealth(data);
    return (
        <Popover>
            <PopoverTrigger asChild>
                <button
                    type="button"
                    data-testid="engine-pill"
                    data-health={health}
                    aria-label={`${ENGINE_HEALTH_LABEL[health]}. Show details`}
                    className={cn(
                        "inline-flex h-8 items-center gap-2 rounded-full border px-3 text-xs font-semibold outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                        PILL[health],
                    )}
                >
                    <span className="relative flex size-2">
                        {health === "online" ? (
                            <span
                                className={cn(
                                    "absolute inline-flex size-full animate-ping rounded-full opacity-60",
                                    DOT[health],
                                )}
                            />
                        ) : null}
                        <span className={cn("relative inline-flex size-2 rounded-full", DOT[health])} />
                    </span>
                    <span className="hidden sm:inline">Engine</span> {SHORT[health]}
                </button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
                <p className="text-sm font-semibold">{ENGINE_HEALTH_LABEL[health]}</p>
                {data ? (
                    <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
                        <dt className="text-muted-foreground">Last heartbeat</dt>
                        <dd>{formatRelative(data.last_heartbeat_at)}</dd>
                        <dt className="text-muted-foreground">Version</dt>
                        <dd className="font-mono">{data.engine_version ?? "—"}</dd>
                        <dt className="text-muted-foreground">Uptime</dt>
                        <dd>{formatDuration(data.uptime_seconds)}</dd>
                        <dt className="text-muted-foreground">Config</dt>
                        <dd className="font-mono">
                            v{data.applied_config_version ?? "—"} / v{data.desired.config_version}
                        </dd>
                    </dl>
                ) : null}
                {data && data.drift.length > 0 ? (
                    <ul className="mt-3 space-y-1.5 border-t pt-3 text-xs">
                        {data.drift.map((item) => (
                            <li key={item.field} className="flex gap-2">
                                <span
                                    className="mt-1.5 size-1.5 shrink-0 rounded-full bg-drift"
                                    aria-hidden
                                />
                                <span>{item.message}</span>
                            </li>
                        ))}
                    </ul>
                ) : null}
                {isAdmin ? (
                    <Button asChild variant="outline" size="sm" className="mt-4 w-full">
                        <Link to="/system">Open System</Link>
                    </Button>
                ) : null}
            </PopoverContent>
        </Popover>
    );
}
