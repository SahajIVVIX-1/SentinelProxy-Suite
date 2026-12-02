import { AlertTriangle, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useIsAdmin } from "@/queries/auth";
import { useEngineStatus, useHostTrialConfirm } from "@/queries/monitor";

const PART_LABEL: Record<string, string> = {
    dns: "system DNS",
    proxy: "system proxy",
    killSwitch: "kill switch",
};

export function partsLabel(parts: readonly string[]): string {
    const names = parts.map((p) => PART_LABEL[p] ?? p);
    return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : (names[0] ?? "");
}

function useSecondsLeft(deadline: string | null): number | null {
    const [now, setNow] = useState(() => Date.now());
    useEffect(() => {
        if (!deadline) return;
        const t = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(t);
    }, [deadline]);
    if (!deadline) return null;
    return Math.max(0, Math.ceil((Date.parse(deadline) - now) / 1000));
}

const mmss = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

/**
 * Trial mode: the engine changed this computer's settings and undoes the change at the deadline unless
 * someone confirms that the internet still works ("Keep these changes").
 */
export function HostTrialBanner() {
    const engine = useEngineStatus();
    const trial = engine.data?.host_trial ?? null;
    const isAdmin = useIsAdmin();
    const confirm = useHostTrialConfirm();
    const left = useSecondsLeft(trial?.deadline ?? null);
    if (!trial) return null;
    const what = partsLabel(trial.parts);
    const waiting = trial.confirm_requested || confirm.isSuccess;
    return (
        <div
            role="alert"
            className="flex flex-col gap-3 rounded-lg border border-amber-500/50 bg-amber-500/10 p-4 sm:flex-row sm:items-center"
        >
            <AlertTriangle className="size-5 shrink-0 text-amber-600" aria-hidden />
            <div className="flex-1 space-y-1 text-sm">
                <p className="font-medium">
                    SentinelProxy changed this computer's {what}. Keep these changes?
                </p>
                <p className="text-muted-foreground">
                    {waiting
                        ? "Confirmed. The engine keeps the changes with its next heartbeat."
                        : left !== null && left > 0
                          ? `If the internet still works, keep them. Otherwise they are undone automatically in ${mmss(left)}.`
                          : "Time is up: the engine is undoing the changes."}
                </p>
            </div>
            {isAdmin ? (
                <Button
                    onClick={() =>
                        confirm.mutate(trial.id, {
                            onSuccess: () => toast.success(`Keeping the ${what} changes`),
                        })
                    }
                    disabled={waiting || confirm.isPending || left === 0}
                >
                    <ShieldCheck aria-hidden />
                    Keep these changes
                </Button>
            ) : (
                <p className="text-xs text-muted-foreground">An admin can keep them.</p>
            )}
        </div>
    );
}
