import { CheckCircle2, CircleAlert, ListChecks, Loader2 } from "lucide-react";
import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Progress } from "@/components/ui/progress";
import { formatNumber, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { type Job, useJobs, useSources } from "@/queries/manage";

export function isActive(job: Pick<Job, "status">): boolean {
    return job.status === "queued" || job.status === "running";
}

export function jobLabel(job: Job, sourceName?: string): string {
    const kind = job.type.includes("import") ? "Import" : job.type.includes("sync") ? "Sync" : job.type;
    return sourceName ? `${kind} · ${sourceName}` : kind;
}

/** Topbar: running/recent blocklist jobs with progress (polls while something runs). */
export function JobsIndicator() {
    const jobs = useJobs();
    const sources = useSources();
    const items = jobs.data?.items ?? [];
    const running = items.filter(isActive);
    const names = new Map((sources.data ?? []).map((s) => [s.id, s.name]));
    const recent = items.slice(0, 6);

    return (
        <Popover>
            <PopoverTrigger asChild>
                <Button
                    variant="ghost"
                    size="icon"
                    className="relative"
                    aria-label={
                        running.length
                            ? `${running.length} job${running.length === 1 ? "" : "s"} running`
                            : "Background jobs"
                    }
                    data-testid="jobs-indicator"
                >
                    {running.length ? (
                        <Loader2 className="animate-spin text-primary" aria-hidden />
                    ) : (
                        <ListChecks aria-hidden />
                    )}
                    {running.length ? (
                        <span className="absolute -top-0.5 -right-0.5 flex size-4 items-center justify-center rounded-full bg-primary text-[0.625rem] font-bold text-primary-foreground">
                            {running.length}
                        </span>
                    ) : null}
                </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 p-0">
                <div className="border-b px-4 py-3">
                    <p className="text-sm font-semibold">Background jobs</p>
                    <p className="text-xs text-muted-foreground">Blocklist imports and syncs</p>
                </div>
                {recent.length === 0 ? (
                    <p className="px-4 py-6 text-center text-sm text-muted-foreground">No jobs yet.</p>
                ) : (
                    <ul className="max-h-80 divide-y overflow-y-auto">
                        {recent.map((job) => (
                            <li key={job.id} className="space-y-1.5 px-4 py-3">
                                <div className="flex items-center gap-2 text-sm">
                                    {isActive(job) ? (
                                        <Loader2 className="size-4 animate-spin text-primary" aria-hidden />
                                    ) : job.status === "succeeded" ? (
                                        <CheckCircle2 className="size-4 text-allowed" aria-hidden />
                                    ) : (
                                        <CircleAlert className="size-4 text-blocked" aria-hidden />
                                    )}
                                    <span className="min-w-0 flex-1 truncate font-medium">
                                        {jobLabel(job, job.source_id ? names.get(job.source_id) : undefined)}
                                    </span>
                                    <span className="text-xs text-muted-foreground">
                                        {formatRelative(job.created_at)}
                                    </span>
                                </div>
                                {isActive(job) ? (
                                    <Progress
                                        value={Math.round((job.progress ?? 0) * 100)}
                                        aria-label="Progress"
                                    />
                                ) : null}
                                <p
                                    className={cn(
                                        "text-xs",
                                        job.status === "failed" ? "text-blocked" : "text-muted-foreground",
                                    )}
                                >
                                    {job.status === "failed"
                                        ? (job.error ?? "Failed")
                                        : job.status === "succeeded"
                                          ? `+${formatNumber(Number(job.counts.added ?? 0))} added · −${formatNumber(Number(job.counts.removed ?? 0))} removed`
                                          : `${job.status}…`}
                                </p>
                            </li>
                        ))}
                    </ul>
                )}
                <div className="border-t px-4 py-2">
                    <Link to="/blocklists" className="text-xs font-medium text-primary hover:underline">
                        Open Blocklists
                    </Link>
                </div>
            </PopoverContent>
        </Popover>
    );
}
