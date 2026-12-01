import { AlertTriangle, Inbox, RotateCw } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { errorMessage } from "@/lib/api/errors";
import { cn } from "@/lib/utils";

export function EmptyState({
    title,
    description,
    icon,
    action,
    className,
}: {
    title: string;
    description?: ReactNode;
    icon?: ReactNode;
    action?: ReactNode;
    className?: string;
}) {
    return (
        <div
            className={cn(
                "flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-6 py-10 text-center",
                className,
            )}
        >
            <div className="mb-1 text-muted-foreground [&_svg]:size-6">{icon ?? <Inbox aria-hidden />}</div>
            <p className="text-sm font-medium">{title}</p>
            {description ? <p className="max-w-sm text-sm text-muted-foreground">{description}</p> : null}
            {action ? <div className="mt-2">{action}</div> : null}
        </div>
    );
}

export function ErrorState({
    error,
    title = "Could not load this data",
    onRetry,
    className,
}: {
    error: unknown;
    title?: string;
    onRetry?: () => void;
    className?: string;
}) {
    return (
        <div
            role="alert"
            className={cn(
                "flex flex-col items-center justify-center gap-2 rounded-lg border border-error/30 bg-error/8 px-6 py-10 text-center",
                className,
            )}
        >
            <AlertTriangle className="size-6 text-error" aria-hidden />
            <p className="text-sm font-medium">{title}</p>
            <p className="max-w-md text-sm text-muted-foreground">{errorMessage(error)}</p>
            {onRetry ? (
                <Button variant="outline" size="sm" className="mt-2" onClick={onRetry}>
                    <RotateCw aria-hidden /> Try again
                </Button>
            ) : null}
        </div>
    );
}

/** Skeleton rows shaped like a table body. */
export function TableSkeleton({ rows = 8, columns = 5 }: { rows?: number; columns?: number }) {
    return (
        <div className="space-y-2 p-3" aria-busy="true" aria-label="Loading">
            {Array.from({ length: rows }, (_, r) => (
                <div key={r} className="flex gap-3">
                    {Array.from({ length: columns }, (__, c) => (
                        <Skeleton key={c} className={cn("h-5", c === 1 ? "flex-[2]" : "flex-1")} />
                    ))}
                </div>
            ))}
        </div>
    );
}
