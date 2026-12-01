import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function PageHeader({
    title,
    description,
    actions,
    className,
}: {
    title: string;
    description?: ReactNode;
    actions?: ReactNode;
    className?: string;
}) {
    return (
        <header className={cn("flex flex-wrap items-end justify-between gap-x-6 gap-y-3", className)}>
            <div className="min-w-0">
                <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
                {description ? <p className="mt-1 text-sm text-muted-foreground">{description}</p> : null}
            </div>
            {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </header>
    );
}
