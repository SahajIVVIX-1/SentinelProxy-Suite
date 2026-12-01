import type { ReactNode } from "react";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { JsonViewer } from "./json-viewer";

export interface DetailField {
    label: string;
    value: ReactNode;
}

/** Side panel with key fields and the raw event. */
export function DetailSheet({
    open,
    onOpenChange,
    title,
    description,
    fields,
    raw,
}: {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    title: ReactNode;
    description?: ReactNode;
    fields: DetailField[];
    raw: unknown;
}) {
    return (
        <Sheet open={open} onOpenChange={onOpenChange}>
            <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-lg">
                <SheetHeader className="border-b">
                    <SheetTitle className="font-mono text-base break-all">{title}</SheetTitle>
                    {description ? (
                        <SheetDescription>{description}</SheetDescription>
                    ) : (
                        <SheetDescription className="sr-only">Event details</SheetDescription>
                    )}
                </SheetHeader>
                <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-2.5 p-4 text-sm">
                    {fields.map((f) => (
                        <div key={f.label} className="contents">
                            <dt className="text-muted-foreground">{f.label}</dt>
                            <dd className="min-w-0 break-words">{f.value ?? "—"}</dd>
                        </div>
                    ))}
                </dl>
                <div className="px-4 pb-6">
                    <p className="mb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
                        Raw event
                    </p>
                    <JsonViewer value={raw} />
                </div>
            </SheetContent>
        </Sheet>
    );
}
