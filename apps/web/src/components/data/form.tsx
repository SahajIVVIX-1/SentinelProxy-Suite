import { Eye, Info, Loader2, RotateCcw, Save } from "lucide-react";
import { type ReactNode, useId } from "react";
import type { Blocker } from "react-router";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

/** Label + control + description + error, wired with ids for a11y. `children` gets the ids. */
export function FormField({
    label,
    description,
    error,
    children,
    className,
    optional,
}: {
    label: ReactNode;
    description?: ReactNode;
    error?: string;
    children: (ids: { id: string; describedBy: string | undefined; invalid: boolean }) => ReactNode;
    className?: string;
    optional?: boolean;
}) {
    const id = useId();
    const descId = `${id}-desc`;
    const errId = `${id}-err`;
    const describedBy =
        [description ? descId : null, error ? errId : null].filter(Boolean).join(" ") || undefined;
    return (
        <div className={cn("grid min-w-0 grid-cols-1 gap-1.5", className)}>
            <Label htmlFor={id} className="text-sm">
                {label}
                {optional ? <span className="font-normal text-muted-foreground">(optional)</span> : null}
            </Label>
            {children({ id, describedBy, invalid: !!error })}
            {description ? (
                <p id={descId} className="text-xs text-muted-foreground">
                    {description}
                </p>
            ) : null}
            {error ? (
                <p id={errId} className="text-xs text-blocked" role="alert">
                    {error}
                </p>
            ) : null}
        </div>
    );
}

/** A labelled switch on a row, with an explanation underneath the label. */
export function SwitchRow({
    label,
    description,
    checked,
    onCheckedChange,
    disabled,
    warning,
}: {
    label: ReactNode;
    description?: ReactNode;
    checked: boolean;
    onCheckedChange: (checked: boolean) => void;
    disabled?: boolean;
    warning?: ReactNode;
}) {
    const id = useId();
    return (
        <div className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
            <div className="grid gap-0.5">
                <Label htmlFor={id} className="text-sm">
                    {label}
                </Label>
                {description ? (
                    <p id={`${id}-desc`} className="text-xs text-muted-foreground">
                        {description}
                    </p>
                ) : null}
                {warning ? <p className="text-xs font-medium text-warn">{warning}</p> : null}
            </div>
            <Switch
                id={id}
                checked={checked}
                onCheckedChange={onCheckedChange}
                disabled={disabled}
                aria-describedby={description ? `${id}-desc` : undefined}
                className="mt-0.5 shrink-0"
            />
        </div>
    );
}

export function SectionCard({
    title,
    description,
    actions,
    children,
    className,
    id,
}: {
    title: ReactNode;
    description?: ReactNode;
    actions?: ReactNode;
    children: ReactNode;
    className?: string;
    id?: string;
}) {
    return (
        <Card className={cn("gap-4", className)} id={id}>
            <CardHeader className="flex flex-wrap items-start justify-between gap-3">
                <div className="grid gap-1.5">
                    <CardTitle>{title}</CardTitle>
                    {description ? <CardDescription>{description}</CardDescription> : null}
                </div>
                {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
            </CardHeader>
            <CardContent>{children}</CardContent>
        </Card>
    );
}

/** Sticky footer shown while a form has unsaved changes. */
export function SaveBar({
    dirty,
    pending,
    onReset,
    error,
    saveLabel = "Save changes",
}: {
    dirty: boolean;
    pending?: boolean;
    onReset: () => void;
    error?: string;
    saveLabel?: string;
}) {
    if (!dirty && !error) return null;
    return (
        <section
            aria-label="Unsaved changes"
            className="sticky bottom-3 z-20 mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-popover/95 px-4 py-3 shadow-lg backdrop-blur"
        >
            <p
                className={cn("text-sm", error ? "text-blocked" : "text-muted-foreground")}
                role={error ? "alert" : undefined}
            >
                {error ?? "You have unsaved changes."}
            </p>
            <div className="flex gap-2">
                <Button type="button" variant="ghost" size="sm" onClick={onReset} disabled={pending}>
                    <RotateCcw aria-hidden /> Discard
                </Button>
                <Button type="submit" size="sm" disabled={pending || !dirty}>
                    {pending ? <Loader2 className="animate-spin" aria-hidden /> : <Save aria-hidden />}
                    {pending ? "Saving…" : saveLabel}
                </Button>
            </div>
        </section>
    );
}

/** Shown to viewers on management pages: everything is visible, nothing is editable. */
export function ReadOnlyBanner() {
    return (
        <div
            role="note"
            data-testid="read-only-banner"
            className="flex items-center gap-2 rounded-md border border-info/30 bg-info/10 px-3 py-2 text-sm text-info"
        >
            <Eye className="size-4 shrink-0" aria-hidden />
            <span>
                <span className="font-medium">Read-only — viewer.</span> Ask an admin to make changes.
            </span>
        </div>
    );
}

/** Asks before leaving a page with unsaved changes (pairs with useUnsavedGuard). */
export function UnsavedChangesDialog({ blocker }: { blocker: Blocker }) {
    const open = blocker.state === "blocked";
    return (
        <Dialog
            open={open}
            onOpenChange={(next) => {
                if (!next && blocker.state === "blocked") blocker.reset();
            }}
        >
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Discard unsaved changes?</DialogTitle>
                    <DialogDescription>
                        You changed settings on this page without saving them.
                    </DialogDescription>
                </DialogHeader>
                <DialogFooter>
                    <Button variant="outline" onClick={() => blocker.state === "blocked" && blocker.reset()}>
                        Keep editing
                    </Button>
                    <Button
                        variant="destructive"
                        onClick={() => blocker.state === "blocked" && blocker.proceed()}
                    >
                        Discard changes
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

/** Explains why something is unavailable: a real button (focusable, named) with a tooltip. */
export function InfoTip({ text, className }: { text: string; className?: string }) {
    return (
        <Tooltip>
            <TooltipTrigger asChild>
                <button
                    type="button"
                    aria-label={text}
                    className={cn(
                        "inline-flex size-6 items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none",
                        className,
                    )}
                >
                    <Info className="size-3.5" aria-hidden />
                </button>
            </TooltipTrigger>
            <TooltipContent className="max-w-64">{text}</TooltipContent>
        </Tooltip>
    );
}
