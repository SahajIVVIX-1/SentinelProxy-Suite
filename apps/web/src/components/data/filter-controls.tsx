import { X } from "lucide-react";
import { useEffect, useState } from "react";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SINCE_OPTIONS } from "@/lib/log-query";
import { cn } from "@/lib/utils";

/** Text filter that commits to the URL 350 ms after typing stops (or on Enter). */
export function TextFilter({
    value,
    onCommit,
    label,
    placeholder,
    mono,
    className,
}: {
    value: string | undefined;
    onCommit: (value: string) => void;
    label: string;
    placeholder?: string;
    mono?: boolean;
    className?: string;
}) {
    const current = value ?? "";
    const [draft, setDraft] = useState(current);
    // Follow external changes (Back button, "Reset"): adjust state during render, not in an effect.
    const [seen, setSeen] = useState(current);
    if (seen !== current) {
        setSeen(current);
        setDraft(current);
    }

    useEffect(() => {
        if (draft.trim() === current) return;
        const timer = setTimeout(() => onCommit(draft.trim()), 350);
        return () => clearTimeout(timer);
    }, [draft, current, onCommit]);

    return (
        <div className={cn("relative", className)}>
            <Input
                aria-label={label}
                placeholder={placeholder ?? label}
                value={draft}
                spellCheck={false}
                onChange={(event) => setDraft(event.target.value)}
                onKeyDown={(event) => {
                    if (event.key === "Enter") onCommit(draft.trim());
                }}
                className={cn("h-8 pr-7 text-xs", mono && "font-mono")}
            />
            {draft ? (
                <button
                    type="button"
                    aria-label={`Clear ${label}`}
                    className="absolute inset-y-0 right-0 flex w-7 items-center justify-center text-muted-foreground hover:text-foreground"
                    onClick={() => {
                        setDraft("");
                        onCommit("");
                    }}
                >
                    <X className="size-3.5" aria-hidden />
                </button>
            ) : null}
        </div>
    );
}

export function SelectFilter({
    value,
    onChange,
    label,
    options,
    allLabel,
    className,
}: {
    value: string | undefined;
    onChange: (value: string) => void;
    label: string;
    options: { value: string; label: string }[];
    allLabel: string;
    className?: string;
}) {
    return (
        <Select value={value ?? "__all"} onValueChange={(v) => onChange(v === "__all" ? "" : v)}>
            <SelectTrigger size="sm" aria-label={label} className={cn("w-36 text-xs", className)}>
                <SelectValue />
            </SelectTrigger>
            <SelectContent>
                <SelectItem value="__all">{allLabel}</SelectItem>
                {options.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                        {o.label}
                    </SelectItem>
                ))}
            </SelectContent>
        </Select>
    );
}

export function SinceFilter({
    value,
    onChange,
}: {
    value: string | undefined;
    onChange: (value: string) => void;
}) {
    return (
        <SelectFilter
            label="Time window"
            value={value}
            onChange={onChange}
            allLabel="All time"
            options={SINCE_OPTIONS}
            className="w-40"
        />
    );
}
