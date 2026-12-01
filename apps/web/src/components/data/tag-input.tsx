import { X } from "lucide-react";
import { type KeyboardEvent, useId, useState } from "react";
import { cn } from "@/lib/utils";

/**
 * Editable list of short values (TLDs, keywords, hosts, ports). Enter, comma or paste adds;
 * Backspace on an empty input removes the last tag. `validate` returns an error message or null.
 */
export function TagInput({
    value,
    onChange,
    label,
    placeholder,
    validate,
    normalize = (v) => v.trim().toLowerCase(),
    disabled,
    mono = true,
    describedBy,
    id,
    max = 500,
}: {
    value: string[];
    onChange: (next: string[]) => void;
    label: string;
    placeholder?: string;
    validate?: (value: string) => string | null;
    normalize?: (value: string) => string;
    disabled?: boolean;
    mono?: boolean;
    describedBy?: string;
    id?: string;
    max?: number;
}) {
    const [draft, setDraft] = useState("");
    const [error, setError] = useState<string | null>(null);
    const errId = useId();

    const add = (raw: string) => {
        const items = raw
            .split(/[\s,]+/)
            .map(normalize)
            .filter(Boolean);
        if (!items.length) return;
        const next = [...value];
        for (const item of items) {
            const problem = validate?.(item) ?? null;
            if (problem) {
                setError(`${item}: ${problem}`);
                return;
            }
            if (next.length >= max) {
                setError(`At most ${max} items`);
                return;
            }
            if (!next.includes(item)) next.push(item);
        }
        setError(null);
        setDraft("");
        onChange(next);
    };

    const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
        if (event.key === "Enter" || event.key === ",") {
            event.preventDefault();
            add(draft);
        } else if (event.key === "Backspace" && !draft && value.length) {
            onChange(value.slice(0, -1));
        }
    };

    return (
        <div>
            <div
                className={cn(
                    "flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border bg-transparent px-2 py-1.5 shadow-xs focus-within:border-ring focus-within:ring-[3px] focus-within:ring-ring/50 dark:bg-input/30",
                    disabled && "opacity-60",
                    error && "border-blocked",
                )}
            >
                <ul className="contents" aria-label={label}>
                    {value.map((tag) => (
                        <li
                            key={tag}
                            className={cn(
                                "inline-flex items-center gap-1 rounded bg-secondary px-1.5 py-0.5 text-xs text-secondary-foreground",
                                mono && "font-mono",
                            )}
                        >
                            {tag}
                            {disabled ? null : (
                                <button
                                    type="button"
                                    aria-label={`Remove ${tag}`}
                                    className="rounded text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
                                    onClick={() => onChange(value.filter((t) => t !== tag))}
                                >
                                    <X className="size-3" aria-hidden />
                                </button>
                            )}
                        </li>
                    ))}
                </ul>
                {disabled ? null : (
                    <input
                        id={id}
                        aria-label={`Add to ${label}`}
                        aria-describedby={
                            [describedBy, error ? errId : null].filter(Boolean).join(" ") || undefined
                        }
                        aria-invalid={!!error}
                        className={cn(
                            "min-w-24 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground",
                            mono && "font-mono",
                        )}
                        placeholder={value.length ? "" : placeholder}
                        value={draft}
                        onChange={(event) => {
                            setDraft(event.target.value);
                            setError(null);
                        }}
                        onKeyDown={onKeyDown}
                        onBlur={() => draft.trim() && add(draft)}
                        onPaste={(event) => {
                            const text = event.clipboardData.getData("text");
                            if (/[\s,]/.test(text)) {
                                event.preventDefault();
                                add(text);
                            }
                        }}
                    />
                )}
            </div>
            {error ? (
                <p id={errId} className="mt-1 text-xs text-blocked" role="alert">
                    {error}
                </p>
            ) : null}
        </div>
    );
}
