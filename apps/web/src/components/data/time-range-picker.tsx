import { useId } from "react";
import { TIME_RANGES, type TimeRange } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const LABELS: Record<TimeRange, string> = {
    "1h": "1 hour",
    "24h": "24 hours",
    "7d": "7 days",
    "30d": "30 days",
};

export function isTimeRange(value: string | null | undefined): value is TimeRange {
    return !!value && (TIME_RANGES as readonly string[]).includes(value);
}

/** Segmented control built on native radio inputs (arrow keys, form semantics for free). */
export function TimeRangePicker({
    value,
    onChange,
    className,
}: {
    value: TimeRange;
    onChange: (range: TimeRange) => void;
    className?: string;
}) {
    const name = useId();
    return (
        <fieldset className={cn("inline-flex rounded-md bg-muted p-0.5 text-sm", className)}>
            <legend className="sr-only">Time range</legend>
            {TIME_RANGES.map((range) => (
                <label key={range} className="relative">
                    <input
                        type="radio"
                        name={name}
                        value={range}
                        checked={range === value}
                        onChange={() => onChange(range)}
                        aria-label={LABELS[range]}
                        className="peer sr-only"
                    />
                    <span
                        aria-hidden
                        className={cn(
                            "block cursor-pointer rounded px-2.5 py-1 font-medium transition-colors",
                            "text-muted-foreground hover:text-foreground",
                            "peer-checked:bg-background peer-checked:text-foreground peer-checked:shadow-sm",
                            "peer-focus-visible:ring-2 peer-focus-visible:ring-ring/50",
                        )}
                    >
                        {range}
                    </span>
                </label>
            ))}
        </fieldset>
    );
}
