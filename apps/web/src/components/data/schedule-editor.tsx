import { Plus, Trash2 } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
    DAY_LABELS,
    DAYS,
    type Day,
    type Grid,
    gridToSchedule,
    paintRect,
    type Schedule,
    scheduleToGrid,
    SLOTS_PER_DAY,
    slotLabel,
    validateSchedule,
} from "@/lib/schedule";
import { cn } from "@/lib/utils";

/**
 * Weekly allowed-time editor.
 * - Grid: 7 days × 48 half-hour cells. Press and drag to paint a rectangle; starting on an allowed
 *   cell erases instead. Pointer events, so it works with mouse, pen and touch.
 * - List: the same schedule as editable time windows per day (keyboard and screen-reader friendly).
 * Both views edit one value; overlaps and bad times are reported under the list.
 */
export function ScheduleEditor({
    value,
    onChange,
    disabled,
}: {
    value: Schedule;
    onChange: (next: Schedule) => void;
    disabled?: boolean;
}) {
    // The 48-column grid does not fit a phone: start small screens in the list view.
    const [mode, setMode] = useState<"grid" | "list">(() =>
        typeof matchMedia === "function" && matchMedia("(max-width: 639px)").matches ? "list" : "grid",
    );
    const problems = useMemo(() => validateSchedule(value), [value]);
    return (
        <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm text-muted-foreground">
                    Allowed times. Outside them the profile's out-of-schedule action applies; an empty
                    schedule is always allowed.
                </p>
                <fieldset className="inline-flex rounded-md bg-muted p-0.5 text-sm">
                    <legend className="sr-only">Schedule view</legend>
                    {(["grid", "list"] as const).map((m) => (
                        <label key={m}>
                            <input
                                type="radio"
                                name="schedule-mode"
                                className="peer sr-only"
                                checked={mode === m}
                                onChange={() => setMode(m)}
                            />
                            <span className="block cursor-pointer rounded px-2.5 py-1 font-medium text-muted-foreground peer-checked:bg-background peer-checked:text-foreground peer-checked:shadow-sm peer-focus-visible:ring-2 peer-focus-visible:ring-ring/50">
                                {m === "grid" ? "Week grid" : "List"}
                            </span>
                        </label>
                    ))}
                </fieldset>
            </div>
            {mode === "grid" ? (
                <ScheduleGrid value={value} onChange={onChange} disabled={disabled} />
            ) : (
                <ScheduleList value={value} onChange={onChange} disabled={disabled} />
            )}
            {problems.length ? (
                <ul
                    role="alert"
                    className="space-y-1 rounded-md border border-blocked/30 bg-blocked/8 p-3 text-xs text-blocked"
                >
                    {problems.map((p) => (
                        <li key={`${p.day}-${p.index}-${p.message}`}>
                            {DAY_LABELS[p.day]}: {p.message}
                        </li>
                    ))}
                </ul>
            ) : null}
        </div>
    );
}

export function ScheduleGrid({
    value,
    onChange,
    disabled,
}: {
    value: Schedule;
    onChange: (next: Schedule) => void;
    disabled?: boolean;
}) {
    const grid = useMemo(() => scheduleToGrid(value), [value]);
    const drag = useRef<{ start: [number, number]; paint: boolean; base: Grid } | null>(null);
    const [preview, setPreview] = useState<Grid | null>(null);
    const shown = preview ?? grid;

    const cellFrom = (event: React.PointerEvent): [number, number] | null => {
        const el = (
            document.elementFromPoint(event.clientX, event.clientY) as HTMLElement | null
        )?.closest<HTMLElement>("[data-cell]");
        if (!el) return null;
        return [Number(el.dataset.day), Number(el.dataset.slot)];
    };

    const finish = () => {
        if (drag.current && preview) onChange(gridToSchedule(preview));
        drag.current = null;
        setPreview(null);
    };

    return (
        <div className="overflow-x-auto rounded-md border">
            <div
                className="min-w-[720px] touch-none select-none"
                onPointerUp={finish}
                onPointerLeave={() => drag.current && finish()}
                onPointerCancel={finish}
                data-testid="schedule-grid"
            >
                <div className="grid grid-cols-[3.5rem_repeat(24,minmax(0,1fr))] border-b bg-muted/40 text-[0.625rem] text-muted-foreground">
                    <span />
                    {Array.from({ length: 24 }, (_, h) => (
                        <span key={h} className="border-l py-1 pl-1" aria-hidden>
                            {String(h).padStart(2, "0")}
                        </span>
                    ))}
                </div>
                {DAYS.map((day, d) => (
                    <div key={day} className="grid grid-cols-[3.5rem_1fr] border-b last:border-b-0">
                        <span className="flex items-center px-2 text-xs font-medium" aria-hidden>
                            {DAY_LABELS[day].slice(0, 3)}
                        </span>
                        <div className="grid grid-cols-[repeat(48,minmax(0,1fr))]">
                            {Array.from({ length: SLOTS_PER_DAY }, (_, s) => {
                                const on = shown[d]![s];
                                return (
                                    <div
                                        key={s}
                                        data-cell
                                        data-day={d}
                                        data-slot={s}
                                        data-on={on ? "1" : "0"}
                                        title={`${DAY_LABELS[day]} ${slotLabel(s)}–${slotLabel(s + 1)}${on ? " (allowed)" : ""}`}
                                        className={cn(
                                            "h-7 border-l",
                                            s % 2 === 0 ? "border-border" : "border-border/40",
                                            on ? "bg-allowed/55" : "bg-transparent hover:bg-muted",
                                            disabled ? "cursor-default" : "cursor-cell",
                                        )}
                                        onPointerDown={(event) => {
                                            if (disabled || event.button !== 0) return;
                                            event.preventDefault();
                                            const start: [number, number] = [d, s];
                                            drag.current = { start, paint: !grid[d]![s], base: grid };
                                            setPreview(paintRect(grid, start, start, !grid[d]![s]));
                                        }}
                                        onPointerMove={(event) => {
                                            if (!drag.current) return;
                                            const cell = cellFrom(event);
                                            if (cell) {
                                                setPreview(
                                                    paintRect(
                                                        drag.current.base,
                                                        drag.current.start,
                                                        cell,
                                                        drag.current.paint,
                                                    ),
                                                );
                                            }
                                        }}
                                    />
                                );
                            })}
                        </div>
                    </div>
                ))}
            </div>
            <p className="border-t px-3 py-2 text-xs text-muted-foreground">
                Drag across cells to allow a block of time (30-minute steps); start on a green cell to clear.
                Use the List view to type exact times.
            </p>
        </div>
    );
}

const TIME_OPTIONS = Array.from({ length: SLOTS_PER_DAY + 1 }, (_, i) => slotLabel(i));

export function ScheduleList({
    value,
    onChange,
    disabled,
}: {
    value: Schedule;
    onChange: (next: Schedule) => void;
    disabled?: boolean;
}) {
    const [day, setDay] = useState<Day>("mon");
    const [start, setStart] = useState("08:00");
    const [end, setEnd] = useState("20:00");

    const update = (d: Day, windows: Schedule[Day]) => {
        const next = { ...value, [d]: windows };
        if (!windows?.length) delete next[d];
        onChange(next);
    };

    return (
        <div className="space-y-3">
            <ul className="divide-y rounded-md border" aria-label="Allowed time windows">
                {DAYS.map((d) => {
                    const windows = value[d] ?? [];
                    return (
                        <li key={d} className="flex flex-wrap items-center gap-2 px-3 py-2">
                            <span className="w-24 text-sm font-medium">{DAY_LABELS[d]}</span>
                            {windows.length === 0 ? (
                                <span className="text-sm text-muted-foreground">No allowed time</span>
                            ) : null}
                            {windows.map((w, i) => (
                                <span key={i} className="inline-flex items-center gap-1">
                                    <Input
                                        aria-label={`${DAY_LABELS[d]} window ${i + 1} start`}
                                        className="h-8 w-20 font-mono text-xs"
                                        value={w.start}
                                        disabled={disabled}
                                        onChange={(e) =>
                                            update(
                                                d,
                                                windows.map((x, j) =>
                                                    j === i ? { ...x, start: e.target.value } : x,
                                                ),
                                            )
                                        }
                                    />
                                    <span aria-hidden>–</span>
                                    <Input
                                        aria-label={`${DAY_LABELS[d]} window ${i + 1} end`}
                                        className="h-8 w-20 font-mono text-xs"
                                        value={w.end}
                                        disabled={disabled}
                                        onChange={(e) =>
                                            update(
                                                d,
                                                windows.map((x, j) =>
                                                    j === i ? { ...x, end: e.target.value } : x,
                                                ),
                                            )
                                        }
                                    />
                                    {disabled ? null : (
                                        <Button
                                            type="button"
                                            variant="ghost"
                                            size="icon"
                                            className="size-8"
                                            aria-label={`Remove ${DAY_LABELS[d]} ${w.start}–${w.end}`}
                                            onClick={() =>
                                                update(
                                                    d,
                                                    windows.filter((_, j) => j !== i),
                                                )
                                            }
                                        >
                                            <Trash2 aria-hidden />
                                        </Button>
                                    )}
                                </span>
                            ))}
                        </li>
                    );
                })}
            </ul>
            {disabled ? null : (
                <fieldset className="flex min-w-0 flex-wrap items-end gap-2 rounded-md border p-3">
                    <legend className="px-1 text-xs font-medium text-muted-foreground">Add a window</legend>
                    <SelectBox
                        label="Day"
                        value={day}
                        onChange={(v) => setDay(v as Day)}
                        options={DAYS.map((d) => [d, DAY_LABELS[d]])}
                    />
                    <SelectBox
                        label="From"
                        value={start}
                        onChange={setStart}
                        options={TIME_OPTIONS.slice(0, -1).map((t) => [t, t])}
                    />
                    <SelectBox
                        label="To"
                        value={end}
                        onChange={setEnd}
                        options={TIME_OPTIONS.slice(1).map((t) => [t, t])}
                    />
                    <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => update(day, [...(value[day] ?? []), { start, end }])}
                    >
                        <Plus aria-hidden /> Add window
                    </Button>
                    <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                            const next: Schedule = { ...value };
                            for (const d of DAYS.slice(0, 5)) next[d] = [...(value[d] ?? []), { start, end }];
                            onChange(next);
                        }}
                    >
                        Add to Mon–Fri
                    </Button>
                </fieldset>
            )}
        </div>
    );
}

function SelectBox({
    label,
    value,
    onChange,
    options,
}: {
    label: string;
    value: string;
    onChange: (value: string) => void;
    options: [string, string][];
}) {
    return (
        <div className="grid gap-1">
            <span className="text-xs text-muted-foreground" aria-hidden>
                {label}
            </span>
            <Select value={value} onValueChange={onChange}>
                <SelectTrigger size="sm" className="w-32" aria-label={label}>
                    <SelectValue />
                </SelectTrigger>
                <SelectContent className="max-h-72">
                    {options.map(([v, l]) => (
                        <SelectItem key={v} value={v}>
                            {l}
                        </SelectItem>
                    ))}
                </SelectContent>
            </Select>
        </div>
    );
}
