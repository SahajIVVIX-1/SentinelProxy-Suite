/**
 * Weekly allowed windows in a profile's IANA timezone (same rule as apps/api core/schedule.py).
 * The instant is converted to local wall-clock time with Intl, so DST transitions need no special case:
 * a skipped hour never matches, a repeated hour matches twice.
 */

export const WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
export type Weekday = (typeof WEEKDAYS)[number];

export interface TimeWindow {
    start: string;
    end: string;
}
export type WeeklySchedule = Partial<Record<string, TimeWindow[]>>;

/** Compiled form: minutes since local midnight, [start, end). */
export interface CompiledSchedule {
    empty: boolean;
    days: Map<Weekday, Array<[number, number]>>;
    timezone: string;
}

const toMinutes = (hhmm: string): number => {
    const [h, m] = hhmm.split(":");
    return Number(h) * 60 + Number(m);
};

export function compileSchedule(schedule: WeeklySchedule, timezone: string): CompiledSchedule {
    const days = new Map<Weekday, Array<[number, number]>>();
    for (const day of WEEKDAYS) {
        const windows = schedule[day];
        if (windows?.length)
            days.set(
                day,
                windows.map((w) => [toMinutes(w.start), toMinutes(w.end)]),
            );
    }
    localParts(Date.now(), timezone); // validates the zone early (throws RangeError for unknown zones)
    return { empty: days.size === 0, days, timezone };
}

const formatters = new Map<string, Intl.DateTimeFormat>();
const SHORT_DAY: Record<string, Weekday> = {
    Mon: "mon",
    Tue: "tue",
    Wed: "wed",
    Thu: "thu",
    Fri: "fri",
    Sat: "sat",
    Sun: "sun",
};

/** Local weekday and minute-of-day of an instant in `timezone`. */
export function localParts(epochMs: number, timezone: string): { day: Weekday; minute: number } {
    let fmt = formatters.get(timezone);
    if (!fmt) {
        fmt = new Intl.DateTimeFormat("en-US", {
            timeZone: timezone,
            weekday: "short",
            hour: "2-digit",
            minute: "2-digit",
            hourCycle: "h23",
        });
        formatters.set(timezone, fmt);
    }
    let day: Weekday = "mon";
    let hour = 0;
    let minute = 0;
    for (const part of fmt.formatToParts(epochMs)) {
        if (part.type === "weekday") day = SHORT_DAY[part.value] ?? "mon";
        else if (part.type === "hour") hour = Number(part.value);
        else if (part.type === "minute") minute = Number(part.value);
    }
    return { day, minute: hour * 60 + minute };
}

export function isAllowedAt(compiled: CompiledSchedule, epochMs: number): boolean {
    if (compiled.empty) return true;
    const { day, minute } = localParts(epochMs, compiled.timezone);
    const windows = compiled.days.get(day);
    return !!windows && windows.some(([start, end]) => start <= minute && minute < end);
}

export function isAllowed(schedule: WeeklySchedule, timezone: string, epochMs: number): boolean {
    return isAllowedAt(compileSchedule(schedule, timezone), epochMs);
}
