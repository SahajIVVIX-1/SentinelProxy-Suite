/**
 * Weekly allowed-time schedules (mirrors the API: {"mon": [{"start": "08:00", "end": "20:00"}], ...}).
 * Windows are HH:MM–HH:MM on a 30-minute grid in the editor (the API accepts any minute), end may be
 * "24:00", windows may touch but not overlap. An empty schedule means "always allowed".
 */

export const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
export type Day = (typeof DAYS)[number];
export const DAY_LABELS: Record<Day, string> = {
    mon: "Monday",
    tue: "Tuesday",
    wed: "Wednesday",
    thu: "Thursday",
    fri: "Friday",
    sat: "Saturday",
    sun: "Sunday",
};
export const SLOTS_PER_DAY = 48; // 30-minute resolution

export interface TimeWindow {
    start: string;
    end: string;
}
export type Schedule = Partial<Record<Day, TimeWindow[]>>;
/** grid[day][slot] = allowed */
export type Grid = boolean[][];

const TIME = /^([01]\d|2[0-3]):([0-5]\d)$|^24:00$/;

export function toMinutes(time: string): number {
    const [h, m] = time.split(":").map(Number);
    return (h ?? 0) * 60 + (m ?? 0);
}

export function fromMinutes(minutes: number): string {
    const h = Math.floor(minutes / 60);
    const m = minutes % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
}

export function slotLabel(slot: number): string {
    return fromMinutes(slot * 30);
}

export function emptyGrid(): Grid {
    return DAYS.map(() => new Array<boolean>(SLOTS_PER_DAY).fill(false));
}

export function scheduleToGrid(schedule: Schedule): Grid {
    const grid = emptyGrid();
    DAYS.forEach((day, d) => {
        for (const window of schedule[day] ?? []) {
            const from = Math.floor(toMinutes(window.start) / 30);
            const to = Math.ceil(toMinutes(window.end) / 30);
            for (let s = from; s < to && s < SLOTS_PER_DAY; s += 1) grid[d]![s] = true;
        }
    });
    return grid;
}

export function gridToSchedule(grid: Grid): Schedule {
    const schedule: Schedule = {};
    DAYS.forEach((day, d) => {
        const windows: TimeWindow[] = [];
        let start: number | null = null;
        for (let s = 0; s <= SLOTS_PER_DAY; s += 1) {
            const on = s < SLOTS_PER_DAY && grid[d]![s];
            if (on && start === null) start = s;
            if (!on && start !== null) {
                windows.push({ start: fromMinutes(start * 30), end: fromMinutes(s * 30) });
                start = null;
            }
        }
        if (windows.length) schedule[day] = windows;
    });
    return schedule;
}

/** Set every slot in the rectangle spanned by two cells to `value` (drag selection). */
export function paintRect(grid: Grid, a: [number, number], b: [number, number], value: boolean): Grid {
    const [d1, d2] = [Math.min(a[0], b[0]), Math.max(a[0], b[0])];
    const [s1, s2] = [Math.min(a[1], b[1]), Math.max(a[1], b[1])];
    return grid.map((row, d) =>
        d < d1 || d > d2 ? row : row.map((cell, s) => (s >= s1 && s <= s2 ? value : cell)),
    );
}

export interface ScheduleProblem {
    day: Day;
    index: number;
    message: string;
}

/** Validates windows the way the API does: format, start < end, sorted overlap check. */
export function validateSchedule(schedule: Schedule): ScheduleProblem[] {
    const problems: ScheduleProblem[] = [];
    for (const day of DAYS) {
        const windows = schedule[day] ?? [];
        windows.forEach((w, index) => {
            if (!TIME.test(w.start) || w.start === "24:00") {
                problems.push({
                    day,
                    index,
                    message: `Start "${w.start}" must be HH:MM between 00:00 and 23:59`,
                });
            } else if (!TIME.test(w.end)) {
                problems.push({ day, index, message: `End "${w.end}" must be HH:MM, up to 24:00` });
            } else if (toMinutes(w.end) <= toMinutes(w.start)) {
                problems.push({
                    day,
                    index,
                    message: "End must be after start (split windows that cross midnight into two)",
                });
            }
        });
        const sorted = windows
            .map((w, index) => ({ ...w, index }))
            .filter((w) => TIME.test(w.start) && TIME.test(w.end))
            .sort((a, b) => toMinutes(a.start) - toMinutes(b.start));
        for (let i = 1; i < sorted.length; i += 1) {
            const prev = sorted[i - 1]!;
            const cur = sorted[i]!;
            if (toMinutes(cur.start) < toMinutes(prev.end)) {
                problems.push({
                    day,
                    index: cur.index,
                    message: `${cur.start}–${cur.end} overlaps ${prev.start}–${prev.end}`,
                });
            }
        }
    }
    return problems;
}

/** Sorted copy without empty days (what we send to the API). */
export function normalizeSchedule(schedule: Schedule): Schedule {
    const out: Schedule = {};
    for (const day of DAYS) {
        const windows = [...(schedule[day] ?? [])].sort((a, b) => toMinutes(a.start) - toMinutes(b.start));
        if (windows.length) out[day] = windows;
    }
    return out;
}

export function describeSchedule(schedule: Schedule): string {
    const days = DAYS.filter((d) => (schedule[d] ?? []).length);
    if (!days.length) return "Always allowed";
    const hours = days.reduce(
        (sum, d) =>
            sum + (schedule[d] ?? []).reduce((s, w) => s + (toMinutes(w.end) - toMinutes(w.start)) / 60, 0),
        0,
    );
    return `${days.length} day${days.length === 1 ? "" : "s"}, ${Math.round(hours)} h/week allowed`;
}
