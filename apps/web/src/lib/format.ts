// lightFormat / intlFormatDistance avoid date-fns locale data (keeps the entry bundle small).
import { intlFormatDistance, isValid, lightFormat, parseISO } from "date-fns";

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const integer = new Intl.NumberFormat("en");
const MONTH_DAY = new Intl.DateTimeFormat("en", { month: "short", day: "numeric" });

export function formatNumber(value: number | null | undefined): string {
    if (value === null || value === undefined || Number.isNaN(value)) return "—";
    return Math.abs(value) >= 10_000 ? compact.format(value) : integer.format(value);
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
    if (value === null || value === undefined || Number.isNaN(value)) return "—";
    return `${value.toFixed(digits)}%`;
}

export function formatMs(value: number | null | undefined): string {
    if (value === null || value === undefined) return "—";
    if (value >= 1000) return `${(value / 1000).toFixed(2)} s`;
    return `${value < 10 ? value.toFixed(1) : Math.round(value)} ms`;
}

export function formatBytes(value: number | null | undefined): string {
    if (value === null || value === undefined) return "—";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let n = value;
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
        n /= 1024;
        i += 1;
    }
    return `${i === 0 ? n : n.toFixed(1)} ${units[i]}`;
}

export function toDate(value: string | Date | null | undefined): Date | null {
    if (!value) return null;
    const date =
        value instanceof Date
            ? value
            : parseISO(value.endsWith("Z") || /[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`);
    return isValid(date) ? date : null;
}

/** "14:03:27" for today-ish tables; full date otherwise. */
export function formatTime(value: string | Date | null | undefined, withDate = false): string {
    const date = toDate(value);
    if (!date) return "—";
    return lightFormat(date, withDate ? "yyyy-MM-dd HH:mm:ss" : "HH:mm:ss");
}

export function formatDateTime(value: string | Date | null | undefined): string {
    return formatTime(value, true);
}

export function formatRelative(value: string | Date | null | undefined): string {
    const date = toDate(value);
    if (!date) return "never";
    if (Math.abs(Date.now() - date.getTime()) < 5000) return "just now";
    return intlFormatDistance(date, new Date(), { locale: "en", numeric: "always" });
}

export function formatDuration(seconds: number | null | undefined): string {
    if (seconds === null || seconds === undefined) return "—";
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d}d ${h}h`;
    if (h) return `${h}h ${m}m`;
    if (m) return `${m}m`;
    return `${Math.floor(seconds)}s`;
}

/** Axis label for a series bucket, depending on the bucket size. */
export function formatBucket(value: string, bucketSeconds: number): string {
    const date = toDate(value);
    if (!date) return "";
    const day = MONTH_DAY.format(date);
    if (bucketSeconds >= 86400) return day;
    if (bucketSeconds >= 6 * 3600) return `${day} ${lightFormat(date, "HH:mm")}`;
    return lightFormat(date, "HH:mm");
}
