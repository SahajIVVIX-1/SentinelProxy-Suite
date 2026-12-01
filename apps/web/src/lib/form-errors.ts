import type { FieldValues, Path, UseFormSetError } from "react-hook-form";
import { ApiError, errorMessage } from "./api/errors";

interface ValidationDetail {
    loc?: (string | number)[];
    msg?: string;
}

/** Strips pydantic's "Value error, " prefix so messages read naturally next to a field. */
function cleanMessage(msg: string): string {
    return msg.replace(/^Value error, /, "");
}

/**
 * Map an API 422 onto react-hook-form fields: loc ["body", "listen_port"] → field "listen_port",
 * nested ["body", "schedule", "mon", 0] → "schedule.mon.0" (or the nearest known parent).
 * Anything that does not match a known field goes to `root`. Returns true when something was mapped.
 */
export function applyApiErrors<T extends FieldValues>(
    error: unknown,
    setError: UseFormSetError<T>,
    fields: readonly string[],
    rename: Record<string, string> = {},
): boolean {
    if (!(error instanceof ApiError)) return false;
    const details = Array.isArray(error.details) ? (error.details as ValidationDetail[]) : [];
    if (error.status !== 422 || details.length === 0) {
        setError("root" as Path<T>, { type: "server", message: errorMessage(error) });
        return true;
    }
    let unmatched: string | null = null;
    for (const detail of details) {
        const loc = (detail.loc ?? []).filter((p) => p !== "body" && p !== "query");
        const message = cleanMessage(detail.msg ?? "Invalid value");
        let matched: string | null = null;
        for (let n = loc.length; n > 0 && !matched; n -= 1) {
            const key = loc.slice(0, n).join(".");
            const mapped = rename[key] ?? key;
            if (fields.includes(mapped)) matched = mapped;
        }
        if (matched) setError(matched as Path<T>, { type: "server", message });
        else unmatched ??= loc.length ? `${loc.join(".")}: ${message}` : message;
    }
    if (unmatched) setError("root" as Path<T>, { type: "server", message: unmatched });
    return true;
}
