/**
 * Semantic status vocabulary. Every badge, chart series and table accent maps through here so a
 * "blocked" is the same color everywhere (tokens in index.css, rationale in DESIGN.md).
 */

export type Tone =
    | "allowed"
    | "blocked"
    | "rewritten"
    | "error"
    | "warn"
    | "info"
    | "neutral"
    | "online"
    | "offline"
    | "drift";

/** Text + tinted background + border classes for each tone (AA contrast on both themes). */
export const TONE_CLASSES: Record<Tone, string> = {
    allowed: "text-allowed bg-allowed/12 border-allowed/30",
    blocked: "text-blocked bg-blocked/12 border-blocked/30",
    rewritten: "text-rewritten bg-rewritten/12 border-rewritten/30",
    error: "text-error bg-error/12 border-error/30",
    warn: "text-warn bg-warn/12 border-warn/30",
    info: "text-info bg-info/12 border-info/30",
    online: "text-online bg-online/12 border-online/30",
    offline: "text-offline bg-offline/12 border-offline/30",
    drift: "text-drift bg-drift/12 border-drift/30",
    neutral: "text-muted-foreground bg-muted border-border",
};

export const TONE_DOT: Record<Tone, string> = {
    allowed: "bg-allowed",
    blocked: "bg-blocked",
    rewritten: "bg-rewritten",
    error: "bg-error",
    warn: "bg-warn",
    info: "bg-info",
    online: "bg-online",
    offline: "bg-offline",
    drift: "bg-drift",
    neutral: "bg-muted-foreground",
};

export function actionTone(action: string | null | undefined): Tone {
    switch ((action ?? "").toLowerCase()) {
        case "allowed":
            return "allowed";
        case "blocked":
            return "blocked";
        case "rewritten":
            return "rewritten";
        case "error":
            return "error";
        default:
            return "neutral";
    }
}

export function levelTone(level: string | null | undefined): Tone {
    return level === "error" ? "error" : level === "warn" ? "warn" : "info";
}

export function httpStatusTone(status: number | null | undefined): Tone {
    if (!status) return "neutral";
    if (status >= 500) return "error";
    if (status >= 400) return "warn";
    return "allowed";
}

export type EngineHealth = "online" | "offline" | "drift" | "unknown";

export function engineHealth(status: { online: boolean; drift: unknown[] } | null | undefined): EngineHealth {
    if (!status) return "unknown";
    if (!status.online) return "offline";
    return status.drift.length > 0 ? "drift" : "online";
}

export const ENGINE_HEALTH_LABEL: Record<EngineHealth, string> = {
    online: "Engine online",
    offline: "Engine offline",
    drift: "Engine drift",
    unknown: "Engine status unknown",
};
