/** Typed errors for the API's error envelope: {"error": {"code", "message", "details"}}. */

export interface ErrorEnvelope {
    error: { code: string; message: string; details?: unknown };
}

export class ApiError extends Error {
    override readonly name = "ApiError";
    readonly status: number;
    readonly code: string;
    readonly details: unknown;
    /** Seconds to wait (from Retry-After), for 429 responses. */
    readonly retryAfter: number | null;

    constructor(
        status: number,
        code: string,
        message: string,
        details?: unknown,
        retryAfter: number | null = null,
    ) {
        super(message);
        this.status = status;
        this.code = code;
        this.details = details;
        this.retryAfter = retryAfter;
    }

    get isClientError(): boolean {
        return this.status >= 400 && this.status < 500;
    }
}

/** A request that never reached the API (offline, DNS, CORS, aborted). */
export class NetworkError extends Error {
    override readonly name = "NetworkError";
    constructor(cause?: unknown) {
        super("Cannot reach the SentinelProxy API. Check that it is running.");
        this.cause = cause;
    }
}

function isEnvelope(value: unknown): value is ErrorEnvelope {
    if (typeof value !== "object" || value === null || !("error" in value)) return false;
    const error = (value as { error: unknown }).error;
    return typeof error === "object" && error !== null && "code" in error && "message" in error;
}

const FALLBACK_CODES: Record<number, string> = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    413: "payload_too_large",
    422: "validation_error",
    429: "rate_limited",
};

export function parseRetryAfter(header: string | null): number | null {
    if (!header) return null;
    const seconds = Number(header);
    if (Number.isFinite(seconds) && seconds >= 0) return Math.ceil(seconds);
    const date = Date.parse(header);
    if (Number.isNaN(date)) return null;
    return Math.max(0, Math.ceil((date - Date.now()) / 1000));
}

/** Build an ApiError from a non-2xx response, whatever its body looks like. */
export async function toApiError(response: Response): Promise<ApiError> {
    const retryAfter = parseRetryAfter(response.headers.get("Retry-After"));
    let body: unknown = null;
    try {
        body = await response.clone().json();
    } catch {
        body = null;
    }
    if (isEnvelope(body)) {
        return new ApiError(
            response.status,
            body.error.code,
            body.error.message,
            body.error.details,
            retryAfter,
        );
    }
    const code = FALLBACK_CODES[response.status] ?? (response.status >= 500 ? "server_error" : "http_error");
    const message =
        response.status >= 500 ? "The API had an internal error." : `Request failed (${response.status}).`;
    return new ApiError(response.status, code, message, undefined, retryAfter);
}

/** Human message for any thrown value (used by toasts and error states). */
export function errorMessage(error: unknown): string {
    if (error instanceof ApiError) {
        if (error.code === "rate_limited" && error.retryAfter) {
            return `Too many attempts. Try again in ${formatWait(error.retryAfter)}.`;
        }
        if (error.code === "validation_error") return validationSummary(error) ?? error.message;
        return error.message;
    }
    if (error instanceof NetworkError) return error.message;
    if (error instanceof Error) return error.message;
    return "Something went wrong.";
}

export function formatWait(seconds: number): string {
    if (seconds < 60) return `${seconds} second${seconds === 1 ? "" : "s"}`;
    const minutes = Math.ceil(seconds / 60);
    return `${minutes} minute${minutes === 1 ? "" : "s"}`;
}

function validationSummary(error: ApiError): string | null {
    const details = error.details;
    if (!Array.isArray(details) || details.length === 0) return null;
    const first = details[0] as { loc?: unknown[]; msg?: string };
    if (!first?.msg) return null;
    const field = Array.isArray(first.loc)
        ? first.loc.filter((p) => p !== "body" && p !== "query").join(".")
        : "";
    return field ? `${field}: ${first.msg}` : first.msg;
}
