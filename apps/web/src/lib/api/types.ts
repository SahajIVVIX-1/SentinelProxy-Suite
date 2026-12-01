import type { components } from "./schema";

type S = components["schemas"];

export type User = S["UserOut"];
export type Role = User["role"];
export type Session = S["SessionOut"];
export type Me = S["MeResponse"];
export type StatsOverview = S["StatsOverview"];
export type SeriesPoint = S["SeriesPoint"];
export type CountItem = S["CountItem"];
export type ClientStat = S["ClientStat"];
export type ClientList = S["ClientList"];
export type EngineStatus = S["EngineStatusOut"];
export type DriftItem = S["DriftItem"];
export type DnsLog = S["DnsQueryOut"];
export type ProxyLog = S["ProxyRequestOut"];
export type CertLog = S["CertEventOut"];
export type EngineLog = S["EngineLogOut"];
export type Suggestion = S["SuggestionOut"];
export type Assignment = S["AssignmentOut"];

export type TimeRange = "1h" | "24h" | "7d" | "30d";
export const TIME_RANGES: readonly TimeRange[] = ["1h", "24h", "7d", "30d"] as const;

export type LogKind = "dns" | "proxy" | "certs" | "engine";

export interface LogPage<T> {
    items: T[];
    next_cursor: string | null;
    limit: number;
}
