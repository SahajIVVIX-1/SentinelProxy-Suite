/**
 * Default ports, read from <repo>/shared/ports.json, the single source of truth for every port the
 * project opens (5953 and up; DNS stays on 53 in production). Environment variables still override.
 * src/config/ports.ts and dist/config/ports.js are both four levels below the repo root.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface PortMap {
    api: number;
    proxy: number;
    gateway_https: number;
    gateway_http: number;
    web_dev: number;
    web_e2e: number;
    dev_dns: number;
    dev_proxy: number;
    dev_gateway_https: number;
    dev_gateway_http: number;
    ollama: number;
    api_e2e: number;
    dns_production: number;
}

export const PORTS_FILE = fileURLToPath(new URL("../../../../shared/ports.json", import.meta.url));

export const PORTS: Readonly<PortMap> = Object.freeze(
    JSON.parse(readFileSync(PORTS_FILE, "utf8")) as PortMap,
);
