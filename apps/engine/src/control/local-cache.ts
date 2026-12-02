/**
 * Last good configuration and blocklists in DATA_DIR/engine-cache, so the engine can start and keep
 * filtering when the API is down. Writes are atomic (temp file + rename); blocklists are gzip-compressed.
 */
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { gunzip, gzip } from "node:zlib";
import type { BlocklistTarget, ConfigSnapshot } from "./api-client.js";

const gzipAsync = promisify(gzip);
const gunzipAsync = promisify(gunzip);

export interface CachedConfig {
    etag: string | null;
    snapshot: ConfigSnapshot;
    savedAt: string;
}

export interface CachedBlocklist {
    etag: string | null;
    version: number;
    text: string;
}

export class LocalCache {
    readonly dir: string;

    constructor(dataDir: string) {
        this.dir = path.join(dataDir, "engine-cache");
    }

    private async atomicWrite(file: string, data: string | Uint8Array): Promise<void> {
        await mkdir(this.dir, { recursive: true });
        const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
        try {
            await writeFile(tmp, data, { mode: 0o600 });
            await rename(tmp, file);
        } finally {
            await rm(tmp, { force: true });
        }
    }

    async saveConfig(etag: string | null, snapshot: ConfigSnapshot): Promise<void> {
        const doc: CachedConfig = { etag, snapshot, savedAt: new Date().toISOString() };
        await this.atomicWrite(path.join(this.dir, "config.json"), JSON.stringify(doc));
    }

    async loadConfig(): Promise<CachedConfig | null> {
        try {
            const doc = JSON.parse(
                await readFile(path.join(this.dir, "config.json"), "utf8"),
            ) as CachedConfig;
            return doc?.snapshot && typeof doc.snapshot.version === "number" ? doc : null;
        } catch {
            return null;
        }
    }

    async saveBlocklist(target: BlocklistTarget, list: CachedBlocklist): Promise<void> {
        const meta = JSON.stringify({ etag: list.etag, version: list.version });
        await this.atomicWrite(path.join(this.dir, `blocklist-${target}.txt.gz`), await gzipAsync(list.text));
        await this.atomicWrite(path.join(this.dir, `blocklist-${target}.json`), meta);
    }

    async loadBlocklist(target: BlocklistTarget): Promise<CachedBlocklist | null> {
        try {
            const meta = JSON.parse(
                await readFile(path.join(this.dir, `blocklist-${target}.json`), "utf8"),
            ) as {
                etag: string | null;
                version: number;
            };
            const text = (
                await gunzipAsync(await readFile(path.join(this.dir, `blocklist-${target}.txt.gz`)))
            ).toString("utf8");
            return { etag: meta.etag ?? null, version: Number(meta.version) || 0, text };
        } catch {
            return null;
        }
    }
}
