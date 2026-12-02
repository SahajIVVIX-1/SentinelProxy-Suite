/**
 * Blocklist sync per target (dns, proxy): GET /engine/blocklist/export with If-None-Match. A changed
 * list is built into a new DomainMatcher in chunks (queries keep being answered meanwhile), then swapped
 * in with one assignment and saved to the local cache.
 */
import { DomainMatcher } from "../blocklist/matcher.js";
import type { Logger } from "../util/log.js";
import type { ApiClient, BlocklistTarget } from "./api-client.js";
import type { LocalCache } from "./local-cache.js";

export const TARGETS: readonly BlocklistTarget[] = ["dns", "proxy"];

interface TargetState {
    etag: string | null;
    version: number;
    matcher: DomainMatcher;
}

export class BlocklistSync {
    private readonly state: Record<BlocklistTarget, TargetState> = {
        dns: { etag: null, version: 0, matcher: DomainMatcher.empty },
        proxy: { etag: null, version: 0, matcher: DomainMatcher.empty },
    };

    constructor(
        private readonly client: Pick<ApiClient, "getBlocklist">,
        private readonly cache: LocalCache | null,
        private readonly log: Logger,
        /** Called after a swap (e.g. to clear the DNS answer cache). */
        private readonly onSwap: (target: BlocklistTarget, matcher: DomainMatcher) => void = () => {},
    ) {}

    matcher(target: BlocklistTarget): DomainMatcher {
        return this.state[target].matcher;
    }

    versions(): { dns: number; proxy: number } {
        return { dns: this.state.dns.version, proxy: this.state.proxy.version };
    }

    /** Fetch one list; returns true if a new list was applied. Throws ApiError when the API fails. */
    async refresh(target: BlocklistTarget): Promise<boolean> {
        const s = this.state[target];
        const res = await this.client.getBlocklist(target, s.etag);
        if (res.status === 304) return false;
        const matcher = await DomainMatcher.build(res.text);
        this.swap(target, { etag: res.etag, version: res.version, matcher });
        this.log.info(
            { target, version: res.version, entries: matcher.size, buildMs: matcher.stats.buildMs },
            "blocklist applied",
        );
        if (this.cache) {
            await this.cache
                .saveBlocklist(target, { etag: res.etag, version: res.version, text: res.text })
                .catch((err: unknown) => this.log.warn({ err, target }, "cannot save the blocklist cache"));
        }
        return true;
    }

    /** Load the last good lists from disk (API down at startup). Returns the targets loaded. */
    async loadFromCache(): Promise<BlocklistTarget[]> {
        if (!this.cache) return [];
        const loaded: BlocklistTarget[] = [];
        for (const target of TARGETS) {
            const cached = await this.cache.loadBlocklist(target);
            if (!cached) continue;
            this.swap(target, {
                etag: cached.etag,
                version: cached.version,
                matcher: await DomainMatcher.build(cached.text),
            });
            loaded.push(target);
        }
        return loaded;
    }

    private swap(target: BlocklistTarget, next: TargetState): void {
        this.state[target] = next;
        this.onSwap(target, next.matcher);
    }
}
