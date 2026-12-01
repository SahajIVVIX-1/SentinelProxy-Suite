import type { APIRequestContext } from "@playwright/test";
import { demoPassword } from "./helpers";

/**
 * Realistic sample configuration for the screenshot gallery (idempotent: safe to run repeatedly).
 * Uses the public API as demo-admin; only ever runs against the demo stack.
 */
export async function seedDemo(request: APIRequestContext): Promise<void> {
    const login = await request.post("/api/v1/auth/login", {
        data: { username: "demo-admin", password: demoPassword("demo-admin") },
    });
    if (!login.ok()) throw new Error(`seed login failed: ${login.status()}`);
    const csrf = (await login.json()).csrf_token as string;
    const headers = { "X-CSRF-Token": csrf };
    const get = async <T>(path: string): Promise<T> => (await (await request.get(path)).json()) as T;
    const post = (path: string, data: unknown) => request.post(path, { data, headers });
    const patch = (path: string, data: unknown) => request.patch(path, { data, headers });

    const upstreams = await get<{ address: string }[]>("/api/v1/dns/upstreams");
    for (const [name, address, priority] of [
        ["Cloudflare", "1.1.1.1", 10],
        ["Quad9", "9.9.9.9", 20],
        ["Google Public DNS", "8.8.8.8", 30],
    ] as const) {
        if (!upstreams.some((u) => u.address === address))
            await post("/api/v1/dns/upstreams", { name, address, priority });
    }

    await post("/api/v1/blocklists/entries", {
        domains: [
            "ads.example.net",
            "tracker.example.org",
            "telemetry.example.com",
            "metrics.example.io",
            "casino.example",
        ],
        applies_to: "both",
        comment: "Blocked by hand",
    });
    const sources = await get<{ id: number; name: string }[]>("/api/v1/blocklists/sources");
    if (!sources.some((s) => s.name === "StevenBlack unified hosts")) {
        await post("/api/v1/blocklists/sources", {
            name: "StevenBlack unified hosts",
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            applies_to: "both",
            format: "hosts",
            refresh_interval_hours: 24,
            enabled: true,
        });
    }
    if (!sources.some((s) => s.name === "Family safety list")) {
        const created = await post("/api/v1/blocklists/sources", {
            name: "Family safety list",
            applies_to: "dns",
            format: "domains",
            enabled: true,
        });
        const { id } = (await created.json()) as { id: number };
        const lines = [
            "# family safety",
            ...Array.from({ length: 40 }, (_, i) => `site-${i}.adult.example`),
        ].join("\n");
        await request.post(`/api/v1/blocklists/sources/${id}/import`, {
            headers,
            multipart: { file: { name: "family.txt", mimeType: "text/plain", buffer: Buffer.from(lines) } },
        });
    }

    const profiles = await get<{ id: number; name: string }[]>("/api/v1/policies/profiles");
    const kids = profiles.find((p) => p.name === "kids");
    const guest = profiles.find((p) => p.name === "guest");
    if (kids) {
        const weekday = [{ start: "16:00", end: "20:30" }];
        const weekend = [{ start: "09:00", end: "21:00" }];
        await patch(`/api/v1/policies/profiles/${kids.id}`, {
            schedule: {
                mon: weekday,
                tue: weekday,
                wed: weekday,
                thu: weekday,
                fri: weekday,
                sat: weekend,
                sun: weekend,
            },
            blocked_domains: ["games.example", "social.example"],
        });
    }
    const assignments = await get<{ ip: string | null }[]>("/api/v1/policies/assignments");
    // The fake engine backfills history right after start; wait until clients exist.
    for (let i = 0; i < 60; i += 1) {
        const n = (await get<{ total: number }>("/api/v1/stats/clients?range=24h")).total;
        if (n >= 2) break;
        await new Promise((r) => setTimeout(r, 1000));
    }
    const clients = (
        await get<{ items: { client_ip: string; client_mac: string | null }[] }>(
            "/api/v1/stats/clients?range=24h",
        )
    ).items;
    const labels: [string, number | undefined][] = [
        ["Aarav's tablet", kids?.id],
        ["Living room TV", guest?.id],
    ];
    for (const [i, [label, profileId]] of labels.entries()) {
        const client = clients[i];
        if (!client || !profileId || assignments.some((a) => a.ip === client.client_ip)) continue;
        await post("/api/v1/policies/assignments", {
            ip: client.client_ip,
            mac: client.client_mac,
            label,
            profile_id: profileId,
            privacy_shield: false,
        });
    }

    const users = (await get<{ items: { username: string }[] }>("/api/v1/users")).items;
    if (!users.some((u) => u.username === "parent")) {
        await post("/api/v1/users", {
            username: "parent",
            password: "parent-demo-password-1",
            role: "admin",
        });
    }
}
