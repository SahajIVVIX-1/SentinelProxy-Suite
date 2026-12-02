/// <reference types="vitest/config" />
import { readFileSync } from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Every default port comes from shared/ports.json (the single source of truth).
const PORTS = JSON.parse(
    readFileSync(path.resolve(import.meta.dirname, "../../shared/ports.json"), "utf8"),
) as { api: number; web_dev: number };
const apiTarget = process.env.SENTINEL_API_URL ?? `http://127.0.0.1:${PORTS.api}`;
const webPort = Number(process.env.SENTINEL_WEB_PORT ?? PORTS.web_dev);

export default defineConfig({
    plugins: [react(), tailwindcss()],
    // One dependency cache per dev-server port: a second, isolated stack (Playwright on web_e2e) must
    // not re-optimise into the same directory as a running `pnpm demo` (that crashed both servers).
    cacheDir: webPort === PORTS.web_dev ? "node_modules/.vite" : `node_modules/.vite-${webPort}`,
    resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
    server: {
        host: "127.0.0.1",
        port: webPort,
        strictPort: true,
        // Playwright/Vitest write artifacts while the dev server runs; never watch them.
        watch: { ignored: ["**/test-results/**", "**/playwright-report/**", "**/coverage/**", "**/e2e/**"] },
        // Same-origin in dev: cookies, CSRF and the WebSocket Origin check work without CORS.
        proxy: { "/api": { target: apiTarget, changeOrigin: false, ws: true } },
    },
    preview: {
        host: "127.0.0.1",
        port: webPort,
        strictPort: true,
        proxy: { "/api": { target: apiTarget, ws: true } },
    },
    // Pre-bundle every dependency at startup: discovering one mid-session (first visit to a page that
    // imports it) makes Vite re-optimise and reload, which crashed the dev server on Windows file locks.
    optimizeDeps: { entries: ["index.html", "src/**/*.{ts,tsx}", "!src/**/*.test.{ts,tsx}"] },
    build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 600 },
    test: {
        globals: true,
        environment: "jsdom",
        setupFiles: ["src/test/setup.ts"],
        include: ["src/**/*.test.{ts,tsx}"],
        css: false,
        coverage: {
            provider: "v8",
            include: ["src/lib/**", "src/hooks/**"],
            exclude: ["src/lib/api/schema.d.ts", "**/*.test.*"],
            thresholds: { lines: 80, functions: 80, statements: 80, branches: 75 },
            reporter: ["text-summary", "text"],
        },
    },
});
