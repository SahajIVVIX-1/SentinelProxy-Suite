/// <reference types="vitest/config" />
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const apiTarget = process.env.SENTINEL_API_URL ?? "http://127.0.0.1:8000";
const webPort = Number(process.env.SENTINEL_WEB_PORT ?? 5173);

export default defineConfig({
    plugins: [react(), tailwindcss()],
    resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
    server: {
        host: "127.0.0.1",
        port: webPort,
        strictPort: true,
        // Same-origin in dev: cookies, CSRF and the WebSocket Origin check work without CORS.
        proxy: { "/api": { target: apiTarget, changeOrigin: false, ws: true } },
    },
    preview: {
        host: "127.0.0.1",
        port: webPort,
        strictPort: true,
        proxy: { "/api": { target: apiTarget, ws: true } },
    },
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
