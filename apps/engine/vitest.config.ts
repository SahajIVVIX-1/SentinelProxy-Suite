import { defineConfig } from "vitest/config";

export default defineConfig({
    test: {
        include: ["test/**/*.test.ts"],
        environment: "node",
        testTimeout: 20_000,
        hookTimeout: 30_000,
        pool: "forks",
        coverage: {
            provider: "v8",
            include: ["src/**/*.ts"],
            exclude: ["src/main.ts", "src/cli.ts", "src/**/*.d.ts"],
            reporter: ["text-summary", "text"],
            thresholds: { lines: 85, statements: 85 },
        },
    },
});
