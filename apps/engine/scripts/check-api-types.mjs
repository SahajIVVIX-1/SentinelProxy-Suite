// CI check: fails when src/control/api-schema.d.ts is stale relative to apps/api/openapi.json.
// Regenerates into a temp file and compares (line endings normalised).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const committed = path.join(pkg, "src/control/api-schema.d.ts");
const dir = mkdtempSync(path.join(tmpdir(), "sentinel-api-types-"));
const fresh = path.join(dir, "schema.d.ts");
try {
    const bin = path.join(pkg, "node_modules/openapi-typescript/bin/cli.js");
    execFileSync(process.execPath, [bin, path.join(pkg, "../api/openapi.json"), "-o", fresh], {
        stdio: "pipe",
    });
    const norm = (f) => readFileSync(f, "utf8").replace(/\r\n/g, "\n");
    if (norm(fresh) !== norm(committed)) {
        console.error(
            "API types are stale: run `pnpm --filter @sentinel/engine gen:api` and commit the result.",
        );
        process.exit(1);
    }
    console.log("API types are up to date.");
} finally {
    rmSync(dir, { recursive: true, force: true });
}
