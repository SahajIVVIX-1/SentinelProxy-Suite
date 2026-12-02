#!/usr/bin/env node
/**
 * `pnpm check:ports`: every port SentinelProxy opens comes from shared/ports.json (5953 and up; DNS 53).
 * Fails (exit 1, file:line) when a tracked file uses one of the old/common ports as a port.
 *
 * What counts as "used as a port":
 *   - 5173 5174 8765 15353 18080 18081 18443 5309 11434 8080: anywhere (they are never anything else here)
 *   - 8000: after ":" (host:port) or near the word "port" (8000 is also a common timeout in ms)
 *   - 80 / 443: only as a default of one of our listeners (`*_PORT=443`, `https_port: 443`,
 *     `--port 80`, `.listen(443`); as destination ports (events, CONNECT allow-list, kill-switch
 *     rules, URLs) they are fine
 * Not scanned: lockfiles, node_modules, .venv, dist, images, docs/AUDIT.md (historical v1 findings),
 * test fixtures. A line can opt out with `check-ports: allow` (say why), a whole file with
 * `check-ports: allow-file` (e.g. migrations and their tests, which must name the old values).
 * Unit tests that use OS-assigned ports (port 0) are unaffected.
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const ALWAYS = ["5173", "5174", "8765", "15353", "18080", "18081", "18443", "5309", "11434", "8080"];
const always = new RegExp(`(?<![\\w.-])(${ALWAYS.join("|")})(?![\\w-])`);
// 8000 as host:port, or within a few characters after "port" (PORT=8000, --port 8000, "api-port": "8000")
const ambiguous = /(?::8000(?!\d))|(?:port[^\n\d]{0,16}8000(?!\d))/i;
// our listeners defaulting to the standard web ports
const standard =
  /(?:\b(?:\w+_PORT|https_port|http_port|listen_port|api_port)\b["']?\s*[:=]\s*["']?(?:80|443)\b(?!\.))|(?:--port[ =](?:80|443)\b)|(?:\.listen\(\s*(?:80|443)\b)/;

const SKIP = [
  /(^|\/)node_modules\//,
  /(^|\/)\.venv\//,
  /(^|\/)dist\//,
  /(^|\/)pnpm-lock\.yaml$/,
  /(^|\/)uv\.lock$/,
  /^docs\/AUDIT\.md$/,
  /(^|\/)test\/fixtures\//,
  /(^|\/)tests\/fixtures\//,
  /\.(png|jpe?g|gif|ico|webp|woff2?|ttf|pdf|zip|db)$/i,
  /^apps\/api\/openapi\.json$/, // generated from the API (its defaults are checked at the source)
  /(^|\/)schema\.d\.ts$/, // generated types
  /(^|\/)api-schema\.d\.ts$/,
  /^scripts\/check-ports\.mjs$/, // this file lists the forbidden ports
];

export function findings(file, text) {
  if (text.includes("check-ports: allow-file")) return [];
  const out = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.includes("check-ports: allow")) return;
    const hit = line.match(always) ?? line.match(ambiguous) ?? line.match(standard);
    if (hit) out.push({ file, line: i + 1, match: hit[0].trim(), text: line.trim().slice(0, 160) });
  });
  return out;
}

function trackedFiles() {
  const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return out
    .split("\0")
    .filter(Boolean)
    .filter((f) => !SKIP.some((re) => re.test(f)));
}

/** The rules must catch these and nothing else (runs before every scan). */
function selfTest() {
  const bad = [
    'API_URL=http://127.0.0.1:8000',
    'const webPort = 5173;',
    '"dev:api": "uvicorn --port 8000"',
    'GATEWAY_HTTPS_PORT=443',
    '    https_port: 80,',
    'server.listen(443, host)',
    'curl -x http://127.0.0.1:5309 http://example.com/',
    'OLLAMA_HOST=127.0.0.1:11434',
  ];
  const good = [
    'await waitFor(() => done, 8000);',
    'expect(delays).toEqual([1000, 2000, 4000, 8000]);',
    '"uuid": "01890000-0000-7000-8000-00000000abcd",',
    '"port": 443 if https else 80,',
    'allowed_connect_ports: [80, 443, 8443]',
    'https://example.com:443/',
    'API_PORT=5953',
    'x = 18080; // check-ports: allow (test)',
  ];
  const wrong = [
    ...bad.filter((l) => findings("t", l).length === 0).map((l) => `missed: ${l}`),
    ...good.filter((l) => findings("t", l).length > 0).map((l) => `false positive: ${l}`),
  ];
  if (wrong.length) {
    console.error(`check:ports self-test failed:\n  ${wrong.join("\n  ")}`);
    process.exit(2);
  }
}

function main() {
  selfTest();
  const all = [];
  for (const file of trackedFiles()) {
    let text;
    try {
      text = readFileSync(path.join(root, file), "utf8");
    } catch {
      continue; // deleted in the working tree
    }
    if (text.includes("\0")) continue; // binary
    all.push(...findings(file, text));
  }
  if (all.length === 0) {
    console.log("check:ports ok: no old/common ports outside shared/ports.json");
    return;
  }
  for (const f of all) console.error(`${f.file}:${f.line}: port ${f.match}  | ${f.text}`);
  console.error(`\n${all.length} forbidden port reference(s). Use shared/ports.json (5953+; DNS 53).`);
  process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
