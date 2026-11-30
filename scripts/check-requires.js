#!/usr/bin/env node
/**
 * Static check: every relative require() in apps/engine must point at a file that exists.
 * It never loads the engine, so it is safe to run (the engine changes system DNS/proxy/firewall).
 *
 * Usage: node scripts/check-requires.js [dir]   (default: apps/engine)
 * Exit code 1 if any require is broken.
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const TARGET = path.resolve(ROOT, process.argv[2] || 'apps/engine');
const SKIP_DIRS = new Set(['node_modules', 'dist', '.git']);
const REQUIRE_RE = /require\(\s*(['"`])(\.{1,2}\/[^'"`]+)\1\s*\)/g;

function walk(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        if (SKIP_DIRS.has(entry.name)) return [];
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return walk(full);
        return /\.(c|m)?js$/.test(entry.name) ? [full] : [];
    });
}

// Mirrors Node's CommonJS resolution for relative paths: exact file, then extensions, then directory index.
function resolves(base) {
    const candidates = [base, `${base}.js`, `${base}.json`, `${base}.cjs`, path.join(base, 'index.js'), path.join(base, 'index.json')];
    return candidates.some((c) => fs.existsSync(c) && fs.statSync(c).isFile());
}

let total = 0;
const broken = [];
for (const file of walk(TARGET)) {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
        for (const match of line.matchAll(REQUIRE_RE)) {
            total++;
            const spec = match[2];
            if (!resolves(path.resolve(path.dirname(file), spec))) {
                broken.push(`${path.relative(ROOT, file).split(path.sep).join('/')}:${i + 1}  require('${spec}')`);
            }
        }
    });
}

console.log(`check-requires: scanned ${path.relative(ROOT, TARGET) || '.'} — ${total} relative requires, ${broken.length} broken`);
broken.forEach((b) => console.log(`  BROKEN ${b}`));
process.exit(broken.length ? 1 : 0);
