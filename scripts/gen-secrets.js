#!/usr/bin/env node
/**
 * Generate SentinelProxy's required secrets into <repo>/.env.
 *
 *   pnpm secrets:generate                         # create .env from .env.example if missing; otherwise
 *                                                 # fill ONLY keys that are missing, placeholders or too short
 *   pnpm secrets:generate --rotate                # replace ALL managed secrets in an existing .env
 *   pnpm secrets:generate --rotate=ENGINE_API_TOKEN,JWT_SECRET   # replace only the listed keys
 *
 * Managed secrets: CA_PASSPHRASE, SESSION_SECRET, JWT_SECRET (engine) and ENGINE_API_TOKEN (API <-> engine).
 * Each is crypto.randomBytes(48) encoded as base64url (64 chars). All other keys, comments and line
 * endings in .env are kept as they are. Secret values are never printed.
 *
 * NOTE: rotating CA_PASSPHRASE makes the current encrypted CA key unreadable. Regenerate the CA
 * afterwards (`pnpm ca:generate --force`) and re-install it on clients.
 * Rotating SESSION_SECRET invalidates CSRF tokens of active API sessions (users must log in again).
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const ENV_PATH = path.join(ROOT, '.env');
const EXAMPLE_PATH = path.join(ROOT, '.env.example');
const KEYS = ['CA_PASSPHRASE', 'SESSION_SECRET', 'JWT_SECRET', 'ENGINE_API_TOKEN'];
const MIN_LENGTH = 32;

function parseArgs(argv) {
    const arg = argv.find((a) => a === '--rotate' || a.startsWith('--rotate='));
    if (!arg) return { mode: 'fill', keys: [] };
    if (arg === '--rotate') return { mode: 'rotate', keys: KEYS };
    const keys = arg.slice('--rotate='.length).split(',').map((k) => k.trim()).filter(Boolean);
    const unknown = keys.filter((k) => !KEYS.includes(k));
    if (unknown.length || !keys.length) {
        console.error(`Unknown key(s) for --rotate: ${unknown.join(', ') || '(none)'}. Managed keys: ${KEYS.join(', ')}`);
        process.exit(1);
    }
    return { mode: 'rotate', keys };
}

function newSecret() {
    return crypto.randomBytes(48).toString('base64url');
}

function readValues(text) {
    const values = new Map();
    for (const line of text.split(/\r?\n/)) {
        const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
        if (m) values.set(m[1], m[2].replace(/^['"]|['"]$/g, ''));
    }
    return values;
}

function placeholdersFromExample() {
    const set = new Set();
    if (fs.existsSync(EXAMPLE_PATH)) {
        for (const [key, value] of readValues(fs.readFileSync(EXAMPLE_PATH, 'utf8'))) {
            if (KEYS.includes(key) && value) set.add(value);
        }
    }
    return set;
}

function needsValue(value, placeholders) {
    return !value || placeholders.has(value) || value.length < MIN_LENGTH;
}

function setKeys(text, keys) {
    const eol = text.includes('\r\n') ? '\r\n' : '\n';
    const lines = text.split(/\r?\n/);
    const written = new Map();
    for (const key of keys) {
        const value = newSecret();
        const re = new RegExp(`^\\s*${key}\\s*=`);
        const idx = lines.findIndex((l) => re.test(l));
        if (idx >= 0) lines[idx] = `${key}=${value}`;
        else {
            if (lines.length && lines[lines.length - 1] === '') lines.pop();
            lines.push(`${key}=${value}`, '');
        }
        written.set(key, value.length);
    }
    return { text: lines.join(eol), written };
}

function main() {
    const { mode, keys: rotateKeys } = parseArgs(process.argv.slice(2));
    const exists = fs.existsSync(ENV_PATH);
    let base;
    if (exists) {
        base = fs.readFileSync(ENV_PATH, 'utf8');
    } else {
        if (!fs.existsSync(EXAMPLE_PATH)) {
            console.error(`Cannot create .env: ${EXAMPLE_PATH} not found.`);
            process.exit(1);
        }
        base = fs.readFileSync(EXAMPLE_PATH, 'utf8');
    }

    let keys;
    if (mode === 'rotate' && exists) {
        keys = rotateKeys;
    } else {
        const current = readValues(base);
        const placeholders = placeholdersFromExample();
        keys = KEYS.filter((k) => needsValue(current.get(k), placeholders));
    }

    if (!keys.length) {
        console.log(`.env at ${ENV_PATH} already has all secrets. Nothing changed.`);
        console.log(`Use --rotate (all) or --rotate=KEY[,KEY] to replace secrets. Managed: ${KEYS.join(', ')}`);
        return;
    }

    const { text, written } = setKeys(base, keys);
    // Write via a temp file so an interrupted run never leaves a half-written .env.
    const tmp = `${ENV_PATH}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, ENV_PATH);

    const verb = !exists ? 'Created' : mode === 'rotate' ? 'Rotated secrets in' : 'Filled missing secrets in';
    console.log(`${verb} ${ENV_PATH}`);
    for (const [key, len] of written) console.log(`  ${key.padEnd(16)} set (${len} chars)`);
    if (exists && written.has('CA_PASSPHRASE')) {
        console.log('CA_PASSPHRASE changed: generate a new CA with `pnpm ca:generate --force` and re-install it on clients.');
    }
}

main();
