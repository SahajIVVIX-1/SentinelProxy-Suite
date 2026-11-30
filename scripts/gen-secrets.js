#!/usr/bin/env node
/**
 * Generate the engine's required secrets into <repo>/.env.
 *
 *   pnpm secrets:generate            # create .env from .env.example if it does not exist
 *   pnpm secrets:generate --rotate   # replace CA_PASSPHRASE, SESSION_SECRET, JWT_SECRET in an existing .env
 *
 * Each secret is crypto.randomBytes(48) encoded as base64url (64 chars). All other keys,
 * comments and line endings in .env are kept as they are. Secret values are never printed.
 *
 * NOTE: rotating CA_PASSPHRASE makes the current encrypted CA key unreadable. Regenerate the CA
 * afterwards (`pnpm ca:generate --force`) and re-install it on clients.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const ENV_PATH = path.join(ROOT, '.env');
const EXAMPLE_PATH = path.join(ROOT, '.env.example');
const KEYS = ['CA_PASSPHRASE', 'SESSION_SECRET', 'JWT_SECRET'];

const rotate = process.argv.includes('--rotate');

function newSecret() {
    return crypto.randomBytes(48).toString('base64url');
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
    let base;
    if (fs.existsSync(ENV_PATH)) {
        if (!rotate) {
            console.log(`.env already exists at ${ENV_PATH}. Nothing changed.`);
            console.log('Use `pnpm secrets:generate --rotate` to replace CA_PASSPHRASE, SESSION_SECRET and JWT_SECRET.');
            return;
        }
        base = fs.readFileSync(ENV_PATH, 'utf8');
    } else {
        if (!fs.existsSync(EXAMPLE_PATH)) {
            console.error(`Cannot create .env: ${EXAMPLE_PATH} not found.`);
            process.exit(1);
        }
        base = fs.readFileSync(EXAMPLE_PATH, 'utf8');
    }

    const { text, written } = setKeys(base, KEYS);
    // Write via a temp file so an interrupted run never leaves a half-written .env.
    const tmp = `${ENV_PATH}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, ENV_PATH);

    console.log(`${rotate ? 'Rotated' : 'Created'} ${ENV_PATH}`);
    for (const [key, len] of written) console.log(`  ${key.padEnd(15)} set (${len} chars)`);
    if (rotate) console.log('CA_PASSPHRASE changed: generate a new CA with `pnpm ca:generate` (add --force to replace an existing one) and re-install it on clients.');
}

main();
