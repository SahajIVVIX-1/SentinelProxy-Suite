const fs = require('fs');
const path = require('path');

// Repo root: apps/engine/src/config -> ../../../.. (independent of the current working directory)
const ROOT_DIR = path.resolve(__dirname, '..', '..', '..', '..');
require('dotenv').config({ path: path.join(ROOT_DIR, '.env'), quiet: true });

// Runtime data lives in <repo>/data unless DATA_DIR overrides it (relative values resolve against the repo root).
const DATA_DIR = path.resolve(ROOT_DIR, process.env.DATA_DIR || 'data');
// Built dashboard (pnpm build:web) and engine-owned templates
const WEB_DIST_DIR = path.join(ROOT_DIR, 'apps', 'web', 'dist');
const ENGINE_SRC_DIR = path.resolve(__dirname, '..');

// ---- Required secrets -------------------------------------------------------
// Each must be set in <repo>/.env, be at least MIN_SECRET_LENGTH characters, and
// not be a template placeholder. Generate them with `pnpm secrets:generate`.
const REQUIRED_SECRETS = ['CA_PASSPHRASE', 'SESSION_SECRET', 'JWT_SECRET'];
const MIN_SECRET_LENGTH = 32;

// Placeholder values from .env.example (read from the file when present) plus legacy template defaults.
function loadPlaceholders() {
    const placeholders = new Set(['your-ca-passphrase-here', 'your-session-secret-here', 'your-jwt-secret-here',
        'change-this-secret', 'change-this-jwt-secret']);
    try {
        const example = fs.readFileSync(path.join(ROOT_DIR, '.env.example'), 'utf8');
        for (const line of example.split(/\r?\n/)) {
            const match = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
            if (match && REQUIRED_SECRETS.includes(match[1]) && match[2]) placeholders.add(match[2].replace(/^['"]|['"]$/g, ''));
        }
    } catch (err) {
        void err; // .env.example is optional at runtime
    }
    return placeholders;
}

function requireSecrets() {
    const placeholders = loadPlaceholders();
    const problems = [];
    const values = {};
    for (const name of REQUIRED_SECRETS) {
        const value = process.env[name];
        if (!value || !value.trim()) problems.push(`${name} is missing`);
        else if (placeholders.has(value.trim())) problems.push(`${name} is still the placeholder from .env.example`);
        else if (value.length < MIN_SECRET_LENGTH) problems.push(`${name} is too short (${value.length} chars, minimum ${MIN_SECRET_LENGTH})`);
        values[name] = value;
    }
    if (problems.length) {
        console.error('❌ [SentinelProxy] Refusing to start: insecure or missing secrets in .env');
        problems.forEach((p) => console.error(`   - ${p}`));
        console.error(`   .env location: ${path.join(ROOT_DIR, '.env')}`);
        console.error('   Fix: run `pnpm secrets:generate` (new .env) or `pnpm secrets:generate --rotate` (replace these keys).');
        process.exit(1);
    }
    return values;
}

const SECRETS = requireSecrets();

// Dashboard hostname (served by the local DNS server and accepted as a dashboard Host header)
const DASHBOARD_HOSTNAME = (process.env.DASHBOARD_HOSTNAME || 'sentinel.local').trim().toLowerCase();

const DASHBOARD_ALLOWED_HOSTS = (process.env.DASHBOARD_ALLOWED_HOSTS || '')
    .split(',')
    .map((host) => host.trim())
    .filter(Boolean);

module.exports = {
	

    // Server Config
    PORT: 5309,
    HOST: '0.0.0.0',
    DASHBOARD_HOSTNAME,
    REVERSE_DNS_HOSTNAME: process.env.REVERSE_DNS_HOSTNAME || 'DNS.Chakhdi.local',
    DASHBOARD_ALLOWED_HOSTS: [
        DASHBOARD_HOSTNAME,
        'localhost',
        '127.0.0.1',
        ...DASHBOARD_ALLOWED_HOSTS
    ],
    ALLOW_PRIVATE_IP_DASHBOARD: process.env.ALLOW_PRIVATE_IP_DASHBOARD === 'true',

    // DNS Config
    DNS_PORT: 53,

    // File Paths
    PATHS: {
        ROOT: ROOT_DIR,
        DATA: DATA_DIR,
        PUBLIC: WEB_DIST_DIR,
        ERROR_PAGE: path.join(ENGINE_SRC_DIR, 'proxy', 'templates', 'error.html'),
        BLOCKLIST_DIR: path.join(DATA_DIR, 'blocklist'),
        BLOCKLIST_PROXY_DIR: path.join(DATA_DIR, 'blocklist', 'proxy'),
        BLOCKLIST_DNS_DIR: path.join(DATA_DIR, 'blocklist', 'dns'),
        BLOCKLIST_PROXY_MANUAL: path.join(DATA_DIR, 'blocklist', 'proxy', 'blocklist.txt'),
        BLOCKLIST_DNS_MANUAL: path.join(DATA_DIR, 'blocklist', 'dns', 'blocklist.txt'),
        DNS_DIR: path.join(DATA_DIR, 'dns'),
        DNS_LOGS_DIR: path.join(DATA_DIR, 'dns', 'logs'),
        DNS_CONFIG: path.join(DATA_DIR, 'dns', 'config.json'),
        DNS_CUSTOM_UPSTREAMS: path.join(DATA_DIR, 'dns', 'custom-upstreams.txt'),
        DNS_POLICIES: path.join(DATA_DIR, 'dns', 'policies.json'),
        DNS_ADAPTIVE: path.join(DATA_DIR, 'dns', 'adaptive-suggestions.json'),
        PRIVACY_SHIELD: path.join(DATA_DIR, 'privacy-shield.json'),
        HEALTH_STATE: path.join(DATA_DIR, 'health.json'),
        NAMESERVERS_CSV: path.join(DATA_DIR, 'dns', 'nameservers-all.csv'),
        PROXY_LOGS_DIR: path.join(DATA_DIR, 'proxy-logs'),
        AUDIT_LOGS_DIR: path.join(DATA_DIR, 'audit-logs'),
        CERTS_DIR: path.join(DATA_DIR, 'certs'),
        ROOT_CA_DIR: path.join(DATA_DIR, 'certs', 'root'),
        ROOT_CA_CERT: path.join(DATA_DIR, 'certs', 'root', 'sentinel-root-ca.crt'),
        ROOT_CA_KEY: path.join(DATA_DIR, 'certs', 'root', 'sentinel-root-ca.key'),
        USERS_FILE: path.join(DATA_DIR, 'users.json')
    },

    // Security - secrets come only from the environment (.env); validated at load, see requireSecrets()
    CA_PASSPHRASE: SECRETS.CA_PASSPHRASE,
    SESSION_SECRET: SECRETS.SESSION_SECRET,
    JWT_SECRET: SECRETS.JWT_SECRET,
    ADMIN_INITIAL_USERNAME: process.env.ADMIN_INITIAL_USERNAME || '',
    ADMIN_INITIAL_PASSWORD: process.env.ADMIN_INITIAL_PASSWORD || '',
    DASHBOARD_HTTPS: true,
    DASHBOARD_HTTPS_PORT: parseInt(process.env.DASHBOARD_HTTPS_PORT || '443', 10),

    // Access Control
    ALLOWLIST_TTL_MS: parseInt(process.env.ALLOWLIST_TTL_MS || '120000', 10),
    HEARTBEAT_INTERVAL_MS: parseInt(process.env.HEARTBEAT_INTERVAL_MS || '30000', 10),

    // Logging
    MAX_LOG_ENTRIES: 1000
};
