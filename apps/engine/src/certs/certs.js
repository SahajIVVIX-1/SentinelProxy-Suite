/**
 * Engine-facing certificate API.
 *
 * Loads the SentinelProxy root CA (data/certs/root/sentinel-root-ca.*) once at startup and
 * issues per-host leaf certificates. If the CA is missing or cannot be decrypted, the engine
 * exits with instructions. It never generates or replaces a CA by itself.
 */
const { PATHS, CA_PASSPHRASE } = require('../config/config');
const db = require('../storage/database');
const { loadRootCa } = require('./ca');
const { LeafIssuer } = require('./leaf');

function loadCaOrExit() {
    try {
        const ca = loadRootCa({ certPath: PATHS.ROOT_CA_CERT, keyPath: PATHS.ROOT_CA_KEY, passphrase: CA_PASSPHRASE });
        console.log(`🔐 [SentinelProxy] Root CA loaded: ${PATHS.ROOT_CA_CERT}`);
        console.log(`   SHA-256 fingerprint: ${ca.fingerprint256}`);
        return ca;
    } catch (err) {
        console.error(`❌ [SentinelProxy] Cannot load the root CA (${err.code || 'ERROR'}): ${err.message}`);
        console.error(`   Expected: ${PATHS.ROOT_CA_CERT}`);
        console.error(`             ${PATHS.ROOT_CA_KEY} (encrypted with CA_PASSPHRASE from .env)`);
        console.error('   Fix: run `pnpm ca:generate` (add --force to replace an existing CA), then install the new CA on clients.');
        console.error('   See docs/certificates.md.');
        process.exit(1);
    }
}

const ca = loadCaOrExit();
const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key });

/**
 * Get a TLS certificate for `hostname` (cached per host, LRU-capped).
 * Every call, including cache hits, is recorded in cert_logs (same behaviour as v1).
 * @returns {{key: string, cert: string, serialNumber: string, validityStart: string, validityEnd: string}}
 */
function generateCertificate(hostname, clientIp = null) {
    const { cert, fromCache } = issuer.getOrIssue(hostname);
    db.certLogInsert(hostname, cert.serialNumber, cert.validityStart, cert.validityEnd, fromCache, clientIp)
        .catch((err) => console.error('Cert log error:', err));
    return cert;
}

module.exports = {
    generateCertificate
};
