/**
 * Leaf certificates: issue per-host TLS server certificates signed by the root CA,
 * with an in-memory LRU cache.
 *
 * Pure module: no config, no database, no logging.
 */
const crypto = require('crypto');
const net = require('net');
const forge = require('node-forge');
const { randomSerialHex } = require('./ca');

const LEAF_KEY_BITS = 2048;
const MAX_LEAF_VALIDITY_DAYS = 397; // CA/Browser Forum and Apple limit for TLS server certs
const DEFAULT_CACHE_SIZE = 1000;
const BACKDATE_MS = 60 * 60 * 1000; // 1 h, for client clock skew (counted inside the 397 days)
const RENEW_BEFORE_MS = 24 * 60 * 60 * 1000; // re-issue cached certs that expire within a day
const DAY_MS = 24 * 60 * 60 * 1000;

function normalizeHost(hostname) {
    let host = String(hostname == null ? '' : hostname).trim().toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1); // [::1]
    if (host.endsWith('.')) host = host.slice(0, -1);
    return host;
}

class LeafIssuer {
    /**
     * @param {object} opts
     * @param {forge.pki.Certificate} opts.caCert
     * @param {forge.pki.PrivateKey}  opts.caKey
     * @param {number} [opts.cacheSize=1000]   max cached hosts (least recently used are evicted)
     * @param {number} [opts.validityDays=397] capped at 397
     */
    constructor({ caCert, caKey, cacheSize = DEFAULT_CACHE_SIZE, validityDays = MAX_LEAF_VALIDITY_DAYS, keyBits = LEAF_KEY_BITS }) {
        if (!caCert || !caKey) throw new Error('LeafIssuer requires caCert and caKey');
        this.caCert = caCert;
        this.caKey = caKey;
        this.cacheSize = Math.max(1, cacheSize | 0);
        this.validityDays = Math.min(Math.max(1, validityDays), MAX_LEAF_VALIDITY_DAYS);
        this.keyBits = keyBits;
        this.cache = new Map(); // insertion order = LRU order (oldest first)

        const ski = caCert.getExtension('subjectKeyIdentifier');
        this.caKeyId = ski && ski.subjectKeyIdentifier
            ? forge.util.hexToBytes(ski.subjectKeyIdentifier)
            : caCert.generateSubjectKeyIdentifier().getBytes();
    }

    /** Issue a fresh certificate (no cache). */
    issue(hostname, { now = new Date() } = {}) {
        const host = normalizeHost(hostname);
        const isIp = net.isIP(host) !== 0;

        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: this.keyBits,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });

        const cert = forge.pki.createCertificate();
        cert.publicKey = forge.pki.publicKeyFromPem(publicKey);
        cert.serialNumber = randomSerialHex(16);
        cert.validity.notBefore = new Date(now.getTime() - BACKDATE_MS);
        cert.validity.notAfter = new Date(cert.validity.notBefore.getTime() + this.validityDays * DAY_MS);

        const subject = [{ name: 'organizationName', value: 'SentinelProxy' }];
        if (host && host.length <= 64) subject.unshift({ name: 'commonName', value: host }); // CN max 64 chars
        cert.setSubject(subject);
        cert.setIssuer(this.caCert.subject.attributes);
        cert.setExtensions([
            { name: 'basicConstraints', cA: false },
            { name: 'keyUsage', critical: true, digitalSignature: true, keyEncipherment: true },
            { name: 'extKeyUsage', serverAuth: true },
            { name: 'subjectAltName', altNames: [isIp ? { type: 7, ip: host } : { type: 2, value: host }] },
            { name: 'subjectKeyIdentifier' },
            { name: 'authorityKeyIdentifier', keyIdentifier: this.caKeyId }
        ]);
        cert.sign(this.caKey, forge.md.sha256.create());

        return {
            key: privateKey,
            cert: forge.pki.certificateToPem(cert),
            serialNumber: cert.serialNumber,
            validityStart: cert.validity.notBefore.toISOString(),
            validityEnd: cert.validity.notAfter.toISOString()
        };
    }

    /** Return a cached certificate for the host, or issue and cache a new one. */
    getOrIssue(hostname, { now = new Date() } = {}) {
        const host = normalizeHost(hostname);
        const cached = this.cache.get(host);
        if (cached && new Date(cached.validityEnd).getTime() - now.getTime() > RENEW_BEFORE_MS) {
            this.cache.delete(host); // move to most-recently-used position
            this.cache.set(host, cached);
            return { cert: cached, fromCache: true };
        }

        const fresh = this.issue(host, { now });
        this.cache.delete(host);
        this.cache.set(host, fresh);
        while (this.cache.size > this.cacheSize) {
            this.cache.delete(this.cache.keys().next().value); // evict least recently used
        }
        return { cert: fresh, fromCache: false };
    }
}

module.exports = {
    LeafIssuer,
    normalizeHost,
    LEAF_KEY_BITS,
    MAX_LEAF_VALIDITY_DAYS,
    DEFAULT_CACHE_SIZE
};
