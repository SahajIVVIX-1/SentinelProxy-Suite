/**
 * Root CA: create and load the SentinelProxy local root CA.
 *
 * Pure module: no config, no process.exit, no logging. Callers decide what to do with errors.
 * Key generation and encryption use Node's crypto (native, OpenSSL); certificate construction
 * and signing use node-forge.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const forge = require('node-forge');

const CA_FILE_BASENAME = 'sentinel-root-ca';
const CA_KEY_BITS = 3072;
const CA_VALIDITY_YEARS = 5;
const CA_SUBJECT = [
    { name: 'commonName', value: 'SentinelProxy Local Root CA' },
    { name: 'organizationName', value: 'SentinelProxy' }
];
// Encrypted PKCS#8 (PBES2, PBKDF2 + AES-256-CBC).
const KEY_CIPHER = 'aes-256-cbc';

class CaError extends Error {
    constructor(code, message) {
        super(message);
        this.name = 'CaError';
        this.code = code;
    }
}

/** Random positive serial number as a hex string (RFC 5280: positive, at most 20 octets). */
function randomSerialHex(bytes = 16) {
    const buf = crypto.randomBytes(bytes);
    buf[0] &= 0x7f; // keep it positive in DER
    if (buf[0] === 0) buf[0] = 0x01; // and keep the full length (no leading zero octet)
    return buf.toString('hex');
}

function caFilePaths(dir) {
    return {
        certPath: path.join(dir, `${CA_FILE_BASENAME}.crt`),
        keyPath: path.join(dir, `${CA_FILE_BASENAME}.key`)
    };
}

function fingerprints(certPem) {
    const x509 = new crypto.X509Certificate(certPem);
    return { fingerprint256: x509.fingerprint256, fingerprint1: x509.fingerprint };
}

function requirePassphrase(passphrase) {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
        throw new CaError('CA_NO_PASSPHRASE', 'A non-empty CA passphrase is required.');
    }
}

/**
 * Create a new root CA in `dir` (sentinel-root-ca.crt + encrypted sentinel-root-ca.key).
 * Refuses to overwrite existing files unless `force` is true.
 */
function generateRootCa({ dir, passphrase, force = false, now = new Date(), keyBits = CA_KEY_BITS }) {
    requirePassphrase(passphrase);
    const { certPath, keyPath } = caFilePaths(dir);

    const existing = [certPath, keyPath].filter((p) => fs.existsSync(p));
    if (existing.length && !force) {
        throw new CaError('CA_EXISTS', `Refusing to overwrite existing CA file(s): ${existing.join(', ')}. Re-run with --force to replace them.`);
    }

    const { publicKey, privateKey: encryptedKeyPem } = crypto.generateKeyPairSync('rsa', {
        modulusLength: keyBits,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: KEY_CIPHER, passphrase }
    });
    // Sign with the key we just encrypted (decrypting it also proves the round trip works).
    const signingKey = forge.pki.privateKeyFromPem(
        crypto.createPrivateKey({ key: encryptedKeyPem, format: 'pem', passphrase }).export({ type: 'pkcs8', format: 'pem' })
    );

    const cert = forge.pki.createCertificate();
    cert.publicKey = forge.pki.publicKeyFromPem(publicKey);
    cert.serialNumber = randomSerialHex(16);
    cert.validity.notBefore = new Date(now.getTime() - 5 * 60 * 1000); // small backdate for clock skew
    cert.validity.notAfter = new Date(cert.validity.notBefore.getTime());
    cert.validity.notAfter.setUTCFullYear(cert.validity.notAfter.getUTCFullYear() + CA_VALIDITY_YEARS);
    cert.setSubject(CA_SUBJECT);
    cert.setIssuer(CA_SUBJECT);
    cert.setExtensions([
        { name: 'basicConstraints', critical: true, cA: true, pathLenConstraint: 0 },
        { name: 'keyUsage', critical: true, keyCertSign: true, cRLSign: true },
        { name: 'subjectKeyIdentifier' }
    ]);
    cert.sign(signingKey, forge.md.sha256.create());
    const certPem = forge.pki.certificateToPem(cert);

    // Write both via temp files, then rename, so a failure never leaves a half-written pair.
    fs.mkdirSync(dir, { recursive: true });
    const tmpKey = `${keyPath}.tmp-${process.pid}`;
    const tmpCert = `${certPath}.tmp-${process.pid}`;
    try {
        fs.writeFileSync(tmpKey, encryptedKeyPem, { mode: 0o600 });
        fs.writeFileSync(tmpCert, certPem, { mode: 0o644 });
        fs.renameSync(tmpKey, keyPath);
        fs.renameSync(tmpCert, certPath);
    } finally {
        for (const tmp of [tmpKey, tmpCert]) if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    }

    return { certPath, keyPath, certPem, serialNumber: cert.serialNumber, ...fingerprints(certPem) };
}

/**
 * Load the root CA. Throws CaError with a specific `code` when anything is wrong:
 * CA_MISSING, CA_KEY_NOT_ENCRYPTED, CA_KEY_DECRYPT_FAILED, CA_CERT_INVALID,
 * CA_KEY_MISMATCH, CA_NOT_A_CA, CA_NOT_YET_VALID, CA_EXPIRED.
 * Returns forge objects ready for signing leaves.
 */
function loadRootCa({ certPath, keyPath, passphrase, now = new Date() }) {
    requirePassphrase(passphrase);
    const missing = [certPath, keyPath].filter((p) => !fs.existsSync(p));
    if (missing.length) throw new CaError('CA_MISSING', `Root CA file(s) not found: ${missing.join(', ')}`);

    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');

    if (!keyPem.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----')) {
        throw new CaError('CA_KEY_NOT_ENCRYPTED', `Root CA key is not an encrypted PKCS#8 key: ${keyPath}`);
    }

    let keyObject;
    try {
        keyObject = crypto.createPrivateKey({ key: keyPem, format: 'pem', passphrase });
    } catch (err) {
        throw new CaError('CA_KEY_DECRYPT_FAILED', `Cannot decrypt the root CA key with CA_PASSPHRASE (wrong passphrase or corrupt key): ${keyPath}`);
    }

    let cert;
    try {
        cert = forge.pki.certificateFromPem(certPem);
    } catch (err) {
        throw new CaError('CA_CERT_INVALID', `Cannot parse the root CA certificate: ${certPath} (${err.message})`);
    }

    const key = forge.pki.privateKeyFromPem(keyObject.export({ type: 'pkcs8', format: 'pem' }));
    if (key.n.compareTo(cert.publicKey.n) !== 0 || key.e.compareTo(cert.publicKey.e) !== 0) {
        throw new CaError('CA_KEY_MISMATCH', 'Root CA key does not match the root CA certificate.');
    }

    const bc = cert.getExtension('basicConstraints');
    if (!bc || !bc.cA) throw new CaError('CA_NOT_A_CA', 'Root CA certificate is not a CA (basicConstraints cA=false).');
    if (now < cert.validity.notBefore) throw new CaError('CA_NOT_YET_VALID', `Root CA is not valid until ${cert.validity.notBefore.toISOString()}.`);
    if (now > cert.validity.notAfter) throw new CaError('CA_EXPIRED', `Root CA expired on ${cert.validity.notAfter.toISOString()}.`);

    return { cert, key, certPem, ...fingerprints(certPem) };
}

module.exports = {
    CA_FILE_BASENAME,
    CA_KEY_BITS,
    CA_VALIDITY_YEARS,
    CA_SUBJECT,
    CaError,
    caFilePaths,
    generateRootCa,
    loadRootCa,
    randomSerialHex
};
