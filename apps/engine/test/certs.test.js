/**
 * Certificate tooling tests. Uses only certs/ca.js and certs/leaf.js (no config, no engine start).
 * Run: pnpm test:engine
 */
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const forge = require('node-forge');

const { generateRootCa, loadRootCa, caFilePaths, CaError } = require('../src/certs/ca');
const { LeafIssuer, MAX_LEAF_VALIDITY_DAYS } = require('../src/certs/leaf');

const PASSPHRASE = crypto.randomBytes(48).toString('base64url'); // test-only, never persisted
const DAY_MS = 24 * 60 * 60 * 1000;
let dir;
let generated;

before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-ca-test-'));
    generated = generateRootCa({ dir, passphrase: PASSPHRASE });
});

after(() => {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

test('generateRootCa writes a CA with the required profile', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    assert.equal(generated.certPath, certPath);
    assert.ok(fs.existsSync(certPath) && fs.existsSync(keyPath));

    const cert = forge.pki.certificateFromPem(fs.readFileSync(certPath, 'utf8'));
    assert.equal(cert.subject.getField('CN').value, 'SentinelProxy Local Root CA');
    assert.equal(cert.subject.getField('O').value, 'SentinelProxy');
    assert.equal(cert.publicKey.n.bitLength(), 3072);
    assert.equal(cert.siginfo.algorithmOid, forge.pki.oids.sha256WithRSAEncryption);

    // 16-byte random serial
    assert.equal(cert.serialNumber.length, 32);

    // ~5 years validity
    const years = (cert.validity.notAfter - cert.validity.notBefore) / (365.25 * DAY_MS);
    assert.ok(years > 4.99 && years < 5.01, `validity ${years} years`);

    const bc = cert.getExtension('basicConstraints');
    assert.equal(bc.critical, true);
    assert.equal(bc.cA, true);
    assert.equal(bc.pathLenConstraint, 0);
    const ku = cert.getExtension('keyUsage');
    assert.equal(ku.critical, true);
    assert.equal(ku.keyCertSign, true);
    assert.equal(ku.cRLSign, true);
    assert.ok(cert.getExtension('subjectKeyIdentifier'));

    // Node/OpenSSL agree it is a CA and the fingerprint matches
    const x509 = new crypto.X509Certificate(fs.readFileSync(certPath));
    assert.equal(x509.ca, true);
    assert.equal(x509.fingerprint256, generated.fingerprint256);
});

test('CA private key is stored as encrypted PKCS#8', () => {
    const keyPem = fs.readFileSync(caFilePaths(dir).keyPath, 'utf8');
    assert.match(keyPem, /^-----BEGIN ENCRYPTED PRIVATE KEY-----/);
    assert.doesNotMatch(keyPem, /BEGIN (RSA )?PRIVATE KEY/);
    assert.throws(() => crypto.createPrivateKey(keyPem), 'key must not load without a passphrase');
});

test('generateRootCa refuses to overwrite unless force', () => {
    assert.throws(() => generateRootCa({ dir, passphrase: PASSPHRASE }), (err) => err instanceof CaError && err.code === 'CA_EXISTS');
});

test('loadRootCa decrypts with the right passphrase', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
    assert.equal(ca.fingerprint256, generated.fingerprint256);
    assert.equal(ca.key.n.compareTo(ca.cert.publicKey.n), 0);
});

test('loadRootCa fails cleanly with a wrong passphrase', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    assert.throws(
        () => loadRootCa({ certPath, keyPath, passphrase: `${PASSPHRASE}-wrong` }),
        (err) => err instanceof CaError && err.code === 'CA_KEY_DECRYPT_FAILED' && !err.message.includes(PASSPHRASE)
    );
});

test('loadRootCa fails cleanly when files are missing', () => {
    assert.throws(
        () => loadRootCa({ certPath: path.join(dir, 'nope.crt'), keyPath: path.join(dir, 'nope.key'), passphrase: PASSPHRASE }),
        (err) => err instanceof CaError && err.code === 'CA_MISSING'
    );
});

test('loadRootCa rejects an unencrypted key', () => {
    const plainDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-ca-plain-'));
    try {
        const { certPath, keyPath } = caFilePaths(dir);
        const plainKey = crypto.createPrivateKey({ key: fs.readFileSync(keyPath), passphrase: PASSPHRASE })
            .export({ type: 'pkcs8', format: 'pem' });
        const plainKeyPath = path.join(plainDir, 'plain.key');
        fs.writeFileSync(plainKeyPath, plainKey);
        assert.throws(
            () => loadRootCa({ certPath, keyPath: plainKeyPath, passphrase: PASSPHRASE }),
            (err) => err instanceof CaError && err.code === 'CA_KEY_NOT_ENCRYPTED'
        );
    } finally {
        fs.rmSync(plainDir, { recursive: true, force: true });
    }
});

for (const host of ['example.com', '192.168.1.10']) {
    test(`leaf for ${host} chains to the CA with correct SAN / EKU / validity`, () => {
        const { certPath, keyPath } = caFilePaths(dir);
        const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
        const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key });
        const leafPem = issuer.issue(host);
        const leaf = forge.pki.certificateFromPem(leafPem.cert);

        // Chain verification (throws on failure)
        const store = forge.pki.createCaStore([ca.cert]);
        assert.equal(forge.pki.verifyCertificateChain(store, [leaf]), true);
        // Independent check with Node/OpenSSL
        const x509Leaf = new crypto.X509Certificate(leafPem.cert);
        assert.equal(x509Leaf.checkIssued(new crypto.X509Certificate(ca.certPem)), true);
        assert.equal(x509Leaf.verify(new crypto.X509Certificate(ca.certPem).publicKey), true);
        assert.equal(x509Leaf.ca, false);

        // SubjectAltName: DNS for names, IP for addresses
        const san = leaf.getExtension('subjectAltName');
        assert.equal(san.altNames.length, 1);
        if (host === '192.168.1.10') {
            assert.equal(san.altNames[0].type, 7);
            assert.equal(san.altNames[0].ip, host);
            assert.equal(x509Leaf.subjectAltName, `IP Address:${host}`);
            assert.equal(x509Leaf.checkIP(host), host);
        } else {
            assert.equal(san.altNames[0].type, 2);
            assert.equal(san.altNames[0].value, host);
            assert.equal(x509Leaf.subjectAltName, `DNS:${host}`);
            assert.equal(x509Leaf.checkHost(host), host);
        }

        // Extended key usage: serverAuth only; key usage: digitalSignature + keyEncipherment
        const eku = leaf.getExtension('extKeyUsage');
        assert.equal(eku.serverAuth, true);
        assert.ok(!eku.clientAuth);
        const ku = leaf.getExtension('keyUsage');
        assert.equal(ku.digitalSignature, true);
        assert.equal(ku.keyEncipherment, true);
        assert.ok(!ku.keyCertSign);

        // Validity: currently valid and at most 397 days
        const now = Date.now();
        assert.ok(leaf.validity.notBefore.getTime() <= now && now < leaf.validity.notAfter.getTime());
        const days = (leaf.validity.notAfter - leaf.validity.notBefore) / DAY_MS;
        assert.ok(days <= MAX_LEAF_VALIDITY_DAYS, `validity ${days} days`);

        // Random 16-byte serial, issued by our CA
        assert.equal(leaf.serialNumber.length, 32);
        assert.equal(leaf.issuer.getField('CN').value, 'SentinelProxy Local Root CA');

        // The private key matches the certificate
        const keyObj = crypto.createPrivateKey(leafPem.key);
        assert.equal(x509Leaf.checkPrivateKey(keyObj), true);
    });
}

test('leaf serial numbers are unique', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
    const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key });
    const serials = new Set(['a.test', 'b.test', 'c.test'].map((h) => issuer.issue(h).serialNumber));
    assert.equal(serials.size, 3);
});

test('leaf cache returns cached certs and evicts least recently used', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
    const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key, cacheSize: 2 });

    const a1 = issuer.getOrIssue('a.test');
    assert.equal(a1.fromCache, false);
    const a2 = issuer.getOrIssue('A.TEST.'); // normalized to the same host
    assert.equal(a2.fromCache, true);
    assert.equal(a2.cert.serialNumber, a1.cert.serialNumber);

    issuer.getOrIssue('b.test');
    issuer.getOrIssue('a.test'); // a is now most recently used
    issuer.getOrIssue('c.test'); // evicts b (least recently used)
    assert.equal(issuer.cache.size, 2);
    assert.ok(issuer.cache.has('a.test'));
    assert.ok(!issuer.cache.has('b.test'));
    assert.ok(issuer.cache.has('c.test'));
});

for (const host of ['example.com', '192.168.1.10']) {
    test(`real TLS handshake trusting only the new CA succeeds for ${host}`, async () => {
        const tls = require('node:tls');
        const { certPath, keyPath } = caFilePaths(dir);
        const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
        const leaf = new LeafIssuer({ caCert: ca.cert, caKey: ca.key }).issue(host);

        const server = tls.createServer({ key: leaf.key, cert: leaf.cert }, (socket) => socket.end('ok'));
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        try {
            const authorized = await new Promise((resolve, reject) => {
                const isIp = require('node:net').isIP(host) !== 0;
                const client = tls.connect({
                    host: '127.0.0.1',
                    port: server.address().port,
                    ca: [ca.certPem], // trust only our CA
                    ...(isIp ? {} : { servername: host }),
                    checkServerIdentity: (_name, cert) => tls.checkServerIdentity(host, cert)
                }, () => { resolve(client.authorized); client.end(); });
                client.on('error', reject);
            });
            assert.equal(authorized, true);
        } finally {
            server.close();
        }
    });
}

test('leaf validity is capped at 397 days', () => {
    const { certPath, keyPath } = caFilePaths(dir);
    const ca = loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
    const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key, validityDays: 3650 });
    const leaf = forge.pki.certificateFromPem(issuer.issue('long.test').cert);
    assert.ok((leaf.validity.notAfter - leaf.validity.notBefore) / DAY_MS <= MAX_LEAF_VALIDITY_DAYS);
});
