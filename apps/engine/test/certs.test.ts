/** Certificate tooling (ported 1:1 from the v1 engine's 14 node:test cases, now async). */
import { createPrivateKey, randomBytes, X509Certificate } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { isIP, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import forge from "node-forge";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CaError, caFilePaths, generateRootCa, loadRootCa, type GeneratedCa } from "../src/certs/ca.js";
import { LeafIssuer, MAX_LEAF_VALIDITY_DAYS } from "../src/certs/leaf.js";

const PASSPHRASE = randomBytes(48).toString("base64url"); // test-only, never persisted
const DAY_MS = 24 * 60 * 60 * 1000;
let dir: string;
let generated: GeneratedCa;

const load = () => {
    const { certPath, keyPath } = caFilePaths(dir);
    return loadRootCa({ certPath, keyPath, passphrase: PASSPHRASE });
};

beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "sentinel-ca-test-"));
    generated = await generateRootCa({ dir, passphrase: PASSPHRASE });
}, 60_000);

afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
});

describe("root CA and leaf certificates", () => {
    it("generateRootCa writes a CA with the required profile", () => {
        const { certPath, keyPath } = caFilePaths(dir);
        expect(generated.certPath).toBe(certPath);
        expect(existsSync(certPath) && existsSync(keyPath)).toBe(true);
        const cert = forge.pki.certificateFromPem(readFileSync(certPath, "utf8"));
        expect(cert.subject.getField("CN").value).toBe("SentinelProxy Local Root CA");
        expect(cert.subject.getField("O").value).toBe("SentinelProxy");
        expect((cert.publicKey as forge.pki.rsa.PublicKey).n.bitLength()).toBe(3072);
        expect(cert.siginfo.algorithmOid).toBe(forge.pki.oids.sha256WithRSAEncryption);
        expect(cert.serialNumber).toHaveLength(32);
        const years =
            (cert.validity.notAfter.getTime() - cert.validity.notBefore.getTime()) / (365.25 * DAY_MS);
        expect(years).toBeGreaterThan(4.99);
        expect(years).toBeLessThan(5.01);
        const bc = cert.getExtension("basicConstraints") as {
            critical: boolean;
            cA: boolean;
            pathLenConstraint: number;
        };
        expect(bc).toMatchObject({ critical: true, cA: true, pathLenConstraint: 0 });
        const ku = cert.getExtension("keyUsage") as {
            critical: boolean;
            keyCertSign: boolean;
            cRLSign: boolean;
        };
        expect(ku).toMatchObject({ critical: true, keyCertSign: true, cRLSign: true });
        expect(cert.getExtension("subjectKeyIdentifier")).toBeTruthy();
        const x509 = new X509Certificate(readFileSync(certPath));
        expect(x509.ca).toBe(true);
        expect(x509.fingerprint256).toBe(generated.fingerprint256);
    });

    it("stores the CA private key as encrypted PKCS#8", () => {
        const keyPem = readFileSync(caFilePaths(dir).keyPath, "utf8");
        expect(keyPem).toMatch(/^-----BEGIN ENCRYPTED PRIVATE KEY-----/);
        expect(keyPem).not.toMatch(/BEGIN (RSA )?PRIVATE KEY/);
        expect(() => createPrivateKey(keyPem)).toThrow(/error|passphrase/i);
    });

    it("refuses to overwrite unless force", async () => {
        await expect(generateRootCa({ dir, passphrase: PASSPHRASE })).rejects.toMatchObject({
            code: "CA_EXISTS",
        });
    });

    it("loads with the right passphrase", async () => {
        const ca = await load();
        expect(ca.fingerprint256).toBe(generated.fingerprint256);
        expect(ca.key.n.compareTo((ca.cert.publicKey as forge.pki.rsa.PublicKey).n)).toBe(0);
    });

    it("fails cleanly with a wrong passphrase (and never echoes it)", async () => {
        const { certPath, keyPath } = caFilePaths(dir);
        const err = await loadRootCa({ certPath, keyPath, passphrase: `${PASSPHRASE}-wrong` }).catch(
            (e: unknown) => e,
        );
        expect(err).toBeInstanceOf(CaError);
        expect((err as CaError).code).toBe("CA_KEY_DECRYPT_FAILED");
        expect((err as CaError).message).not.toContain(PASSPHRASE);
    });

    it("fails cleanly when files are missing", async () => {
        await expect(
            loadRootCa({
                certPath: path.join(dir, "nope.crt"),
                keyPath: path.join(dir, "nope.key"),
                passphrase: PASSPHRASE,
            }),
        ).rejects.toMatchObject({ code: "CA_MISSING" });
    });

    it("rejects an unencrypted key", async () => {
        const plainDir = mkdtempSync(path.join(tmpdir(), "sentinel-ca-plain-"));
        try {
            const { certPath, keyPath } = caFilePaths(dir);
            const plainKey = createPrivateKey({ key: readFileSync(keyPath), passphrase: PASSPHRASE }).export({
                type: "pkcs8",
                format: "pem",
            });
            const plainKeyPath = path.join(plainDir, "plain.key");
            writeFileSync(plainKeyPath, plainKey);
            await expect(
                loadRootCa({ certPath, keyPath: plainKeyPath, passphrase: PASSPHRASE }),
            ).rejects.toMatchObject({
                code: "CA_KEY_NOT_ENCRYPTED",
            });
        } finally {
            rmSync(plainDir, { recursive: true, force: true });
        }
    });

    for (const host of ["example.com", "192.168.1.10"]) {
        it(`leaf for ${host} chains to the CA with correct SAN / EKU / validity`, async () => {
            const ca = await load();
            const leafPem = await new LeafIssuer({ caCert: ca.cert, caKey: ca.key }).issue(host);
            const leaf = forge.pki.certificateFromPem(leafPem.cert);
            const store = forge.pki.createCaStore([ca.cert]);
            expect(forge.pki.verifyCertificateChain(store, [leaf])).toBe(true);
            const x509Leaf = new X509Certificate(leafPem.cert);
            const x509Ca = new X509Certificate(ca.certPem);
            expect(x509Leaf.checkIssued(x509Ca)).toBe(true);
            expect(x509Leaf.verify(x509Ca.publicKey)).toBe(true);
            expect(x509Leaf.ca).toBe(false);

            const san = leaf.getExtension("subjectAltName") as {
                altNames: Array<{ type: number; ip?: string; value?: string }>;
            };
            expect(san.altNames).toHaveLength(1);
            const ipHost = isIP(host) !== 0;
            expect(san.altNames[0]).toMatchObject(ipHost ? { type: 7, ip: host } : { type: 2, value: host });
            expect(x509Leaf.subjectAltName).toBe(ipHost ? `IP Address:${host}` : `DNS:${host}`);
            expect(ipHost ? x509Leaf.checkIP(host) : x509Leaf.checkHost(host)).toBe(host);
            const eku = leaf.getExtension("extKeyUsage") as { serverAuth?: boolean; clientAuth?: boolean };
            expect(eku.serverAuth).toBe(true);
            expect(eku.clientAuth).toBeFalsy();
            const ku = leaf.getExtension("keyUsage") as {
                digitalSignature: boolean;
                keyEncipherment: boolean;
                keyCertSign?: boolean;
            };
            expect(ku.digitalSignature && ku.keyEncipherment).toBe(true);
            expect(ku.keyCertSign).toBeFalsy();

            const now = Date.now();
            expect(leaf.validity.notBefore.getTime() <= now && now < leaf.validity.notAfter.getTime()).toBe(
                true,
            );
            expect(
                (leaf.validity.notAfter.getTime() - leaf.validity.notBefore.getTime()) / DAY_MS,
            ).toBeLessThanOrEqual(MAX_LEAF_VALIDITY_DAYS);
            expect(leaf.serialNumber).toHaveLength(32);
            expect(leaf.issuer.getField("CN").value).toBe("SentinelProxy Local Root CA");
            expect(x509Leaf.checkPrivateKey(createPrivateKey(leafPem.key))).toBe(true);
        });
    }

    it("leaf serial numbers are unique", async () => {
        const ca = await load();
        const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key });
        const certs = await Promise.all(["a.test", "b.test", "c.test"].map((h) => issuer.issue(h)));
        expect(new Set(certs.map((c) => c.serialNumber)).size).toBe(3);
    });

    it("leaf cache returns cached certs, shares in-flight issuance, and evicts least recently used", async () => {
        const ca = await load();
        const issuer = new LeafIssuer({ caCert: ca.cert, caKey: ca.key, cacheSize: 2 });
        const [a1, a1b] = await Promise.all([issuer.getOrIssue("a.test"), issuer.getOrIssue("a.test")]);
        expect(a1.fromCache).toBe(false);
        expect(a1b.cert.serialNumber).toBe(a1.cert.serialNumber); // one issuance for concurrent requests
        const a2 = await issuer.getOrIssue("A.TEST.");
        expect(a2.fromCache).toBe(true);
        expect(a2.cert.serialNumber).toBe(a1.cert.serialNumber);
        await issuer.getOrIssue("b.test");
        await issuer.getOrIssue("a.test");
        await issuer.getOrIssue("c.test"); // evicts b
        expect(issuer.cache.size).toBe(2);
        expect([...issuer.cache.keys()].sort()).toEqual(["a.test", "c.test"]);
    });

    for (const host of ["example.com", "192.168.1.10"]) {
        it(`real TLS handshake trusting only the CA succeeds for ${host}`, async () => {
            const ca = await load();
            const leaf = await new LeafIssuer({ caCert: ca.cert, caKey: ca.key }).issue(host);
            const server = tls.createServer({ key: leaf.key, cert: leaf.cert }, (socket) => socket.end("ok"));
            await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
            try {
                const authorized = await new Promise<boolean>((resolve, reject) => {
                    const client = tls.connect(
                        {
                            host: "127.0.0.1",
                            port: (server.address() as AddressInfo).port,
                            ca: [ca.certPem],
                            ...(isIP(host) ? {} : { servername: host }),
                            checkServerIdentity: (_name, cert) => tls.checkServerIdentity(host, cert),
                        },
                        () => {
                            resolve(client.authorized);
                            client.end();
                        },
                    );
                    client.on("error", reject);
                });
                expect(authorized).toBe(true);
            } finally {
                server.close();
            }
        });
    }

    it("caps leaf validity at 397 days", async () => {
        const ca = await load();
        const issued = await new LeafIssuer({ caCert: ca.cert, caKey: ca.key, validityDays: 3650 }).issue(
            "long.test",
        );
        const leaf = forge.pki.certificateFromPem(issued.cert);
        expect(
            (leaf.validity.notAfter.getTime() - leaf.validity.notBefore.getTime()) / DAY_MS,
        ).toBeLessThanOrEqual(MAX_LEAF_VALIDITY_DAYS);
    });
});
