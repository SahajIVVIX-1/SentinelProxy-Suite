/**
 * Root CA: create and load the SentinelProxy local root CA (used by the 6b proxy).
 *
 * Pure module: no config, no process.exit, no logging. Key generation runs on libuv's thread pool
 * (crypto.generateKeyPair, AUDIT #24); certificates are built and signed with node-forge. The CA is
 * never generated or replaced implicitly (AUDIT #23): loading fails with a specific error instead.
 */
import { createPrivateKey, generateKeyPair, randomBytes, X509Certificate } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import forge from "node-forge";

const generateKeyPairAsync = promisify(generateKeyPair);

export const CA_FILE_BASENAME = "sentinel-root-ca";
export const CA_KEY_BITS = 3072;
export const CA_VALIDITY_YEARS = 5;
export const CA_SUBJECT: forge.pki.CertificateField[] = [
    { name: "commonName", value: "SentinelProxy Local Root CA" },
    { name: "organizationName", value: "SentinelProxy" },
];
const KEY_CIPHER = "aes-256-cbc"; // encrypted PKCS#8 (PBES2, PBKDF2 + AES-256-CBC)

export type CaErrorCode =
    | "CA_NO_PASSPHRASE"
    | "CA_EXISTS"
    | "CA_MISSING"
    | "CA_KEY_NOT_ENCRYPTED"
    | "CA_KEY_DECRYPT_FAILED"
    | "CA_CERT_INVALID"
    | "CA_KEY_MISMATCH"
    | "CA_NOT_A_CA"
    | "CA_NOT_YET_VALID"
    | "CA_EXPIRED";

export class CaError extends Error {
    override name = "CaError";
    constructor(
        readonly code: CaErrorCode,
        message: string,
    ) {
        super(message);
    }
}

/** Random positive serial number as hex (RFC 5280: positive, at most 20 octets). */
export function randomSerialHex(bytes = 16): string {
    const buf = randomBytes(bytes);
    buf[0] = buf[0]! & 0x7f; // positive in DER
    if (buf[0] === 0) buf[0] = 0x01; // keep the full length (no leading zero octet)
    return buf.toString("hex");
}

export function caFilePaths(dir: string): { certPath: string; keyPath: string } {
    return {
        certPath: path.join(dir, `${CA_FILE_BASENAME}.crt`),
        keyPath: path.join(dir, `${CA_FILE_BASENAME}.key`),
    };
}

function fingerprints(certPem: string): { fingerprint256: string; fingerprint1: string } {
    const x509 = new X509Certificate(certPem);
    return { fingerprint256: x509.fingerprint256, fingerprint1: x509.fingerprint };
}

function requirePassphrase(passphrase: unknown): asserts passphrase is string {
    if (typeof passphrase !== "string" || passphrase.length === 0) {
        throw new CaError("CA_NO_PASSPHRASE", "A non-empty CA passphrase is required.");
    }
}

export interface GeneratedCa {
    certPath: string;
    keyPath: string;
    certPem: string;
    serialNumber: string;
    fingerprint256: string;
    fingerprint1: string;
}

/** Create a new root CA in `dir`. Refuses to overwrite existing files unless `force`. */
export async function generateRootCa(opts: {
    dir: string;
    passphrase: string;
    force?: boolean;
    now?: Date;
    keyBits?: number;
}): Promise<GeneratedCa> {
    const { dir, passphrase, force = false, now = new Date(), keyBits = CA_KEY_BITS } = opts;
    requirePassphrase(passphrase);
    const { certPath, keyPath } = caFilePaths(dir);
    const existing = [certPath, keyPath].filter((p) => existsSync(p));
    if (existing.length && !force) {
        throw new CaError(
            "CA_EXISTS",
            `Refusing to overwrite existing CA file(s): ${existing.join(", ")}. Re-run with --force to replace them.`,
        );
    }

    const { publicKey, privateKey: encryptedKeyPem } = await generateKeyPairAsync("rsa", {
        modulusLength: keyBits,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem", cipher: KEY_CIPHER, passphrase },
    });
    // Sign with the key we just encrypted (decrypting it also proves the round trip works).
    const signingKey = forge.pki.privateKeyFromPem(
        createPrivateKey({ key: encryptedKeyPem, format: "pem", passphrase })
            .export({ type: "pkcs8", format: "pem" })
            .toString(),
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
        { name: "basicConstraints", critical: true, cA: true, pathLenConstraint: 0 },
        { name: "keyUsage", critical: true, keyCertSign: true, cRLSign: true },
        { name: "subjectKeyIdentifier" },
    ]);
    cert.sign(signingKey, forge.md.sha256.create());
    const certPem = forge.pki.certificateToPem(cert);

    // Write both via temp files, then rename, so a failure never leaves a half-written pair.
    await mkdir(dir, { recursive: true });
    const tmpKey = `${keyPath}.tmp-${process.pid}`;
    const tmpCert = `${certPath}.tmp-${process.pid}`;
    try {
        await writeFile(tmpKey, encryptedKeyPem, { mode: 0o600 });
        await writeFile(tmpCert, certPem, { mode: 0o644 });
        await rename(tmpKey, keyPath);
        await rename(tmpCert, certPath);
    } finally {
        for (const tmp of [tmpKey, tmpCert]) await unlink(tmp).catch(() => {});
    }
    return { certPath, keyPath, certPem, serialNumber: cert.serialNumber, ...fingerprints(certPem) };
}

export interface LoadedCa {
    cert: forge.pki.Certificate;
    key: forge.pki.rsa.PrivateKey;
    certPem: string;
    fingerprint256: string;
    fingerprint1: string;
}

/**
 * Load the root CA. Throws CaError with a specific code when anything is wrong (missing files,
 * unencrypted or undecryptable key, invalid cert, key mismatch, not a CA, not yet valid, expired).
 */
export async function loadRootCa(opts: {
    certPath: string;
    keyPath: string;
    passphrase: string;
    now?: Date;
}): Promise<LoadedCa> {
    const { certPath, keyPath, passphrase, now = new Date() } = opts;
    requirePassphrase(passphrase);
    const missing = [certPath, keyPath].filter((p) => !existsSync(p));
    if (missing.length) throw new CaError("CA_MISSING", `Root CA file(s) not found: ${missing.join(", ")}`);

    const certPem = await readFile(certPath, "utf8");
    const keyPem = await readFile(keyPath, "utf8");
    if (!keyPem.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
        throw new CaError("CA_KEY_NOT_ENCRYPTED", `Root CA key is not an encrypted PKCS#8 key: ${keyPath}`);
    }

    let keyObject;
    try {
        keyObject = createPrivateKey({ key: keyPem, format: "pem", passphrase });
    } catch {
        throw new CaError(
            "CA_KEY_DECRYPT_FAILED",
            `Cannot decrypt the root CA key with CA_PASSPHRASE (wrong passphrase or corrupt key): ${keyPath}`,
        );
    }

    let cert: forge.pki.Certificate;
    try {
        cert = forge.pki.certificateFromPem(certPem);
    } catch (err) {
        throw new CaError(
            "CA_CERT_INVALID",
            `Cannot parse the root CA certificate: ${certPath} (${err instanceof Error ? err.message : String(err)})`,
        );
    }

    const key = forge.pki.privateKeyFromPem(keyObject.export({ type: "pkcs8", format: "pem" }).toString());
    const pub = cert.publicKey as forge.pki.rsa.PublicKey;
    if (key.n.compareTo(pub.n) !== 0 || key.e.compareTo(pub.e) !== 0) {
        throw new CaError("CA_KEY_MISMATCH", "Root CA key does not match the root CA certificate.");
    }
    const bc = cert.getExtension("basicConstraints") as { cA?: boolean } | undefined;
    if (!bc?.cA)
        throw new CaError("CA_NOT_A_CA", "Root CA certificate is not a CA (basicConstraints cA=false).");
    if (now < cert.validity.notBefore) {
        throw new CaError(
            "CA_NOT_YET_VALID",
            `Root CA is not valid until ${cert.validity.notBefore.toISOString()}.`,
        );
    }
    if (now > cert.validity.notAfter) {
        throw new CaError("CA_EXPIRED", `Root CA expired on ${cert.validity.notAfter.toISOString()}.`);
    }
    return { cert, key, certPem, ...fingerprints(certPem) };
}
