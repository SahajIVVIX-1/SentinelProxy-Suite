/**
 * Leaf certificates: per-host TLS server certificates signed by the root CA, with an LRU cache.
 * Keys are generated asynchronously on the thread pool, so issuing never stalls DNS or the proxy
 * (AUDIT #24); concurrent requests for the same host share one issuance.
 */
import { generateKeyPair } from "node:crypto";
import { isIP } from "node:net";
import { promisify } from "node:util";
import forge from "node-forge";
import { randomSerialHex } from "./ca.js";

const generateKeyPairAsync = promisify(generateKeyPair);

export const LEAF_KEY_BITS = 2048;
export const MAX_LEAF_VALIDITY_DAYS = 397; // CA/Browser Forum and Apple limit for TLS server certificates
export const DEFAULT_CACHE_SIZE = 1000;
const BACKDATE_MS = 60 * 60 * 1000; // 1 h for client clock skew (inside the 397 days)
const RENEW_BEFORE_MS = 24 * 60 * 60 * 1000; // re-issue cached certificates that expire within a day
const DAY_MS = 24 * 60 * 60 * 1000;

export function normalizeHost(hostname: unknown): string {
    let host = String(hostname ?? "")
        .trim()
        .toLowerCase();
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1); // [::1]
    if (host.endsWith(".")) host = host.slice(0, -1);
    return host;
}

export interface LeafCert {
    key: string;
    cert: string;
    serialNumber: string;
    validityStart: string;
    validityEnd: string;
}

export interface LeafIssuerOptions {
    caCert: forge.pki.Certificate;
    caKey: forge.pki.rsa.PrivateKey;
    cacheSize?: number;
    validityDays?: number;
    keyBits?: number;
}

export class LeafIssuer {
    private readonly caCert: forge.pki.Certificate;
    private readonly caKey: forge.pki.rsa.PrivateKey;
    private readonly cacheSize: number;
    private readonly validityDays: number;
    private readonly keyBits: number;
    private readonly caKeyId: string;
    /** Insertion order is LRU order (oldest first). */
    readonly cache = new Map<string, LeafCert>();
    private readonly inFlight = new Map<string, Promise<LeafCert>>();

    constructor(opts: LeafIssuerOptions) {
        if (!opts.caCert || !opts.caKey) throw new Error("LeafIssuer requires caCert and caKey");
        this.caCert = opts.caCert;
        this.caKey = opts.caKey;
        this.cacheSize = Math.max(1, Math.trunc(opts.cacheSize ?? DEFAULT_CACHE_SIZE));
        this.validityDays = Math.min(
            Math.max(1, opts.validityDays ?? MAX_LEAF_VALIDITY_DAYS),
            MAX_LEAF_VALIDITY_DAYS,
        );
        this.keyBits = opts.keyBits ?? LEAF_KEY_BITS;
        const ski = this.caCert.getExtension("subjectKeyIdentifier") as
            { subjectKeyIdentifier?: string } | undefined;
        this.caKeyId = ski?.subjectKeyIdentifier
            ? forge.util.hexToBytes(ski.subjectKeyIdentifier)
            : this.caCert.generateSubjectKeyIdentifier().getBytes();
    }

    /**
     * Issue a fresh certificate (no cache). `altNames` adds further DNS names or IP addresses to the
     * subjectAltName (the gateway's dashboard certificate also covers the LAN IP).
     */
    async issue(
        hostname: string,
        { now = new Date(), altNames = [] }: { now?: Date; altNames?: readonly string[] } = {},
    ): Promise<LeafCert> {
        const host = normalizeHost(hostname);
        const names = [...new Set([host, ...altNames.map(normalizeHost)].filter(Boolean))];
        const { publicKey, privateKey } = await generateKeyPairAsync("rsa", {
            modulusLength: this.keyBits,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });

        const cert = forge.pki.createCertificate();
        cert.publicKey = forge.pki.publicKeyFromPem(publicKey);
        cert.serialNumber = randomSerialHex(16);
        cert.validity.notBefore = new Date(now.getTime() - BACKDATE_MS);
        cert.validity.notAfter = new Date(cert.validity.notBefore.getTime() + this.validityDays * DAY_MS);

        const subject: forge.pki.CertificateField[] = [{ name: "organizationName", value: "SentinelProxy" }];
        if (host && host.length <= 64) subject.unshift({ name: "commonName", value: host }); // CN max 64 chars
        cert.setSubject(subject);
        cert.setIssuer(this.caCert.subject.attributes);
        cert.setExtensions([
            { name: "basicConstraints", cA: false },
            { name: "keyUsage", critical: true, digitalSignature: true, keyEncipherment: true },
            { name: "extKeyUsage", serverAuth: true },
            {
                name: "subjectAltName",
                altNames: names.map((n) => (isIP(n) ? { type: 7, ip: n } : { type: 2, value: n })),
            },
            { name: "subjectKeyIdentifier" },
            { name: "authorityKeyIdentifier", keyIdentifier: this.caKeyId },
        ]);
        cert.sign(this.caKey, forge.md.sha256.create());
        return {
            key: privateKey,
            cert: forge.pki.certificateToPem(cert),
            serialNumber: cert.serialNumber,
            validityStart: cert.validity.notBefore.toISOString(),
            validityEnd: cert.validity.notAfter.toISOString(),
        };
    }

    /**
     * A cached certificate for the host, or a newly issued (and cached) one. `issued` is true only for
     * the one caller whose request started the issuance (concurrent callers share it), so exactly one
     * cert_issued event is produced per real issuance.
     */
    async getOrIssue(
        hostname: string,
        { now = new Date(), altNames = [] }: { now?: Date; altNames?: readonly string[] } = {},
    ): Promise<{ cert: LeafCert; fromCache: boolean; issued: boolean }> {
        const host = normalizeHost(hostname);
        const key = [host, ...altNames.map(normalizeHost)].join(",");
        const cached = this.cache.get(key);
        if (cached && new Date(cached.validityEnd).getTime() - now.getTime() > RENEW_BEFORE_MS) {
            this.cache.delete(key); // most recently used
            this.cache.set(key, cached);
            return { cert: cached, fromCache: true, issued: false };
        }
        let pending = this.inFlight.get(key);
        const issued = !pending;
        if (!pending) {
            pending = this.issue(host, { now, altNames }).finally(() => this.inFlight.delete(key));
            this.inFlight.set(key, pending);
        }
        const fresh = await pending;
        this.cache.delete(key);
        this.cache.set(key, fresh);
        while (this.cache.size > this.cacheSize) this.cache.delete(this.cache.keys().next().value!);
        return { cert: fresh, fromCache: false, issued };
    }
}
