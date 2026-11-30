#!/usr/bin/env node
/**
 * Create the SentinelProxy local root CA.
 *
 *   pnpm ca:generate           # refuses if data/certs/root/sentinel-root-ca.* already exist
 *   pnpm ca:generate --force   # replace an existing CA (all clients must re-install it)
 *
 * The private key is written as encrypted PKCS#8 (AES-256) using CA_PASSPHRASE from <repo>/.env.
 * Safe to run: it only writes the two CA files. It does not start the engine or touch system settings.
 */
const { PATHS, CA_PASSPHRASE } = require('../src/config/config'); // exits if secrets are missing or weak
const { generateRootCa, CA_KEY_BITS, CA_VALIDITY_YEARS } = require('../src/certs/ca');

const force = process.argv.includes('--force');

try {
    console.log(`Generating RSA-${CA_KEY_BITS} root CA (valid ${CA_VALIDITY_YEARS} years)...`);
    const result = generateRootCa({ dir: PATHS.ROOT_CA_DIR, passphrase: CA_PASSPHRASE, force });
    console.log('✅ SentinelProxy root CA created');
    console.log(`   Certificate : ${result.certPath}`);
    console.log(`   Private key : ${result.keyPath} (encrypted PKCS#8, AES-256)`);
    console.log(`   SHA-256     : ${result.fingerprint256}`);
    console.log(`   SHA-1       : ${result.fingerprint1} (Windows "Thumbprint")`);
    console.log('Next: install the certificate on clients (docs/certificates.md). Never share the .key file.');
} catch (err) {
    console.error(`❌ ${err.message}`);
    process.exit(1);
}
