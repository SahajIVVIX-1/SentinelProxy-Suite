# Certificates: the SentinelProxy root CA

SentinelProxy decrypts HTTPS (MITM) by issuing a certificate for every site on the fly, signed by a **local root CA**. Clients trust those certificates only after the root CA is installed on them.

> **Whoever has the CA private key and `CA_PASSPHRASE` can intercept HTTPS on every device that trusts this CA.**
> Never commit, copy or share `sentinel-root-ca.key` or `.env`. Clients only ever need the `.crt` file.

| File | What it is | Share? |
|---|---|---|
| `data/certs/root/sentinel-root-ca.crt` | Root CA certificate (public) | Yes, install it on clients |
| `data/certs/root/sentinel-root-ca.key` | Root CA private key, encrypted PKCS#8 (AES-256) with `CA_PASSPHRASE` | **Never** |
| `.env` → `CA_PASSPHRASE` | Passphrase that decrypts the key | **Never** |
| `data/certs/old-revoked/ChakhdiCA.*` | The old, leaked v1 CA, kept only so you can identify it | Delete once removed everywhere |

Everything under `data/` and `.env` is gitignored.

CA profile: CN `SentinelProxy Local Root CA`, O `SentinelProxy`, RSA 3072, SHA-256, random 16-byte serial, valid 5 years, `basicConstraints` critical CA with `pathLen=0`, `keyUsage` critical `keyCertSign, cRLSign`, Subject Key Identifier.
Leaf (per-site) certs: RSA 2048, random serial, SAN = the host name (or IP address), EKU `serverAuth`, key usage `digitalSignature, keyEncipherment`, valid at most 397 days. They're cached in memory only (LRU, 1000 hosts) and never written to disk.

---

## 1. Generate the CA

From the repo root:

```powershell
pnpm secrets:generate      # first time only: creates .env with random CA_PASSPHRASE / SESSION_SECRET / JWT_SECRET
pnpm ca:generate           # creates data/certs/root/sentinel-root-ca.crt + .key
```

`ca:generate` prints the certificate's **SHA-256 fingerprint** and the **SHA-1 thumbprint** (Windows shows the SHA-1 one). Note them down, so you can check that a client installed the right certificate.

It refuses to overwrite an existing CA. Use `pnpm ca:generate --force` only when you mean to rotate (section 5).

The engine only loads `sentinel-root-ca.*`. If the files are missing, or the key can't be decrypted with `CA_PASSPHRASE`, it exits and tells you to run `pnpm ca:generate`. It never creates a CA by itself.

Print the fingerprint of the current CA at any time:

```powershell
certutil -dump data\certs\root\sentinel-root-ca.crt | findstr /i /c:"Cert Hash(sha256)" /c:"Cert Hash(sha1)" /c:"NotAfter"
```

---

## 2. Install the CA on Windows

Open **PowerShell or Command Prompt as Administrator** in the repo root.

```powershell
# Trust for all users on this PC (LocalMachine\Root)
certutil -addstore -f Root data\certs\root\sentinel-root-ca.crt

# Check it
certutil -store Root "SentinelProxy Local Root CA"
```

Without admin rights you can install it for the current user only:
`certutil -user -addstore -f Root data\certs\root\sentinel-root-ca.crt`.
Windows then shows a security warning; confirm it with **Yes**.

PowerShell alternative: `Import-Certificate -FilePath data\certs\root\sentinel-root-ca.crt -CertStoreLocation Cert:\LocalMachine\Root`

Chrome, Edge and other Chromium browsers use the Windows store. Restart them after installing.

### Firefox

Firefox has its own certificate store. Do either of these:

- **Use the Windows store:** open `about:config` and set `security.enterprise_roots.enabled` to `true`, then restart Firefox. Or,
- **Import into Firefox:** Settings → Privacy & Security → Certificates → **View Certificates…** → **Authorities** → **Import…** → choose `sentinel-root-ca.crt` → tick **"Trust this CA to identify websites"** → OK.

---

## 3. Install the CA on phones and tablets

Copy **only `sentinel-root-ca.crt`** to the device (USB, a cloud drive you control, or e-mail to yourself). Check the fingerprint on the device against the one `ca:generate` printed.

### Android (13/14; menu names vary by vendor)

1. Settings → **Security & privacy** → **More security settings** → **Encryption & credentials** → **Install a certificate** → **CA certificate** → **Install anyway**.
2. Pick `sentinel-root-ca.crt`. Android asks for the screen lock PIN.
3. Check it under Encryption & credentials → **Trusted credentials** → **User** tab.

Note: since Android 7, apps trust user-installed CAs only if they opt in. Chrome and most browsers do; many other apps (banking, apps with certificate pinning) will refuse HTTPS through the proxy. That's expected.

### iPhone / iPad (iOS / iPadOS)

1. Send `sentinel-root-ca.crt` to the device (AirDrop, Mail, or open it in **Safari**; other browsers won't offer the profile install).
2. Settings → **Profile Downloaded** (or General → **VPN & Device Management**) → tap the profile → **Install** → enter the passcode.
3. **Turn on full trust:** Settings → General → About → **Certificate Trust Settings** → enable **SentinelProxy Local Root CA**. Without this step Safari still won't trust it.

---

## 4. Remove the old Chakhdi CA (leaked, must be removed everywhere)

The v1 CA's private key was published in the public git history, so **anyone** can impersonate any website to a device that still trusts it. Remove it from every PC, browser and phone that ever had it.

Old CA details (copy kept in `data/certs/old-revoked/ChakhdiCA.crt`):

| Field | Value |
|---|---|
| Subject | `CN=server.chakhdi.local, O=Chakhdi Proxy, OU=Chakhdi.local, L=Chakhdi, ST=Chakhdi, C=IN` |
| Serial | `01` |
| SHA-1 thumbprint | `D19E9050B9DE641CCF40F6A90AC6787857FF349F` |
| SHA-256 | `14:59:B7:BA:6D:DD:3B:E0:68:E3:62:99:E7:1A:7A:1A:18:47:F0:A5:8A:06:8E:40:99:A9:A4:9E:48:56:B3:E7` |
| Valid | 2026-07-09 → 2036-07-09 |

Earlier builds may also have generated other CAs with "Chakhdi" in the subject (`Server.Chakhdi.local`). Search for any of them.

### Windows

```powershell
# 1. Find them (read-only)
certutil -store Root | findstr /i "chakhdi"
certutil -user -store Root | findstr /i "chakhdi"

# 2. Delete by thumbprint (Administrator for the machine store)
certutil -delstore Root D19E9050B9DE641CCF40F6A90AC6787857FF349F
certutil -user -delstore Root D19E9050B9DE641CCF40F6A90AC6787857FF349F

# Or delete every "Chakhdi" CA in both stores (Administrator PowerShell)
Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object Subject -match 'chakhdi' | Remove-Item
```

### Firefox
Settings → Privacy & Security → Certificates → View Certificates → **Authorities** → find **Chakhdi Proxy** → select it → **Delete or Distrust…**.

### Android
Settings → … → Encryption & credentials → **Trusted credentials** → **User** tab → tap **server.chakhdi.local** → **Remove**. (Or **User credentials** → remove.)

### iPhone / iPad
Settings → General → **VPN & Device Management** → select the Chakhdi profile → **Remove Profile**.

When it's gone everywhere, delete `data/certs/old-revoked/`.

---

## 5. Rotating in the future

Rotate when the key or passphrase may have leaked, when a device holding the key is lost, or before the CA expires (5 years after creation; `certutil -dump` shows `NotAfter`).

1. Stop the engine.
2. Keep the current CA's fingerprint so you can remove it later:
   ```powershell
   mkdir data\certs\old-revoked -Force
   copy data\certs\root\sentinel-root-ca.crt data\certs\old-revoked\sentinel-root-ca-<date>.crt
   ```
3. New secrets (this replaces only `CA_PASSPHRASE`, `SESSION_SECRET`, `JWT_SECRET` in `.env`):
   ```powershell
   pnpm secrets:generate --rotate
   ```
   The old key can't be decrypted with the new passphrase, so step 4 is required.
4. New CA:
   ```powershell
   pnpm ca:generate --force
   ```
5. Install the new `.crt` on every client (sections 2–3), and remove the old one by its thumbprint (section 4, using the old file's `certutil -dump` hash).
6. Start the engine. Leaf certificates live only in memory, so a restart is enough; nothing on disk needs clearing.

Changing **only** the passphrase while keeping the same CA isn't supported by the tooling. If the passphrase may have leaked, assume the key has too, and rotate the whole CA.

Run `pnpm test:engine` after changing anything in `apps/engine/src/certs/`. It creates a throwaway CA, checks every property above, and does real TLS handshakes against it.
