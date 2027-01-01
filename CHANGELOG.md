# Changelog

All notable changes to CertView are documented here.

## Unreleased

### Fixed

- All development and publishing dependency chains now resolve minimatch 11.0.25 or newer, including the VSCE and ESLint copies that a partial lockfile refresh left vulnerable.
- The keystore manager writes PKCS#12 truststores that Java can read. After a rename, an import, a password change or a conversion, `keytool -list` showed 0 entries, because certificates without a private key lacked the attribute the JDK uses to recognise them. Rewriting an affected file with this version repairs it.
- Opening a PKCS#12 written by `keytool` keeps the whole certificate chain of each private key. Converting it to JKS kept only the leaf and listed the CAs as separate entries.
- JKS aliases are written in lowercase, as `keytool` does. An alias such as `My Server` could not be found by Java. Two aliases that differ only in case are now rejected, because Java treats them as one entry.
- The keystore manager keeps the permissions, owner and symbolic link of a file it rewrites. Changing the password of a keystore with mode `600` left it readable by every user of the machine (`644`), and a symbolic link was replaced by a regular file while the keystore it pointed to kept the old password. New keystores, exported private keys and PEM bundles with keys, and the `.p12` from **Generate Self-Signed Certificate**, are created with mode `600`, like `openssl genpkey` does. Existing files are not changed until CertView rewrites them, and they keep the mode they have: run `chmod 600` on keystores and keys written by earlier versions.

- A `.pem` file without a certificate is no longer reported as broken. OpenSSH private keys saved as `.pem` show their type, size and `SHA256:` fingerprint, like the same file saved as `.key`, instead of `DECODER routines::unsupported`. Files that hold only DH, DSA or EC parameters (`openssl dhparam`, `dsaparam`, `ecparam`) show the parameter size or curve instead of `No CERTIFICATE blocks found in the file.` Neither adds an error to the Problems panel or an error icon to the Certificates explorer.

- **Generate Self-Signed Certificate** and the keystore manager's certificate and CSR generation write IP addresses as IP entries in the Subject Alternative Name. They were written as DNS names, so clients connecting to `https://127.0.0.1` rejected the certificate. IPv6 addresses are accepted too, and a mistyped address such as `10.0.0.256` is rejected instead of becoming a DNS name. Local Development CA encodes IPv6 addresses with an embedded IPv4 part, such as `::ffff:192.0.2.1`, correctly.

- PEM files saved as UTF-16 with a byte order mark, which is what `>` writes in Windows PowerShell 5.1, open instead of failing with `wrong tag`. The Certificate Radar chain-order check and the bundle review read them too.
- A binary PKCS#7 bundle saved as `.cer`, `.crt`, `.der` or `.pem` opens like the same file saved as `.p7b`, recognised by its content. PEM text saved as `.der` opens as well.
- `X9.42 DH PARAMETERS` files (`openssl genpkey -genparam -algorithm DHX`) show the parameter size like other DH parameters instead of an error.
- cert-manager 1.22 `Certificate` resources with `algorithm: MLDSA` are no longer reported as unsupported. The bundled schema is generated from the v1.22.0 CRDs, and an ML-DSA `size` other than 44, 65 or 87 is reported.
- A `Certificate` that repeats a name in `dnsNames` gets a warning. The cert-manager 1.22 webhook rejects it.
- A CA `Issuer` whose Secret is created by a `Certificate` in the workspace is no longer reported as missing its signing Secret.
- Remote Hosts Radar shows `untrusted` when a server sends a complete chain that ends in a root VS Code does not trust, such as a private CA. It showed `OK`.

- A file with unrelated certificates, such as a CA bundle, is no longer shown as a chain. The summary links certificates only when one signed the other, wherever it is in the file, and is titled *Certificates in This File* when some are unrelated. The Problems panel no longer reports `Issuer certificate is not marked as a CA`, an issuer mismatch or an exceeded path length between unrelated certificates.

- PKCS#12 files open when the password has characters outside ASCII, such as `ñ`, `€` or an emoji. CertView reported a wrong password for files written by OpenSSL, `keytool` and CertView itself with AES encryption.

- Opening a keystore without certificates no longer looks like a failure. PKCS#12 files with secret keys (`keytool -genseckey`) failed with `Unsupported PKCS#12 SafeBag type`, even when they also had certificates. They open now, and a store without certificates says that Java trusts nothing when it uses it as a truststore. A PKCS#12 made with `openssl pkcs12 -export -nokeys` gets a warning that Java ignores its certificates, with how to fix it.

- **Check Workspace Revocation Status** and the chain check work with large CRLs. A CRL with more than about 1,300 entries failed with `Maximum ASN.1 node count exceeded`, so certificates from GitHub, Google, Let's Encrypt and others were reported as `unknown`, including revoked ones. The 10 MiB download limit and the signature check are unchanged.
- OCSP works with issuers that have an RSA key. The request identified the issuer with a wrong key hash, so every responder rejected it and the check depended on the CRL. Requests now use a SHA-1 certificate ID, which DigiCert, Amazon, GoDaddy, Microsoft and Sectigo require, and are repeated with SHA-256 when a responder rejects it.
- A CRL signed with a different hash than its issuer's own certificate is verified correctly instead of being reported as badly signed.

- Subject and issuer alternative names show every entry. A smart card UPN or other `otherName`, a directory name and a registered ID appeared as `[object Object]` or control characters with an RSA key, and with an EC key the `otherName` was missing without notice. They now read `UPN (1.3.6.1.4.1.311.20.2.3): user@corp.example`, `C=AR, O=Example, CN=Name` and `1.2.3.4`; a value CertView cannot decode is shown as DER. Name constraints and the hover of embedded certificates use the same text.
- Subject and Issuer show every attribute. Serial Number (a tax ID such as `CUIT 20123456789`), Domain Component, User ID, Organization Identifier, Given Name, Title, EV jurisdiction and others were left out without notice, so an Active Directory name showed only its Common Name. An attribute type CertView does not know is listed by its OID. Compare Certificates includes them too, and the email. CRL issuers and directory names show `DC` and `UID` instead of their OIDs, and a name with only such attributes is no longer reported as empty.
- A certificate request with an EC key shows its alternative names and requested extensions. They were missing without notice.
- The JDK `cacerts`, `.truststore` files and a file named just `.keystore` open as keystores, and the Certificates explorer and Certificate Radar include them. They failed with `DER data is neither a supported certificate nor key`.

### Changed

- The P-256 CA finding adds that Windows stops trusting ECDSA P-256 roots on 2027-02-23, as [Microsoft announced on 2026-12-04](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md), and is an error from that date when the CA is the root. It also names Microsoft Edge, which rejects P-256 CAs from 2027-03-15 like Chrome 164.
- The rating prompt can appear after 3 distinct days of use and 7 days since the first use, instead of 5 and 14. It is still shown at most twice, never in the first session, and "Later", "Don't ask again" and `certview.ratingPrompt.enabled` work as before.
- Added an explicit, manual beta publication path for the VS Code Marketplace and Open VSX. It uses each registry's supported pre-release mechanism, the existing OIDC identities, an odd-minor numeric version lane, artifact metadata checks and a confirmation guard without changing stable tag releases. Maintainer and opt-in instructions are in `docs/pre-release-channel.md`.
- Documented the public release policy and its evidence: changes accumulate on `main`, stable releases are limited to Mondays and at most one per week, and promotion requires the same candidate code to spend at least 72 hours in both opt-in pre-release channels with green CI and no known regressions. The window restarts after candidate code changes, with bypasses limited to a CVE fix or critical crash.

## 0.16.8 - 2026-12-21

### Fixed

- CertView no longer turns off in Restricted Mode. VS Code disabled the whole extension in an untrusted workspace because it did not declare Workspace Trust support, so a repository opened without trusting it showed no viewer, Problems entries or Certificates explorer. CertView now supports untrusted workspaces in limited mode: everything works except the startup scan of `certview-hosts.yaml`, which makes outbound TLS connections and waits until the workspace is trusted. A workspace's own `certview.remoteHosts.scanOnStartup` value is ignored until then. **Scan Hosts** and the revocation checks only run when you invoke them.

### Tests

- The manifest declares limited Workspace Trust support with the restricted setting, and the startup host scan runs only when `workspace.isTrusted` is true. Checked by installing the VSIX in VS Code 1.151.1 with Workspace Trust on: the previous release is disabled in an untrusted folder, this one activates and opens no connection to the listed host, and the trusted folder still scans it.

## 0.16.7 - 2026-12-20

### Fixed

- SSH and other non-X.509 key files no longer put an error in the Problems panel ("wrong tag", "not enough data") or show an error icon in the Certificates explorer: OpenSSH public keys (`id_ed25519.pub`, `id_rsa.pub`, `authorized_keys`), OpenSSH certificates (`-cert.pub`), RFC 4716 (`---- BEGIN SSH2 PUBLIC KEY ----`) public keys, OpenSSH private keys saved as `.key`, minisign and signify keys, WireGuard keys and OpenPGP key blocks. SSH keys show their type, size and the same `SHA256:` fingerprint as `ssh-keygen -l`; an OpenSSH certificate shows the fingerprint of the certified key and an encrypted OpenSSH private key is marked as encrypted, without asking for its passphrase.
- CRLs up to 20 MB open. Large CAs publish CRLs over the 5 MB limit that applies to other files: DigiCert Global G2 TLS RSA SHA256 2020 CA1 publishes 9.9 MB with 262,000 entries, which now opens in about half a second. Other files keep the 5 MB limit.

### Tests

- Public-key fixtures generated with OpenSSH 9, WireGuard tools and GnuPG, private-key files built at test time from random bytes (none is committed), all checked for no Problems entries, and a generated 6 MB DER CRL with 180,000 entries.

## 0.16.6 - 2026-12-20

### Changed

- The extension is now listed as **CertView: Certificate Viewer for X.509, PEM & Keystore**. The extension id `gmm.certview` and its behaviour are unchanged.

## 0.16.5 - 2026-12-19

### Added

- Chrome P-256 CA distrust. The Chrome Root Program [announced on 2026-12-04](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) that from 2027-03-15 (Chrome 164) Chrome rejects certificates chaining to a Chrome Root Store root "if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key", roots and subordinate CAs alike, including certificates already issued; leaf keys are not affected. The viewer, the Problems panel, the Certificate Radar and the Remote Hosts Radar now flag such CA certificates (a warning until 2027-03-15, an error after it), for example Google Trust Services WE1 on `www.cloudflare.com`. Only chains that reach one of the public roots bundled with VS Code's Node.js runtime are checked, so private PKIs and the Local Dev CA are never reported.
- The embedded-certificate hover and **Inspect certificate** code lens find certificates in kubeconfig (`certificate-authority-data`, `client-certificate-data`), Traefik `acme.json` (`certificate`), SAML metadata and XML signatures (`<ds:X509Certificate>`, any or no prefix, wrapped lines) and JWKS (`x5c` entries). `client-key-data` and acme.json `key` are never decoded.

### Fixed

- CA certificates with the serverAuth extended key usage, such as intermediates and roots of public TLS chains, no longer get "TLS server certificate should include DNS/IP subjectAltName"; leaf certificates without a SAN still do.
- "Certificate validity is not fully nested within issuer validity" is gone: RFC 5280 does not require nesting. A certificate that outlives the next certificate in the chain gets an information note with the date that path stops validating.

### Tests

- Chains generated with OpenSSL 3 under a test P-384 root, with P-256, P-384 and RSA 3072 intermediates and P-256 leaves, the real `www.cloudflare.com` chain, and kubeconfig, acme.json, SAML metadata and JWKS fixtures with a random-base64 negative case.

## 0.16.4 - 2026-12-18

### Fixed

- PKCS#7/CMS files with BER indefinite-length encoding open. `openssl cms -sign -stream`, Bouncy Castle (EJBCA, SCEP clients) and other streaming signers write them; they failed with "Unsupported length encoding at offset 1".
- PEM blocks labelled `-----BEGIN CMS-----` (RFC 7468, written by `openssl cms -outform PEM`), `-----BEGIN PKCS #7 SIGNED DATA-----` and `-----BEGIN CERTIFICATE CHAIN-----` open as PKCS#7 bundles, get the **Open in CertView** code lens and work with **Convert to PEM**.

### Tests

- Fixtures generated with OpenSSL 3.5.5: a streamed BER `.p7b`, a `BEGIN CMS` file, and the same bundle under the `PKCS #7 SIGNED DATA` and `CERTIFICATE CHAIN` labels.

## 0.16.3 - 2026-12-17

### Changed

- The extension is now listed as **CertView: X.509 Certificate, PEM & Keystore Viewer**, with a shorter description and keywords that match common searches (x.509, certificates, jks, p12, crt). The extension id `gmm.certview` and its behaviour are unchanged.

## 0.16.2 - 2026-12-17

### Fixed

- **Fetch Certificate Chain from Host** and the Remote Hosts Radar work with internationalized domain names such as `bücher.de`. The name is converted to punycode for DNS, SNI and the SAN check instead of causing TLS errors or a false hostname mismatch; CertView keeps showing the Unicode name. `sni` in `certview-hosts.yaml` accepts Unicode names too.
- The SC-081 check counts the validity period from `notBefore` through `notAfter` inclusive, as the CA/B Forum Baseline Requirements (sections 1.6.1 and 6.3.2) define it. A public TLS certificate that spans exactly 200 days, one second over the limit, is now reported as 201 days and over the maximum; the same applies to the 398, 100 and 47-day limits.

### Tests

- Internationalized names against a local TLS server (DNS lookup, SNI, SAN match and mismatch) and in the hosts manifest, and the 398, 200, 100 and 47-day limits to the second.

## 0.16.1 - 2026-12-13

### Fixed

- Certificates with brainpool, Ed448, RSA-PSS or SLH-DSA keys open inside VS Code, Cursor and Windsurf. Their Electron runtime (BoringSSL) cannot decode those keys, so the whole file showed "Failed to parse", even when only one certificate of a chain used them; on VS Code 1.85 the extension host could crash. CertView now reads the subject, validity, key and fingerprints from the certificate's DER when the runtime cannot load the key.
- A certificate that cannot be read at all no longer fails the whole file: the viewer shows the others and lists the unreadable ones.
- System trust bundles open: the limit is 1,000 certificates and PEM blocks instead of 100, so `/etc/ssl/certs/ca-certificates.crt`, curl's `cacert.pem` and JDK `cacerts` no longer report "exceeds the maximum of 100".
- `BEGIN TRUSTED CERTIFICATE` blocks (`openssl x509 -addtrust`, RHEL's `ca-bundle.trust.crt`) open as certificates, ignoring the trust settings that follow the certificate; `BEGIN X509 CERTIFICATE` is accepted too.
- Subject and issuer names stored as UTF8String are decoded, so names with accents or non-Latin characters are no longer garbled (for example the NetLock Arany root showed "FÅtanÃºsÃ­tvÃ¡ny"). Also for CSR subjects and CRL issuers.
- Every common name of a subject or issuer is shown, not only the last one.
- A negative serial number shows as `-30:39` instead of `0-:30:39`, and is reported as an RFC 5280 error instead of an empty serial.

### Tests

- Brainpool, RSA-PSS, Ed448, SLH-DSA, ML-DSA and mixed-algorithm certificates, TRUSTED CERTIFICATE and X509 CERTIFICATE blocks, the NetLock Arany root, UTF8String/BMPString names, several CNs and a negative serial. They run in the unit suite on Node and inside the VS Code Electron runtime, and in the integration suite on VS Code 1.85 and the latest release.

## 0.16.0 - 2026-12-13

### Added

- The rating prompt offers **Star on GitHub** next to **Rate**, **Later** and **Don't ask again**. Its timing is unchanged: at most twice, never in the first session, only after regular use, and off with `certview.ratingPrompt.enabled`.
- The prompt also appears in VS Code-based editors other than Microsoft VS Code; there **Rate** opens the Open VSX reviews page.
- **CertView: Star on GitHub / Report an Issue** in the Command Palette opens the repository, the issue chooser or Discussions. Nothing is sent anywhere; the browser opens only when you pick an entry.

## 0.15.1 - 2026-12-13

### Fixed

- PKCS#12 stores protected with a PBMAC1 MAC (RFC 9579, `openssl pkcs12 -export -pbmac1_pbkdf2`, the JDK 28 `keytool` default) open with the right password; they were reported as "invalid password or failed MAC verification". CertView verifies the PBKDF2/HMAC MAC itself, refuses HMAC keys shorter than the HMAC output, and names the MAC, e.g. "PBMAC1 (PBKDF2-HMAC-SHA256)".
- A PKCS#12 MAC algorithm CertView cannot verify is reported as unsupported instead of as a wrong password.
- ML-DSA and ML-KEM private keys in the OpenSSL 3.5 default (seed + expanded) and expanded-only encodings, and SLH-DSA keys, open inside VS Code. Its Electron runtime (BoringSSL) loads only seed-only ML-DSA/ML-KEM keys and no SLH-DSA, so they showed "Unsupported private key" or a raw `PRIVATE_KEY_WAS_NOT_SEED`/`UNSUPPORTED_ALGORITHM` error. CertView now reads the PKCS#8 itself, shows the private key encoding, retries with the seed and derives the public key from SLH-DSA and expanded ML-KEM keys. SLH-DSA public keys open there too.

### Tests

- PBMAC1 fixtures generated with OpenSSL 3.5.5 and ML-DSA-65, ML-KEM-768 and SLH-DSA-SHA2-128s keys in every encoding.
- CI runs the unit suite inside the VS Code Electron runtime downloaded by `@vscode/test-electron`.

## 0.15.0 - 2026-12-11

### Added

- Name ML-DSA-44/65/87, the twelve SLH-DSA parameter sets and Ed448 in CRL and CSR signature algorithms, and the CSR public key and subject for those algorithms (previously a raw OID or "Unknown"). Runtimes without ML-DSA/SLH-DSA key support still name the key from its SPKI OID.
- Certificate Radar notes public TLS certificates that assert both serverAuth and clientAuth. Chrome Root Program Policy 1.8 §1.3.2 requires subscriber certificates issued on or after 2027-03-15 to assert only serverAuth: the finding is informational before that date and a warning after it. Disable it with `certview.radar.clientAuthNotice`.

### Fixed

- Revocation checks fall back to the CRL distribution point when the OCSP responder fails, times out or answers unknown, and the result names the method that answered.
- The expiring threshold is capped at a third of the certificate lifetime, so freshly issued 6-day certificates are no longer always "expiring". Short-lived certificates without OCSP or CRL are reported as exempt under the CA/B Forum Baseline Requirements instead of a bare unknown, as an informational Radar finding.
- Name the ECDSA-with-SHA384 CSR signature correctly (it was labelled SHA512withECDSA).

## 0.14.2 - 2026-12-09

### Documentation

- Add CI-validated public examples for certificate linting, chain review,
  cert-manager diagnostics, Remote Hosts Radar, and DER/PEM conversion.
- Add every installation channel, Open VSX badges, a generated settings table,
  compatibility guidance, and focused troubleshooting to the Marketplace README.
- Route support questions to Discussions and align issue forms and labels around
  a single `needs-triage` workflow.

## 0.14.1 - 2026-12-09

### Fixed

- Open binary DER CRLs and PKCS#10 requests instead of reporting them as unsupported keys.
- Verify parser compatibility on Node 18 and exercise both the minimum supported VS Code 1.85.0 and the latest VS Code in CI.
- Keep the integration-test runner compatible with the minimum VS Code extension host so that its compatibility checks actually execute.

### Tests

- Run 124 pinned public certificate, PKCS#7, CRL, CSR, PKCS#12, JKS, Kubernetes, and cert-manager files through the parser and linter in CI, including a greater-than-5,000-line performance regression.

## 0.14.0 - 2026-12-09

### Added

- Show the CA/B Forum SC-081 public TLS lifetime schedule (398, 200, 100 and 47 days), a conservative renew-before date, and Radar/cert-manager warnings when certificates exceed a limit or need renewal automation.
- Open legacy PKCS#12 files that use RC2-40, 3DES or a SHA-1 MAC, show their PBE/MAC algorithms, and explain OpenSSL 3 `unsupported` errors with safe `-legacy` migration commands.
- Check a certificate chain's revocation status only on explicit request: authenticated OCSP is preferred when AIA advertises it, otherwise a signed CRL is used. Checks have seven-second timeouts, bounded responses and a short-lived cache, and appear in both the viewer and Certificate Radar.

### Notes

- Let's Encrypt removed OCSP URLs and shut down its responders in 2025, so CertView uses its CRL distribution points instead.
- Revocation status is point-in-time evidence, not complete certificate path validation.

## 0.13.0 - 2026-12-08

### Added

- **CertView: Scan Hosts** reads a commented `certview-hosts.yaml` workspace manifest with `host:port` entries and optional SNI and labels, then opens an urgency-sorted Remote Hosts Radar table.
- Results show host, subject, issuer, days to expiry, and expired, expires-within-30-days, hostname-mismatch, incomplete-chain, self-signed, and weak-key statuses. A status-bar summary links back to the scan.
- Problems diagnostics flag malformed manifests before scanning. The parallel limit and per-host timeout are configurable; defaults are four direct handshakes and 10 seconds. No HTTP, proxy, STARTTLS, telemetry, or other application data is sent.
- Optional `certview.remoteHosts.scanOnStartup` rescans the first manifest when the workspace opens; it is disabled by default because it creates outbound connections.

## 0.12.0 - 2026-12-07

### Added

- Recognize `cert-manager.io/v1` Certificate, Issuer, ClusterIssuer, and CertificateRequest resources in YAML and Helm. Resource hover previews the requested SANs, validity, key, rotation policy, and issuer; CertificateRequest remains read-only.
- Completion, validation, and field documentation from a bundled schema generated reproducibly from the official cert-manager v1.21.3 CRDs, with source URLs and SHA-256 input hashes recorded in the catalog.
- Workspace diagnostics for missing Issuer/ClusterIssuer and CA Secret references; empty or Ingress/Gateway-mismatched certificate names; invalid renewal windows; weak or unsupported keys; explicit private-key reuse; and conservative ACME HTTP-01/DNS-01 solver errors.

### Notes

- ACME, CA, and SelfSigned issuers receive semantic validation. Other issuer types receive schema completion and hover only. Dynamic Helm references and incomplete scans do not produce missing-reference warnings.

## 0.11.0 - 2026-12-06

### Added
- *CertView: Local Development CA...* creates a clearly named per-user/per-host CA in VS Code's CertView configuration directory, with its RSA-3072 private key encrypted as PKCS#8 using AES-256.
- Issue EC P-256 development certificates for `localhost`, multiple DNS names, wildcards, IPv4 and IPv6 SANs. Validity is configurable up to 825 days; each issue exports a PEM key, PEM certificate, password-protected PKCS#12 and JKS without overwriting files. The UI explicitly warns that the mkcert-style PEM key is unencrypted.
- Explicit CA trust management for Linux (`update-ca-certificates` or `update-ca-trust`), macOS (`security`), Windows (`certutil`) and a chosen JDK `cacerts`. CertView always displays the exact install or uninstall command in a modal confirmation before opening it in a visible terminal.
- OpenSSL and keytool interoperability tests validate issued chains and every export format.

### Security
- CA private keys are encrypted at rest, passwords are not persisted or logged, private files use owner-only permissions where supported, and trust stores are never changed silently. Unencrypted PEM leaf-key export requires an explicit warning confirmation.

## 0.10.0 - 2026-12-05

### Added
- Full offline JKS and PKCS#12 management through *CertView: Create or Manage Keystore...*: create stores; import PEM/DER certificates, PEM/PKCS#8 keys and chains, or PKCS#12 entries; export certificates, chains, explicitly confirmed unencrypted keys, and password-protected PKCS#12 entries; rename and delete aliases; change store and entry passwords; convert JKS/PKCS#12/PEM bundles; generate RSA/EC keys with a self-signed certificate or PKCS#10 CSR; and compare entries.
- JKS writing and private-key protection implemented in the extension with interoperability tests that reopen output with the JDK `keytool`. PKCS#12 output uses encrypted PKCS#8 key bags and a SHA-256 MAC.
- Safety contract: no destination is overwritten without an explicit modal confirmation, and every confirmed replacement first creates a unique sibling `.bak`. Passwords stay in extension-host memory and are never logged; secret storage remains opt-in.
- Competitor capability research and the shared parity contract in `docs/keystore-parity.md`.

## 0.9.1 - 2026-12-05

### Security
- Build webview content with DOM nodes and text nodes instead of parsing assembled HTML strings, preventing certificate and parser output from being reinterpreted as markup.
- Updated development and publishing tooling to minimatch 11.0.10, fixing the current escape and glob preprocessing advisories.

## 0.9.0 - 2026-12-04

### Added
- *CertView: Fetch Certificate Chain from Host...*: asks for `host[:port]` (default port 443, IPv6 and URLs accepted) and an optional SNI name, connects with TLS and opens the peer chain in the viewer as a read-only in-memory document, leaf to root with the self-referencing root deduplicated. A banner reports whether the chain validates against the Node/system CA store (with the OpenSSL reason when not) and whether the leaf matches the name; untrusted chains and mismatches are reported rather than refused. The chain summary, validity, days to expiry and PEM bundle review findings apply as for files. *Save as PEM bundle* (banner button and *CertView: Save as PEM Bundle...*) writes the chain to a file. DNS failures, refused connections, a 10-second timeout and non-TLS ports produce explicit errors; the fetch can be cancelled.

### Notes
- This is CertView's only network feature and it runs only on request. It connects directly: `http.proxy` and proxy environment variables are not used, and STARTTLS is not supported.

## 0.8.1 - 2026-12-03

### Changed
- README: GMM Hub links carry campaign parameters, and one line links to working with GMM. No changes to the extension's behavior, permissions or telemetry.

## 0.8.0 - 2026-12-03

### Added
- Embedded certificates: hover (subject, issuer, validity, SANs, SHA-256) and an *Inspect certificate* code lens with name and expiry on PEM certificate blocks in any text file and on base64 `tls.crt`, `ca.crt` and `caBundle` values in Kubernetes Secrets (YAML/JSON) and Helm values. Only well-formed DER X.509 certificates are reported, private keys (`tls.key`) are never decoded, and documents over 5 MB are skipped. Setting: `certview.embeddedCertificates.enabled`.
- *CertView: Inspect Selection*: opens the certificates in the selected text or the clipboard in the viewer, without a file. Accepts PEM blocks (also in strings with escaped `\n`), PEM bodies without `BEGIN`/`END`, base64/base64url DER and base64-encoded PEM such as a Kubernetes Secret's `tls.crt`. Only well-formed DER X.509 certificates are reported; private keys are never decoded.

## 0.7.0 - 2026-12-02

### Added
- JKS and JCEKS keystores (`.jks`, `.jceks`, `.keystore`): certificates of every entry and an entry list by alias and type. Private and secret key entries are never decrypted, shown or exported; the store's integrity digest is checked with the password. `.keystore` files that are PKCS#12 open too. As with PKCS#12, the password stays on the extension host and only public certificates go to the lint worker.
- Optional remembered keystore passwords for JKS, JCEKS and PKCS#12: after a successful open CertView offers to remember the password in VS Code's secret storage. Nothing is stored unless you choose *Remember*; a stale password is dropped, and the viewer has *Forget saved password*.
- File validity banner on files with several certificates: the worst status in the file (expired, not yet valid, expiring within `certview.warningDaysBeforeExpiry`, valid) with the earliest expiry date.
- ASN.1 view: *Show ASN.1 structure* on certificate, CSR and CRL cards, with OID names and encapsulated DER in OCTET/BIT STRINGs decoded; capped at 5,000 nodes.
- Opened by content: certificates, PKCS#7, CSRs and CRLs in `.txt`, `.key` or extensionless files get an *Open in CertView* code lens, and a certificate saved as `.key`/`.pub` now renders as a certificate instead of a key parse error. CertView now activates on startup so the code lens is available without opening a certificate first.
- Certificate Radar view: scans the workspace for expired and expiring certificates, weak keys (RSA/DSA < 2048, EC < 256), self-signed end-entity certificates, PEM chains out of order and keystores it could not read, in one list; click a finding to open the file. Runs on startup (`certview.radar.scanOnStartup`) and notifies only about expired or expiring certificates. Keystores are read only with a remembered or empty password; files over 5 MB are skipped; at most 2,000 files. CertView now activates on startup for this.
- Tools: *Convert to PEM* (keystore, DER or PKCS#7 certificates to `<name>.pem`; private keys never exported), *Generate Self-Signed Certificate...* (DNS SANs, RSA 2048/3072 or EC P-256/P-384, written as a password-protected PKCS#12 plus a certificate-only PEM; the key never leaves the PKCS#12) and *Compare Certificates...* (field-by-field diff). Tools never overwrite files.
- PKCS#12 files with EC (or other non-RSA) certificates now show their certificates; before, those certificates were silently skipped.

### Changed
- Moved certificate parsing and linting to a worker thread that starts on first use, so large or complex files do not block the VS Code extension host. A request that runs longer than 30 seconds, or a worker crash, is reported as a parse error and the next request starts a fresh worker. PKCS#12 passwords and private-key material stay on the host; only extracted public certificates are sent to the worker (#110).

## 0.6.0 - 2026-12-02

### Added
- PEM bundle review for multi-block PEM files and same-named certificate/key pairs: private key ↔ certificate SPKI mismatch (error, "key values mismatch"), encrypted keys reported as not verifiable (info), out-of-order chains (warning) with a "Reorder certificate chain" quick fix and viewer button that preserve PEM blocks, and a missing-intermediate notice (info). Findings appear in the Problems panel and as a banner in the viewer. Controlled by the new `certview.bundleReview.enabled` setting.

### Changed
- Replaced development-tool override pins with documented safe-minimum ranges and removed the unused fast-uri cross-major override; resolved dependency versions and the exact minimatch security backport are unchanged (#68).
- Updated development tooling: typescript-eslint 8.72.1, @vscode/vsce 4.1.0, ESLint 10.14.0 (#117) and the CodeQL action 4.39.5 (#128).

### Security
- Updated the bundled node-forge runtime to 1.4.4 (#124).
- Raised the development-only glob safe minimum to 14.0.6 (resolving glob 14.0.7 and minimatch 11.0.10), fixing GHSA-qxr8-q827-836c and GHSA-cf2h-pxjq-68xw in package/test file discovery tooling; refreshed ESLint's cross-spawn to 7.1.2 (GHSA-ghv9-86vm-4v8m). The extension runtime is unchanged.
- Updated development-only qs, serialize-javascript and glob to patched releases; backported minimatch preprocessing limits while retaining APIs used by existing tooling. Dependency audits still report the minimatch version because they do not recognize the source backport (#121).

## 0.5.4 - 2026-11-02

### Security

- Updated the bundled node-forge runtime to 1.4.2, including the upstream PEM decoding and PKCS#12 iteration fixes. Added bounded subprocess regressions, a runtime dependency audit gate and Node 18 parser compatibility checks (#114).
- Updated the publishing toolchain's Azure Identity dependency to 4.14.1 and MSAL Node to 7.1.2, resolving GHSA-xcx6-jx8p-x3h5 in development dependencies without changing the extension runtime or VS Code compatibility baseline (#113).

### Fixed

- Reject PEM blocks whose END label differs from their BEGIN label, and preserve invalid PKCS#12 MAC iteration errors instead of reporting them as wrong passwords (#114).

## 0.5.3 - 2026-10-23

### Fixed

- The Certificates explorer now uses `certview.warningDaysBeforeExpiry` for the "Expires in Nd" label and the expiring-soon icon instead of a hardcoded 30 days, and refreshes when the setting changes ([#101](https://github.com/JuanTorchia/certificate-viewer-open-vscode/issues/101)).

### Removed

- Removed the `certview.showExpiredWarning` and `certview.defaultView` settings. They were declared but never read, so changing them had no effect ([#101](https://github.com/JuanTorchia/certificate-viewer-open-vscode/issues/101)).

### Changed

- Added a GitHub Sponsors link to the extension manifest and repository.
- Updated build and test tooling (`@vscode/vsce` 4, `mocha` 12, `eslint`, `typescript-eslint`, CodeQL actions, `markdown-it` override). No change to the shipped runtime dependencies.
- Documented the release steps, the secretless Marketplace (Microsoft Entra) and Open VSX (trusted publishing) setup, rotation, and rollback in `CONTRIBUTING.md`.

## 0.5.2 - 2026-10-12

### Changed

- Documented features that shipped without README coverage: the Certificates explorer status view, lint findings in the Problems panel (including live diagnostics while editing PEM text), the CSR viewer, the key and JWK viewer, PEM syntax highlighting, and the **Open as text** action. Added screenshots for the explorer and Problems panel, the CSR viewer, and the key viewer.
- Added the Open VSX listing to the install instructions for VSCodium, Cursor, Windsurf, and Gitpod users.
- Expanded the Marketplace description and keywords with the terms people search for (`p12`, `keystore`, `certificate-chain`, `expiry`, `fingerprint`, `pkcs10`, `pkcs8`, `lint`).
- Removed `certview.showExpiredWarning` from the README settings table: the setting is declared but not read by the extension.
- Recaptured the first frame of the README demo GIF without a local file-path tooltip.

## 0.5.1 - 2026-10-07

### Security

- Fixed a denial of service in PEM parsing: `splitPemBlocks` rejoined the whole accumulated block on every line, so a single sub-256 KiB block made of many one-character lines parsed in O(n²) time (~88 s for 120k lines) and froze the extension host. Length is now tracked incrementally with a single join at the block footer.
- Fixed a denial of service in PKCS#12/PFX parsing: the MAC and PBE iteration counts were read straight from the file into node-forge's synchronous key derivation with no cap, and a 128-byte integer parses to `Infinity`, so the derivation loop never terminated. Because CertView tries the empty password automatically when a `.p12`/`.pfx` is opened, this was reachable without any password. A preflight now reads the MAC, PBES2/PBKDF2 and PKCS#12-PBE iteration counts from the ASN.1 directly and rejects any above `MAX_PKCS12_KDF_ITERATIONS` (100,000) before node-forge runs.

## 0.5.0 - 2026-10-05

### Added

- After regular use (5 distinct days with a certificate or key file displayed without errors, at least 14 days after first use), CertView may ask for a Marketplace rating in a non-modal notification. "Later" postpones it 30 days; "Rate" or "Don't ask again" stop it for good, and it is never shown more than twice. It only appears in Microsoft VS Code, makes no network calls, and can be turned off with `certview.ratingPrompt.enabled`.

### Changed

- Aligned the README title, install instructions, and contributing guide with the Marketplace name "CertView: X.509 Certificate Inspector".
- Added an animated README demo (open a PEM file, check expiry and details, copy the SHA-256 fingerprint) with committed source frames and a `pnpm demo:gif` generator.
- Switched README images to absolute URLs so they render on the Marketplace, and excluded README-only images from the VSIX.
- Replaced the `Other` Marketplace category with `Linters`, next to `Visualization`, and added a gallery banner matching the icon.

### Fixed

- Fixed PEM files with explanatory text before or between `-----BEGIN` boundaries (for example `openssl x509 -text` output or PKCS#12 Bag Attributes) failing to parse (#78).

## 0.4.0 - 2026-09-30

### Added

- Added corrupt PKCS#12/PFX parser coverage for wrong passwords, truncated bundles, empty files, and non-PKCS#12 DER inputs.
- Added a contributors section to the README generated using the All Contributors specification and documented the management commands.
- Added a reusable VSIX packaging smoke check that audits package contents and uploads the generated VSIX artifact in CI.
- Added a contributor project map that explains repository areas, ownership, and validation paths.
- Added automated Marketplace readiness checks for README copy, screenshots, manifest metadata, and risky security claims.
- Added a bounded parsed document cache for repeated certificate reads across the editor, explorer, and diagnostics.
- Added workspace scan limits and exclude settings for the Certificates explorer.
- Added configurable Certificates explorer auto-refresh behavior for large workspaces.
- Added lightweight webview state restoration for certificate tabs without retaining hidden webview contexts.
- Added a compact certificate chain summary for multi-certificate webviews.
- Added a pre-merge security review checklist for CodeQL, GitHub Advanced Security, GitGuardian, Dependabot, and related automation comments.
- Added webview rendering hardening tests for hostile certificate, error, and key fields.
- Documented the VS Code and Node compatibility policy for dependency and API baseline changes.

### Changed

- Changed the release job to run the lockfile-pinned `@vscode/vsce` through `pnpm exec` instead of resolving the latest version with `npx --yes` at publish time.

### Security

- Updated the development dependency security floor for `brace-expansion`, `fast-uri`, `js-yaml`, `markdown-it`, `qs`, and `undici`, clearing the current high, moderate, and low advisories without a major-version upgrade.
- Bumped the `fast-uri` and `linkify-it` pnpm overrides to patched releases, clearing GHSA-v2hh-gcrm-f6hx (CVE-2026-16221) and GHSA-v245-v573-v5vm (CVE-2026-59887) from the development dependency tree.
- Declared explicit read-only `contents` permissions on both CI jobs instead of relying on the repository-wide default.
- Excluded `AGENTS.md` from the published VSIX so internal working agreements and local tooling paths no longer ship to Marketplace users.
