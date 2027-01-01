# CertView: Certificate Viewer for X.509, PEM & Keystore

[![GitHub stars](https://img.shields.io/github/stars/JuanTorchia/certificate-viewer-open-vscode?style=social)](https://github.com/JuanTorchia/certificate-viewer-open-vscode)
[![CI](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/publish.yml/badge.svg)](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/publish.yml)
[![Marketplace](https://img.shields.io/visual-studio-marketplace/v/gmm.certview?label=VS%20Code%20Marketplace)](https://marketplace.visualstudio.com/items?itemName=gmm.certview)
[![Installs](https://img.shields.io/visual-studio-marketplace/i/gmm.certview)](https://marketplace.visualstudio.com/items?itemName=gmm.certview)
[![Open VSX](https://img.shields.io/open-vsx/v/gmm/certview?label=Open%20VSX)](https://open-vsx.org/extension/gmm/certview)
[![Open VSX downloads](https://img.shields.io/open-vsx/dt/gmm/certview?label=Open%20VSX%20downloads)](https://open-vsx.org/extension/gmm/certview)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Offline, no telemetry](https://img.shields.io/badge/offline-no%20telemetry-brightgreen)](#requirements)

**Inspect certificates without leaving VS Code.**
CertView helps you quickly answer who issued a certificate, when it expires, which names it covers, whether a chain is ordered as expected, and what fingerprints you need to copy for reviews or incidents.

Think of it as `openssl x509 -text -noout`, `openssl req -text` and `openssl crl -text` rendered inside the editor, for PEM, DER, CRT/CER, CSR, CRL, P7B, PKCS#12 (`.p12` / `.pfx`), JWK and key files.

![Open a PEM file, check expiry and details, and copy the SHA-256 fingerprint](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/docs/images/certview-demo.gif)

## Install

| Channel | Install |
| --- | --- |
| Visual Studio Code | [Install from VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=gmm.certview) |
| VSCodium, Cursor, Windsurf, Gitpod | [Install from Open VSX](https://open-vsx.org/extension/gmm/certview) |
| IntelliJ IDEA and compatible IDEs | [Install the CertView JetBrains plugin](https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer) |
| Product overview | [CertView for VS Code on gmmhub.net](https://gmmhub.net/products/certview-vscode) |

Or search for **CertView** in the Extensions view, then open any supported certificate file.

Want to test an upcoming change? See [how to opt into the CertView beta and
return to stable](docs/pre-release-channel.md#install-or-leave-the-beta). A beta
is published only when there is a change ready to test; it may not always be
available.

Local files are inspected offline, CertView does not include telemetry, and it never uploads certificate or key material. Network access is limited to TLS handshakes you start or explicitly enable; no application data is sent.

Open source on GitHub. If it helps you, a [star](https://github.com/JuanTorchia/certificate-viewer-open-vscode) helps others find it.

Built and maintained by [Juan Torchia](https://github.com/JuanTorchia) as part of [GMM Software Solutions](https://gmmhub.net/?utm_source=extension-readme&utm_medium=listing&utm_campaign=listing-links-202611&utm_content=certview-vscode-product). See the [CertView product page](https://gmmhub.net/products/certview-vscode?utm_source=extension-readme&utm_medium=listing&utm_campaign=listing-links-202611&utm_content=certview-vscode-product) for architecture, support boundaries, source, and release links.

Need help with this in your team's workflow? See [how to work with GMM](https://gmmhub.net/work-with-gmm?utm_source=extension-readme&utm_medium=listing&utm_campaign=listing-links-202611&utm_content=certview-vscode-work).

## Quality and release cadence

Changes accumulate on `main` instead of being published immediately. Stable
releases are limited to one per week, on Mondays. A candidate is promoted only
after the same code has spent at least 72 hours in the opt-in pre-release
channel for both the VS Code Marketplace and Open VSX, with
[CI](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/publish.yml)
green and no reported regressions. A later code, dependency, build, or packaging
change restarts that window. Only a CVE fix or a critical crash may bypass it,
and the release record must state why.

The [release policy and verification commands](RELEASING.md) describe the
promotion record and link each gate to its implementation. You can also inspect
the [current `Unreleased` changes](CHANGELOG.md#unreleased),
[workflow history](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions),
[published releases](https://github.com/JuanTorchia/certificate-viewer-open-vscode/releases),
[contribution checks](CONTRIBUTING.md#before-opening-a-pr), and
[private vulnerability reporting policy](SECURITY.md#reporting-a-vulnerability).

![Expiry warning banner](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-expiry-warning.png)

## What it does

Double-click any certificate file and instantly see:

- **Subject & Issuer** — every attribute of the name: Common Name, Organization and Country, and also Serial Number, Email, Domain Component, User ID, Organization Identifier and others; an attribute type CertView does not know is listed by its OID
- **Validity period** — clear expiry date, a visual status banner, a renew-before date, and the CA/B Forum SC-081 398/200/100/47-day public TLS schedule
- **Fingerprints** — certificate SHA-1/SHA-256 and key SPKI SHA-1/SHA-256 with one-click copy
- **Public key** — algorithm with key size or curve, such as `RSA-4096` or `EC-P-256`
- **Key parameters** — RSA public exponent and EC named curve aliases where the runtime exposes them
- **Extensions** — SANs, Key Usage, Extended Key Usage, Basic Constraints, Name Constraints, SCTs, and arbitrary critical or noncritical extensions
- **CSRs and CRLs** — CSR fingerprints, requested CSR SANs/extensions, CSR key fingerprints, and CRL issuer/update/signature metadata
- **Lint findings** — errors, warnings, and informational notices tied to RFC references
- **RFC tooltips** — hover over sections and fields for relevant RFC guidance
- **Local format coverage** — X.509 certificates, chains, CSRs, CRLs, PKCS#7 bundles, PKCS#12/PFX keystores, and public/private key files
- **Certificates explorer** — every certificate-related file in the workspace with a valid / expiring / expired status per certificate
- **Problems panel** — lint findings show up as native VS Code diagnostics, also while you edit PEM text
- **ASN.1 view** — *Show ASN.1 structure* on every certificate, CSR, and CRL, with OID names and decoded extension values
- **Opened by content** — a certificate, CSR, or CRL saved as `.txt`, `.key`, or without an extension gets an *Open in CertView* code lens
- **Embedded certificates** — hover and an *Inspect certificate* code lens on PEM blocks in any file, on `tls.crt`/`ca.crt` values of Kubernetes Secrets and Helm values, and on certificates in kubeconfig, Traefik `acme.json`, SAML metadata and JWKS
- **cert-manager validation** — CRD completion and hover plus workspace diagnostics for Certificates and ACME, CA, and SelfSigned issuers in YAML and Helm
- **Inspect Selection** — decode a certificate you selected or copied (PEM, PEM without headers, base64 DER, a Kubernetes `tls.crt` value, a JSON string with `\n`) without saving it to a file
- **Fetch Certificate Chain from Host** — connect to `host[:port]`, see the chain the server sends, whether it is trusted and matches the name, and save it as a PEM bundle
- **Remote Hosts Radar** — validate `certview-hosts.yaml` and scan its TLS endpoints into an urgency-sorted table with expiry, hostname, chain, trust, self-signed, Chrome P-256 CA, and weak-key status
- **Opt-in revocation status** — authenticate OCSP responses when AIA advertises OCSP, verify a CRL distribution point when there is no OCSP URL or the responder fails, with timeouts and short-lived caching
- **PEM syntax highlighting** — `BEGIN`/`END` boundaries and base64 bodies are colored when a `.pem` file is opened as text
- **Keystore manager** — create and edit JKS/PKCS#12 stores, import/export entries, change aliases and passwords, convert formats, generate a self-signed certificate or CSR, and compare entries; all offline and free

### Try the features with safe examples

All public examples are synthetic, commented, and exercised by CI. Start with the [examples guide](examples/README.md).

| Feature | Example | Expected result |
| --- | --- | --- |
| Certificate lint and expiry checks | [`expired.pem`](examples/certificates/expired.pem) | Viewer and Problems panel report an expired certificate |
| PEM chain review and reorder quick fix | [`unordered-chain.pem`](examples/certificates/unordered-chain.pem) | One `chain-order` warning and a reorder action |
| cert-manager completion and diagnostics | [`certificate-with-findings.yaml`](examples/cert-manager/certificate-with-findings.yaml) | Six documented diagnostics |
| Remote Hosts Radar manifest validation | [`certview-hosts.yaml`](examples/remote-hosts/certview-hosts.yaml) | Two valid targets and no manifest diagnostics; scanning is explicit and makes network connections |
| DER/PEM conversion | [conversion walkthrough](examples/conversion/README.md) | Build a local DER fixture, open it, then run **Convert to PEM** |

## Expiry warnings at a glance

Never get caught by a surprise certificate expiration. Files expiring within 30 days (configurable with `certview.warningDaysBeforeExpiry`) get a yellow warning banner; expired certificates show a red one. Files with several certificates (chains, bundles, keystores) also get one banner for the whole file at the top: expired, then not yet valid, then expiring, then valid, with the earliest expiry date — so an expired intermediate in the third tab is not missed.

## ASN.1 structure and files opened by content

Every certificate, CSR, and CRL card has **Show ASN.1 structure**: the full DER tree, indented like `openssl asn1parse -i`, with OID names and the DER inside OCTET and BIT STRINGs (extension values, public keys) decoded in place. Very large structures are cut at 5,000 nodes.

A certificate, PKCS#7 bundle, CSR, or CRL saved under another name (`.txt`, `.key`, `.log`, no extension) is recognised from its first 64 KiB: an **Open in CertView** code lens appears above its `BEGIN` line. Files that only hold private keys or ordinary text get nothing.

## Certificates inside YAML, JSON, and config files

Certificates embedded in other files are recognised where they sit:

- **PEM blocks** in any text file (YAML `|` blocks, `.env`, `.properties`, source code, JSON or Java strings with escaped `\n`)
- **Base64 values** of `tls.crt`, `ca.crt` and `caBundle` keys — Kubernetes `Secret` manifests (YAML or JSON), Helm values, webhook configurations — whether they hold DER or base64-encoded PEM
- **kubeconfig** `certificate-authority-data` and `client-certificate-data`, and the `certificate` bundles of a Traefik `acme.json`
- **SAML metadata and XML signatures**: `<ds:X509Certificate>` elements, with or without a namespace prefix, also wrapped over several lines
- **JWKS**: every entry of an `x5c` array

Hovering one shows the subject, issuer, validity (warning within `certview.warningDaysBeforeExpiry` days), SANs and SHA-256 fingerprint; an **Inspect certificate** code lens above it shows the name and expiry and opens it in the viewer as a read-only in-memory document. Only values that decode to a well-formed DER X.509 certificate count, so other base64 is ignored, and private keys are never decoded: `tls.key`, `client-key-data` and acme.json `key` get nothing. Documents over 5 MB are skipped and at most 100 places per document are reported. Turn it off with `certview.embeddedCertificates.enabled`.

## cert-manager YAML and Helm validation

CertView recognises `cert-manager.io/v1` `Certificate`, `Issuer`,
`ClusterIssuer`, and `CertificateRequest` resources. The bundled schema is
generated reproducibly from the [official cert-manager v1.22.0 CRDs](https://github.com/cert-manager/cert-manager/tree/v1.22.0/deploy/crds),
so the Red Hat YAML extension (installed with CertView as an extension pack) provides field completion,
validation, and field documentation without downloading a schema at runtime.
Hovering a resource summarizes the SANs, validity, key, rotation policy, and
issuer that will be requested. `CertificateRequest` is intentionally hover-only.

The **Problems** panel reports:

- `issuerRef` values whose Issuer or ClusterIssuer is absent from the workspace
- empty certificate names, repeated `dnsNames` (rejected since cert-manager 1.22) and SANs that do not cover Ingress or Gateway hosts using the same `secretName`
- invalid or very short `duration` / `renewBefore` values
- RSA keys below 2048 bits, unsupported algorithms, ECDSA or ML-DSA sizes, and explicit `rotationPolicy: Never`
- HTTP-01 solvers without one ingress selector, credential-less Cloudflare/Akamai/DigitalOcean DNS-01 solvers, and missing CA signing Secrets

ACME, CA, and SelfSigned issuers receive semantic validation; other issuer
types still receive CRD completion and hover. Dynamic Helm values are never
reported as missing workspace references, and missing-reference checks are
suppressed when the workspace YAML scan exceeds 1,000 files. The catalog
generator and input hashes are under `scripts/update-cert-manager-catalog.cjs`
and `catalog/cert-manager/`.

## Inspect a selection or the clipboard

**CertView: Inspect Selection** (Command Palette or editor context menu) opens the certificates in the selected text, or in the clipboard when nothing is selected, in the regular viewer. It understands:

- PEM blocks anywhere in the text, also inside JSON, YAML or Java strings with escaped `\n`
- PEM bodies without the `BEGIN`/`END` lines, and base64 or base64url DER on one or several lines
- Base64 of PEM text, as in the `tls.crt` and `ca.crt` values of a Kubernetes `Secret`

Only base64 that decodes to a well-formed DER X.509 certificate counts, so random base64 is never shown as a certificate. Private keys are never decoded: in a selected Secret, `tls.key` is skipped. The certificates open as a read-only in-memory document; nothing is written to disk. Input is capped at 5 MB and 1,000 certificates.

![Certificate details view](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-cert-details.png)

## Fetch a certificate chain from a host

**CertView: Fetch Certificate Chain from Host...** asks for `host[:port]` (the port defaults to 443; `[::1]:8443` and `https://` URLs work too) and an optional server name (SNI) to send and check, then connects with TLS and opens the chain in the viewer as a read-only in-memory document. A banner shows:

- whether the chain validates against the CA store VS Code's Node runtime uses (Node's bundled roots, plus the operating system's certificates when VS Code's `http.systemCertificates` setting adds them), with the OpenSSL reason when it does not, for example `UNABLE_TO_GET_ISSUER_CERT_LOCALLY` when the server omits the intermediate
- whether the leaf certificate matches the server name (SANs, or the address for IP hosts)
- the TLS version and cipher, and a **Save as PEM bundle** button (also *CertView: Save as PEM Bundle...* in the Command Palette)

The chain summary shows the order leaf → root, validity and days to expiry for each certificate, and the PEM bundle review findings apply as for files. Untrusted chains and name mismatches are reported, not refused, so broken servers can be inspected; nothing is sent to the server beyond the TLS handshake. Errors are explicit: DNS failure, connection refused, a 10-second timeout, and ports that do not speak TLS.

Limits: the chain is the one Node reports, ordered by issuer; when the root is in the trust store, Node appends it even if the server did not send it. STARTTLS (SMTP, IMAP, LDAP, Postgres) is not supported, and the connection is direct: the `http.proxy` setting and proxy environment variables are not used, so behind a proxy that blocks direct connections the fetch fails.

## Remote Hosts Radar

Keep the TLS endpoints a workspace depends on in `certview-hosts.yaml`, then run
**CertView: Scan Hosts** from the Command Palette. Comments, shorthand
`host:port` entries, and object entries with optional SNI and labels are
supported:

```yaml
# Production endpoints
hosts:
  - api.example.com:443
  - host: 10.0.0.12
    port: 8443
    sni: internal-api.example.com
    label: Internal API
```

The urgency-sorted table shows host, subject, issuer, days to expiry, and
status. It flags expired and soon-expiring leaf certificates, hostname
mismatches, incomplete chains, chains that end in a root VS Code does not trust
(`untrusted`), self-signed leaves, and weak keys. Malformed
manifest entries appear in the **Problems** panel before a scan.

Remote scans use a configurable timeout and parallel limit (10 seconds and four
connections by default). They are direct and send only the TLS handshake: no
HTTP, proxy negotiation, STARTTLS, revocation lookup, telemetry, or other
application data is sent. `certview.remoteHosts.scanOnStartup` optionally
rescans when the workspace opens and is disabled by default; it never runs in an
untrusted workspace.

## Certificate chains

Multi-certificate files (chains, P7B bundles) are displayed as tabbed panels — one tab per certificate in the chain.

![Certificate chain with tabs](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-chain-bundle.png)

## PEM bundle review

CertView reviews PEM files that hold several blocks (`fullchain.pem`, HAProxy-style `cert + key` files) and same-named certificate/key pairs (`server.crt` next to `server.key`, or `server.key` next to `server.crt`, `server.pem` or `server.cer`). Results appear in the **Problems** panel, on the PEM block they refer to, and as a **PEM bundle review** banner in the viewer:

- **Private key ↔ certificate** (error): the private key's public key (SPKI) is compared with the leaf certificate. A mismatch is what nginx, Apache and HAProxy report as `key values mismatch`. Encrypted private keys are reported as *not verifiable* (info); CertView never asks for key passwords.
- **Chain order** (warning): every certificate must be followed by the certificate that signed it (leaf → intermediates → root). The **Reorder certificate chain** quick fix (`Ctrl+.` / `Cmd+.` in the text editor) and the **Reorder chain** button in the viewer rewrite the file, keeping each PEM block, the text attached to it (for example `openssl s_client -showcerts` headers) and private key blocks unchanged.
- **Missing intermediate** (info): the leaf's issuer is not in the file and the leaf is not self-signed. A leaf + intermediate file without the root is not reported, because roots normally come from the client's trust store. It is informational because the intermediate may live in another file.

Signatures are verified locally with the certificates in the file; nothing is fetched (no AIA download). Disable the review with `certview.bundleReview.enabled`.

## CA certificates

Self-signed and CA certificates are clearly identified.

![CA certificate view](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-ca-certificate.png)

## Certificates explorer and Problems panel

The **Certificates** view in the Explorer sidebar lists every supported file in the workspace. Expand a file to see each certificate with a status icon and a short description: the expiry date, `Expires in 11d` when it is within 30 days, or `Expired 46d ago`. Expand a certificate for subject, issuer, validity, serial, SHA-256 fingerprint, curve, and public exponent; key files show algorithm, format, size or curve, and SPKI SHA-256. PKCS#12 entries open in the editor, because they may need a password.

Lint findings (expired or not-yet-valid certificates, missing SANs on TLS server certificates, weak signature algorithms, short RSA keys, CA and key usage mismatches, chain ordering problems) are also published to the **Problems** panel (`Ctrl+Shift+M` / `Cmd+Shift+M`) with their RFC or NIST reference, so they sit next to the rest of your workspace diagnostics. Diagnostics refresh when you open, edit, or save a supported file as text; live diagnostics skip text files larger than 1 MiB.

![Certificates explorer with expiring and expired status, lint findings, and the Problems panel](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-explorer-problems.png)

## Certificate Radar

The **Certificate Radar** view (Explorer sidebar) scans the workspace and lists every problem in one place:

- expired certificates (error) and certificates expiring within `certview.warningDaysBeforeExpiry` days, capped at a third of the certificate lifetime so 6-day certificates are not always expiring (warning)
- weak keys: RSA or DSA under 2048 bits, EC under 256 bits (warning)
- self-signed end-entity certificates (info); self-signed root CAs are not reported
- PEM chains in the wrong order (warning), the same check as the PEM bundle review
- password-protected keystores that could not be read (info)
- probable public TLS certificates over the current SC-081 maximum (error) or needing renewal automation before the next reduction (warning)
- publicly-trusted chains with an ECDSA P-256 CA certificate, root or intermediate: from 2027-03-15 [Chrome 164](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) and [Microsoft Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) reject them, including certificates already issued (warning before that date, error after it). When the P-256 CA is the root, the finding adds that [Windows stops trusting it on 2027-02-23](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md), and is an error from that date. A leaf's own P-256 key does not count, and private CAs are never reported: the chain must reach one of the public roots bundled with VS Code's Node.js runtime
- probable public TLS certificates that assert both serverAuth and clientAuth: [Chrome Root Program Policy 1.8 §1.3.2](https://googlechrome.github.io/chromerootprogram/crp/policy/) requires serverAuth-only certificates issued from 2027-03-15 (info before that date, warning after it; `certview.radar.clientAuthNotice`)

The Radar runs when VS Code starts (`certview.radar.scanOnStartup`) and shows a notification only when something is expired or expiring, with **Show findings**. Click a finding to open the file; use the refresh button to rescan. It honours `certview.workspace.excludeGlobs`, reads at most 2,000 files, and skips files over 5 MB. Keystores are read only when they open without a password or with a password you chose to remember; the Radar never prompts. **Check Workspace Revocation Status** is a separate explicit network action. It prefers authenticated OCSP and verifies the CRL when there is no OCSP URL or the responder fails or times out (the result names the method that answered), uses a seven-second request timeout and a 10 MiB response limit, and caches results briefly. The CRL fallback supports issuers such as Let's Encrypt, whose OCSP service ended in 2025. Short-lived certificates (at most 7 days, 10 before 2026-03-15) without OCSP or CRL are reported as exempt under the CA/B Forum Baseline Requirements instead of a bare unknown.

Sources: the official [CA/B Forum SC-081 ballot](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/),
[RFC 9919 SHA-256 OCSP profile](https://www.rfc-editor.org/rfc/rfc9919.html), and
[Let's Encrypt OCSP end-of-life notice](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life.html).

## Certificate Signing Requests

Open a `.csr` (PKCS#10) before sending it to a CA to check what you are about to request: subject, public key algorithm and size, signature algorithm, requested SANs and extensions, CSR SHA-1/SHA-256 fingerprints, SPKI fingerprints, and the public key PEM.

![CSR viewer with requested SANs, extensions, and fingerprints](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-csr-viewer.png)

## Public keys, private keys, and JWKs

`.key`, `.pub`, and `.jwk` files open as text by default. Run **CertView: Open Certificate** from the command palette or the editor context menu, or use **Open With... > Key Viewer**, to see the key type, algorithm (RSA, EC, Ed25519, Ed448, and runtime-supported ML-DSA), size or curve, format (PEM, DER, or JWK), SPKI SHA-1/SHA-256 fingerprints, and the public key as PEM. Matching SPKI fingerprints is a quick way to confirm that a private key, a CSR, and a certificate belong together. Encrypted private keys are detected but never decrypted. OpenSSH public keys, certificates (`-cert.pub`) and private keys, and RFC 4716 public keys show their type, size and `SHA256:` fingerprint as `ssh-keygen -l` prints it; minisign, signify, WireGuard and OpenPGP keys are recognised and never reported as errors.

![JWK file as text next to the CertView key viewer with SPKI fingerprints and public key PEM](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-key-viewer.png)

## Certificate Revocation Lists

CRL files open with issuer and update timestamps — no more decoding DER by hand.

![CRL viewer](https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/images/preview-crl-viewer.png)

## Keystores

PKCS#12 (`.p12`, `.pfx`), JKS and JCEKS keystores (`.jks`, `.jceks`, `.keystore`, `.truststore` and the JDK `cacerts`) open in the viewer with every certificate they hold and a list of their entries by alias. The viewer lists private and secret key entries by alias only and never exposes key bytes. The separately invoked keystore manager can decrypt a private-key entry after its password prompt and export it only after an additional unencrypted-key warning; secret keys are never decrypted or exported. The JKS/JCEKS reader is CertView's own and checks the store's integrity digest with the password; BKS and UBER keystores are not supported.

Stores without a password open directly. Otherwise CertView asks for the password, and after a successful open offers to **remember** it. Remembered passwords are kept only in VS Code's secret storage (the operating system keychain), keyed by file, and only when you choose *Remember*. A remembered password that stops working is forgotten and you are asked again; **Forget saved password** in the viewer removes it.

PKCS#12 files show the PBE and MAC algorithms they use. Stores protected with
legacy RC2-40, 3DES or a SHA-1 MAC still open through node-forge; the viewer
explains why OpenSSL 3 may report `unsupported` and provides explicit `openssl
pkcs12 -legacy` export and modern AES/SHA-256 re-encode commands. Stores with an
RFC 9579 PBMAC1 MAC (`openssl pkcs12 -export -pbmac1_pbkdf2`, and the JDK 28
`keytool` default) are verified with PBKDF2 and HMAC; a MAC CertView cannot verify
is reported as unsupported instead of as a wrong password.

## Tools: convert, generate, compare, local CA

Three commands in the Command Palette and the Explorer context menu:

- **CertView: Convert to PEM** — writes the certificates of a keystore (PKCS#12, JKS, JCEKS), a DER certificate, or a PKCS#7 bundle to `<name>.pem` next to the source and opens it. Duplicates are dropped; private keys are never exported. A file that is already PEM gets a message instead.
- **CertView: Generate Self-Signed Certificate...** — asks for the common name, DNS names (wildcards allowed) and IP addresses, validity, key type (RSA 2048/3072, EC P-256/P-384), file name, and a PKCS#12 password (twice, at least 6 characters). It writes `<name>.p12` (certificate and private key, password protected) and `<name>.pem` (certificate only) next to the selected file or folder. The key is generated locally, exists only inside the PKCS#12, and is never shown. The certificate is X.509 v3 with Basic Constraints CA:false and Key Usage (both critical), Extended Key Usage serverAuth, the SANs, and a Subject Key Identifier.
- **CertView: Compare Certificates...** — select two files in the Explorer (or pick them), choose a certificate when a file holds several, and VS Code's diff editor shows the two certificates field by field, titled with how many fields differ — handy to see exactly what a renewal changed.
- **CertView: Local Development CA...** — creates
  `CertView Local Dev CA <user>@<host>` in VS Code's CertView configuration
  directory with an AES-256-encrypted private key. It issues EC P-256
  certificates for `localhost`, multiple DNS names, wildcards, IPv4 and IPv6
  SANs with configurable validity up to 825 days, exporting a PEM key, PEM
  certificate, password-protected PKCS#12 and JKS without overwriting files.
  The mkcert-style PEM key is unencrypted, so CertView requires a separate
  warning confirmation and writes it with owner-only permissions where supported.
  Install/uninstall supports Linux (`update-ca-certificates`/`update-ca-trust`),
  macOS (`security`), Windows (`certutil`) and a chosen JDK `cacerts`. CertView
  shows the exact command in a modal confirmation before opening it in a
  visible terminal, so trust is never installed silently.

The tools never overwrite a file: when `name.pem` exists they write `name-2.pem`, then `name-3.pem`.

## Supported formats

| Extension | Format |
| --- | --- |
| `.pem` | PEM — single certificate, certificate chain, public key, private key (including OpenSSH), mixed certificate/key bundle, or DH/DSA/EC parameters |
| `.cer` `.crt` | DER or PEM certificate, or binary PKCS#7 bundle |
| `.der` | DER binary certificate, with DER SPKI/PKCS#8 key fallback, or binary PKCS#7 bundle |
| `.p7b` `.p7c` `.p7` | PKCS#7 / CMS certificate bundle, DER or BER (indefinite length), PEM labels `PKCS7`, `CMS`, `PKCS #7 SIGNED DATA` and `CERTIFICATE CHAIN` |
| `.crl` | Certificate Revocation List |
| `.csr` | Certificate Signing Request (PKCS#10) |
| `.p12` `.pfx` | PKCS#12 keystore — password prompt if protected |
| `.jks` `.jceks` `.keystore` `.truststore` `cacerts` | Java keystore (JKS, JCEKS or PKCS#12, recognised by content). The default password of a JDK `cacerts` is `changeit`; recent JDKs ship it without one |
| `.key` `.pub` | PEM or DER public keys and unencrypted private keys, plus encrypted private-key detection without decryption prompts; OpenSSH, RFC 4716, minisign, WireGuard and OpenPGP keys are recognised |
| `.jwk` | JSON Web Key public keys |

PEM text can be UTF-8 or UTF-16 with a byte order mark.

Certificate-like files open in CertView by default. Key and JWK files stay text-first on normal open; use **Open With...** or **CertView: Open Certificate** when you want CertView to inspect them.

## Workspace scanning

The Certificates panel scans supported files in the current workspace. Large repositories can tune that scan without changing project files:

- `certview.workspace.maxFiles` limits how many certificate-related files the panel shows before adding a limit notice.
- `certview.workspace.excludeGlobs` adds VS Code glob patterns to skip generated or vendor folders, such as `**/dist/**`, `**/build/**`, or `**/vendor/**`.
- `certview.workspace.autoRefresh` controls whether the panel automatically refreshes when supported certificate-related files change. Disable it in very large workspaces if file watcher churn is noisy, then use the refresh button manually.

VS Code glob patterns use `/` as the path separator, including on Windows.

## Usage

- **Open a certificate-like file** → the viewer opens automatically on double-click
- **Open a key or JWK file** → VS Code opens it as text/JSON by default; use **Open With...** for CertView
- **Right-click** any supported file → *CertView: Open Certificate*
- **Certificates panel** in the Explorer sidebar lists all cert files in the workspace
- **Hover** sections or fields in the certificate view to see RFC context
- **Hover or focus** the `?` indicator beside fields and sections to see RFC context inside the webview
- **Copy lint report** from the validation banner for JSON output suitable for issue comments or reviews
- **Open as text** at the bottom of the viewer switches back to the raw file
- **Problems panel** (`Ctrl+Shift+M`) lists CertView lint findings for open supported files

## Project status and collaboration

CertView is open to focused contributions in parsing, diagnostics, webview UX, test fixtures, documentation, and Marketplace presentation.

- See [ROADMAP.md](ROADMAP.md) for planned work and help-wanted areas.
- See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- See [SECURITY.md](SECURITY.md) before reporting parser, rendering, denial-of-service, or secret-handling concerns.
- Please do not attach private keys, production certificates, customer certificates, tokens, passwords, or proprietary PKI material to public issues.

## Contributors

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/JuanTorchia"><img src="https://avatars.githubusercontent.com/u/54363948?v=4?s=100" width="100px;" alt="Juan Torchia"/><br /><sub><b>Juan Torchia</b></sub></a><br /><a href="https://github.com/JuanTorchia/certificate-viewer-open-vscode/commits?author=JuanTorchia" title="Code">💻</a> <a href="https://github.com/JuanTorchia/certificate-viewer-open-vscode/commits?author=JuanTorchia" title="Documentation">📖</a> <a href="#maintenance-JuanTorchia" title="Maintenance">🚧</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Kanneboinashivakumar"><img src="https://avatars.githubusercontent.com/u/155247140?v=4?s=100" width="100px;" alt="Kanneboina Shiva Kumar"/><br /><sub><b>Kanneboina Shiva Kumar</b></sub></a><br /><a href="https://github.com/JuanTorchia/certificate-viewer-open-vscode/commits?author=Kanneboinashivakumar" title="Documentation">📖</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/alpinesox"><img src="https://avatars.githubusercontent.com/u/76266335?v=4?s=100" width="100px;" alt="alpinesox"/><br /><sub><b>alpinesox</b></sub></a><br /><a href="https://github.com/JuanTorchia/certificate-viewer-open-vscode/commits?author=alpinesox" title="Code">💻</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

## Settings

<!-- certview-settings:start -->
| Setting | Default | Description |
| --- | --- | --- |
| `certview.warningDaysBeforeExpiry` | `30` | Number of days before expiry to show the warning banner and the "Expires in Nd" label in the Certificates explorer |
| `certview.workspace.maxFiles` | `200` | Maximum number of certificate-related files to show in the Certificates explorer. CertView asks VS Code for one extra result to detect when the scan was limited. |
| `certview.workspace.excludeGlobs` | `[]` | Additional VS Code glob patterns to exclude from the Certificates explorer scan. Use forward slashes in globs, for example **/dist/** or **/vendor/**. |
| `certview.workspace.autoRefresh` | `true` | Automatically refresh the Certificates explorer when supported certificate-related files change. Disable this in very large workspaces and use the manual refresh command instead. |
| `certview.bundleReview.enabled` | `true` | Review PEM bundles and certificate/key pairs: private key match, chain order, and missing intermediate. |
| `certview.embeddedCertificates.enabled` | `true` | Show a hover and an Inspect certificate code lens on certificates embedded in text files. |
| `certview.radar.scanOnStartup` | `true` | Scan the workspace with the Certificate Radar when VS Code starts, and notify about expired or expiring certificates. |
| `certview.radar.clientAuthNotice` | `true` | Show a Certificate Radar notice for public TLS certificates that assert both serverAuth and clientAuth. |
| `certview.remoteHosts.scanOnStartup` | `false` | Scan certview-hosts.yaml when VS Code starts. |
| `certview.remoteHosts.parallelLimit` | `4` | Maximum number of remote TLS handshakes CertView runs in parallel. |
| `certview.remoteHosts.timeoutSeconds` | `10` | Timeout in seconds for each remote TLS handshake. |
| `certview.ratingPrompt.enabled` | `true` | Occasionally ask for a rating or a GitHub star after regular use. |
<!-- certview-settings:end -->

This table is generated from `package.json` by `pnpm docs:settings`; CI checks it with `pnpm docs:settings:check`.

## Requirements

- VS Code 1.85 or later
- Maintainer guidance for VS Code and Node baseline changes is documented in [CONTRIBUTING.md](CONTRIBUTING.md#compatibility-policy)
- Local files are inspected offline and there is no telemetry. Network access is limited to direct TLS handshakes from *Fetch Certificate Chain from Host* and *Scan Hosts*, plus explicit OCSP/CRL revocation checks; automatic host scanning and revocation lookup are opt-in
- Files larger than 5 MiB (20 MiB for `.crl` files) are refused before parsing to protect the VS Code extension host from unbounded certificate, CRL, PKCS#7, or PKCS#12 processing

## FAQ and troubleshooting

### Why did my key or JWK open as text?

Keys are text-first so CertView never takes over ordinary source files unexpectedly. Use **Open With... > Key Viewer** or **CertView: Open Certificate**.

### Why does a password-protected keystore keep asking for its password?

CertView remembers a password only after a successful open and only when you choose **Remember**. The value is stored in VS Code SecretStorage, not in workspace settings. A changed or invalid password is forgotten automatically.

### Why does host scanning fail behind my proxy?

Remote host checks use a direct TLS socket and do not use `http.proxy` or proxy environment variables. If direct egress is blocked, scan from a network that permits the connection or inspect a saved certificate locally.

### Why is a certificate warning advisory rather than a trust result?

CertView performs structural and profile linting; it does not replace a platform trust engine or a full RFC 5280 certification-path validator. See [Security and validation notes](#security-and-validation-notes).

### The viewer does not open or diagnostics look wrong. What should I include in a report?

Confirm VS Code 1.85+, record the CertView version and OS, and reproduce with a synthetic file from [`examples/`](examples/). Do not attach production certificates or private keys. Ask usage questions in [GitHub Discussions](https://github.com/JuanTorchia/certificate-viewer-open-vscode/discussions/categories/q-a) and report reproducible bugs with the [bug form](https://github.com/JuanTorchia/certificate-viewer-open-vscode/issues/new?template=bug_report.yml).

## Security and validation notes

- The viewer performs offline structural and profile lint checks for validity dates, CA/key usage consistency, SAN presence and criticality, extension criticality, and unrecognized extensions.
- Multi-certificate files are checked for issuer/subject ordering, CA marking, keyCertSign usage, validity nesting, and path length constraints. These checks are not full RFC 5280 certification path validation.
- Critical and noncritical X.509 v3 extensions are shown with OID, display name, and decoded or hexadecimal value where available. The local OID registry includes common X.520/RDN, PKCS #9, EKU, CA/B Forum policy, public-key algorithm, named-curve, Brainpool, SM2, Microsoft, and Certificate Transparency OIDs. Well-formed Certificate Transparency SCT lists are decoded into SCT entries with version, known log name, log ID, timestamp, and signature algorithm; malformed SCT values fall back to raw DER. The built-in CT log names cover current and recent Google CT log list v3 entries for major operators, including Google, Cloudflare, DigiCert, Sectigo, Let's Encrypt, TrustAsia, Geomys, and IPng Networks.
- CSR parsing extracts subject fields, CSR fingerprints, requested subjectAltName entries, requested extension names, public-key metadata, public-key PEM, and SPKI fingerprints where supported by the runtime.
- CRL parsing extracts issuer, thisUpdate, nextUpdate, revoked-entry count, signature algorithm, selected CRL extensions, and CRL fingerprints.
- Mixed PEM files that contain both certificate and key blocks are shown as a bundle instead of dropping key blocks.
- Public and private key views include SHA-1 and SHA-256 fingerprints over the DER-encoded SubjectPublicKeyInfo.
- Certificates whose key BoringSSL cannot decode (brainpool, Ed448, RSA-PSS, SLH-DSA) are read from their DER, so they open inside VS Code with the same fields, key details and fingerprints as on Node.js. A certificate in a bundle that cannot be read at all is listed above the others instead of failing the whole file.
- PEM files are read up to 1,000 blocks, enough for system trust bundles such as `/etc/ssl/certs/ca-certificates.crt` and curl's `cacert.pem`. `BEGIN TRUSTED CERTIFICATE` (OpenSSL trust settings, RHEL's `ca-bundle.trust.crt`) and `BEGIN X509 CERTIFICATE` blocks open as certificates.
- Newer algorithms such as ML-DSA depend on the VS Code extension host's Node.js and crypto library. VS Code's Electron uses BoringSSL, which loads only seed-only ML-DSA/ML-KEM private keys and has no SLH-DSA; CertView then reads the key's PKCS#8 itself and shows the algorithm and private key encoding (seed, expanded or both), retries with the seed, and takes the public key from SLH-DSA and expanded ML-KEM keys. Only an expanded-only ML-DSA key lacks a fingerprint there.
- Algorithm support is runtime-dependent. CertView displays algorithms that Node.js can parse from X.509 SubjectPublicKeyInfo, PKCS#8, SPKI, or JWK inputs. RSA, RSA-PSS, EC, Ed25519, Ed448, ML-DSA, ML-KEM and SLH-DSA keys are covered by tests, and the unit suite also runs inside VS Code's Electron runtime in CI.
- The key viewer and bundle review detect encrypted private-key files without decrypting or prompting. The explicitly invoked keystore manager prompts only for the keystore/entry operations the user selected.
- The PEM bundle review reads at most one same-named sibling file (subject to the 5 MiB limit), compares public keys only, and never displays or copies private key material.
- CertView works in [Restricted Mode](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust): viewing, diagnostics, the Certificate Radar and explicit commands stay available, and the startup host scan of `certview-hosts.yaml` is skipped until you trust the workspace.
- Lint, SC-081 and point-in-time revocation findings are advisory. They do not establish certificate trust, complete WebPKI compliance, RFC 5280 path validation, FIPS compliance, Common Criteria conformance, or organizational policy compliance.

## JKS and PKCS#12 management

Run **CertView: Create or Manage Keystore...** from the Command Palette or a
`.jks`, `.p12`, or `.pfx` file's Explorer menu. It creates keystores; imports
PEM/DER certificates, private keys and chains, or PKCS#12 entries; exports a
certificate, chain, explicitly confirmed unencrypted key, or password-protected
PKCS#12 entry; renames/deletes aliases; changes store/entry passwords; converts
JKS ↔ PKCS#12 (or exports a PEM bundle); generates RSA/EC key pairs with a
self-signed certificate or PKCS#10 CSR; and compares certificate-bearing
entries. [Parity research and exact safety contract](https://github.com/JuanTorchia/certificate-viewer-open-vscode/blob/main/docs/keystore-parity.md).

CertView never replaces a file silently. A confirmed replacement first creates
a sibling `.bak` (`.bak-2`, `.bak-3`, … when needed). Passwords stay in memory
and are never logged. Remembering a viewer password in VS Code SecretStorage is
still separate and opt-in. JCEKS remains read-only; secret-key entries are never
exported or converted.

**Rate / star / report issues** — if CertView helps you, [leave a review on the Marketplace](https://marketplace.visualstudio.com/items?itemName=gmm.certview&ssr=false#review-details) or [Open VSX](https://open-vsx.org/extension/gmm/certview/reviews), or [star it on GitHub](https://github.com/JuanTorchia/certificate-viewer-open-vscode); bugs and gaps go to [GitHub issues](https://github.com/JuanTorchia/certificate-viewer-open-vscode/issues). The **CertView: Star on GitHub / Report an Issue** command opens these pages from the Command Palette.

## Release Notes

### 0.16.2

- Fetching a chain and the Remote Hosts Radar work with internationalized domain names such as `bücher.de`. The SC-081 lifetime check counts both ends of the validity period, as the Baseline Requirements do, so a certificate one second over the limit is reported.

### 0.16.1

- Brainpool, Ed448, RSA-PSS and SLH-DSA certificates open inside VS Code instead of "Failed to parse", and one unreadable certificate no longer hides the rest of the file. System trust bundles with more than 100 certificates and `TRUSTED CERTIFICATE` PEM blocks open. Names with accents or other non-ASCII characters are no longer garbled, every common name is shown, and negative serial numbers are formatted and flagged.

### 0.16.0

- The occasional rating prompt adds a **Star on GitHub** action and now also appears in VSCodium, Cursor, Windsurf and other VS Code-based editors, where **Rate** opens Open VSX reviews. New command: **CertView: Star on GitHub / Report an Issue**.

### 0.15.1

- PKCS#12 stores with a PBMAC1 MAC (RFC 9579) open with the right password instead of reporting it as wrong, and unsupported MACs are no longer reported as wrong passwords. ML-DSA, ML-KEM and SLH-DSA private keys open inside VS Code (Electron/BoringSSL) with their algorithm, encoding and fingerprint.

### 0.15.0

- Revocation checks fall back to the CRL when OCSP fails or times out; short-lived certificates get a lifetime-relative expiry threshold and a revocation-exemption explanation; CRLs and CSRs signed with ML-DSA, SLH-DSA or Ed448 are named; the Certificate Radar notes public TLS certificates that still assert clientAuth.

### 0.14.2

Adds CI-validated public examples, every installation channel, generated settings documentation, focused troubleshooting, and Discussions-based support routing.

### 0.14.1

Hardens certificate parsing with a pinned public interoperability corpus and validates both VS Code 1.85.0 and the latest stable release in CI.

### 0.14.0

- SC-081 public TLS lifetime and renew-before guidance, visible legacy PKCS#12 algorithms with OpenSSL 3 migration commands, and explicit authenticated OCSP/signed-CRL checks in the viewer and Certificate Radar.

### 0.13.0

- Remote Hosts Radar: validate a commented `certview-hosts.yaml` manifest and scan its endpoints into an urgency-sorted table with subject, issuer, days to expiry, hostname, chain, self-signed, and weak-key status. Direct scans default to four parallel TLS handshakes and a 10-second timeout; optional startup scanning is disabled by default.

### 0.12.0

- cert-manager v1 Certificate, Issuer, ClusterIssuer, and read-only
  CertificateRequest support in YAML/Helm: official-CRD completion and hover,
  issuance previews, and conservative workspace diagnostics for references,
  TLS hosts, renewal, keys, rotation, ACME solvers, and CA Secrets.

### 0.11.0

- Local development CA with encrypted key storage; DNS, wildcard and IP SAN
  issuance; encrypted PEM, PKCS#12 and JKS exports; and explicitly confirmed
  OS/JDK trust install and uninstall commands.

### 0.10.0

- Full offline JKS/PKCS#12 keystore manager, free: create/import/export,
  alias and password changes, conversion, key/certificate or CSR generation,
  and entry comparison. Confirmed overwrites always create an automatic backup;
  `keytool` interoperability is covered by tests.

### 0.9.1

- Security: rebuilt the certificate webview with DOM and text nodes so certificate fields and parser output cannot be reinterpreted as markup.

### 0.9.0

- *CertView: Fetch Certificate Chain from Host...*: connect to `host[:port]` with an optional SNI name, open the served chain read-only with trust, name match, expiry and bundle review results, and save it as a PEM bundle. The only network feature; it connects only when you run it, directly and without a proxy.

### 0.8.1

- Listing only: GMM Hub links carry campaign parameters and one line links to working with GMM. No changes to behavior, permissions or telemetry.

### 0.8.0

- Embedded certificates: hover and an *Inspect certificate* code lens on PEM blocks in any file and on `tls.crt`/`ca.crt`/`caBundle` values of Kubernetes Secrets and Helm values. Private keys are never decoded.
- *CertView: Inspect Selection*: open the certificates in the selection or clipboard (PEM, headerless PEM, base64 DER, escaped `\n` strings, Secret values) without saving a file.

### 0.7.0

- Java keystores: JKS and JCEKS files open with their certificates and an entry list; private and secret keys are never decrypted or shown. Keystore passwords can optionally be remembered in VS Code's secret storage.
- Viewer: file validity banner, *Show ASN.1 structure* on certificates, CSRs and CRLs, and an *Open in CertView* code lens for certificates saved as `.txt`, `.key` or without an extension.
- Certificate Radar: a workspace view of expired and expiring certificates, weak keys, self-signed leaf certificates, out-of-order chains and unreadable keystores, scanned on startup.
- Tools: *Convert to PEM*, *Generate Self-Signed Certificate* (SANs, PKCS#12 plus PEM, key only inside the password-protected PKCS#12) and *Compare Certificates*.
- Certificate parsing and linting run in a worker thread so large files do not block the editor; PKCS#12 files with EC certificates now show them.

### 0.6.0

- New PEM bundle review: flags a private key that does not match its certificate, out-of-order chains (with a "Reorder certificate chain" quick fix) and missing intermediates, in the Problems panel and the viewer. Toggle with `certview.bundleReview.enabled`.
- Updated the bundled node-forge runtime to 1.4.4.

### 0.5.4

- Updated the bundled node-forge runtime to 1.4.2 with PEM decoding and PKCS#12 security fixes.
- Reject mismatched PEM boundaries and report invalid PKCS#12 iteration metadata without prompting for a different password.
- Retained VS Code 1.85 / Node 18 compatibility; added runtime audit and parser compatibility checks to CI.

### 0.5.3

- The Certificates explorer now follows `certview.warningDaysBeforeExpiry` for "Expires in Nd" labels instead of a fixed 30 days.
- Removed the `certview.showExpiredWarning` and `certview.defaultView` settings, which had no effect.

### 0.5.2

- Documented the Certificates explorer status view, Problems panel diagnostics, the CSR viewer, the key and JWK viewer, and PEM syntax highlighting, with new screenshots.
- Added the Open VSX listing for VSCodium, Cursor, Windsurf, and Gitpod users.

### 0.5.1

- Fixed two denial-of-service issues where a crafted PEM or PKCS#12/PFX file could freeze the VS Code extension host.

### 0.5.0

- Fixed PEM files with explanatory text before or between `-----BEGIN` boundaries (for example `openssl x509 -text` output or PKCS#12 Bag Attributes) failing to parse.
- Added an optional, non-modal Marketplace rating prompt after regular use; it never appears more than twice and can be turned off with `certview.ratingPrompt.enabled`.
- Unified the listing name, added an animated demo, and moved the Marketplace category from `Other` to `Linters`.

### 0.4.0

- Added compact certificate-chain summaries, parsed-document caching, bounded workspace scanning, configurable auto-refresh, and safer webview restoration.
- Expanded X.509, CSR, CRL, PKCS#7, PKCS#12/PFX, PEM, DER, JWK, and key parsing coverage with malformed-input and hostile-rendering tests.
- Kept key and JWK files text-first while preserving explicit CertView inspection through **Open With...** and the command palette.
- Hardened packaging and development dependencies; the audited VSIX contains only runtime assets and the extension remains offline with no telemetry.

### 0.3.5

- Hardened certificate, PKCS#7, PKCS#12, PEM, DER, CSR, CRL, and key parsing paths with explicit input and PEM block limits to reduce extension-host DoS risk.
- Expanded X.509 extension decoding, advisory lint findings, chain-structure checks, Certificate Transparency SCT display, and RFC/NIST/ISO field help in the webview.
- Added native VS Code Problems diagnostics for certificate lint findings.
- Added PEM, DER, JWK, public-key, private-key, mixed certificate/key bundle, encrypted private-key metadata, and runtime-dependent ML-DSA key handling.
- Improved CSR and CRL detail extraction, including public-key metadata, SPKI fingerprints, CRL timing fields, selected CRL extensions, and fingerprints.
- Clarified PKCS#12 handling in the tree view: `.p12` and `.pfx` files may require an interactive password prompt, so the tree shows an informational item and the editor view performs the actual inspection.
- Kept dependency management on pnpm, removed the duplicate npm lockfile, and pinned CI to `pnpm@9.15.9` for reproducible release builds.

### 0.3.4

- Added certificate lint findings in the viewer and native VS Code Problems diagnostics
- Added broader X.509 extension decoding, chain checks, and path length validation
- Added PEM, DER, JWK, and runtime-dependent ML-DSA key viewing support
- Detects encrypted private keys without password prompts or decryption
- Hardened parsing with input limits and safer handling for newer certificate algorithms

### 0.3.1

- CI pipeline improvements and lint cleanup

### 0.3.0

- Added `.csr` support — Certificate Signing Request viewer
- Added `.p12` / `.pfx` support — extracts certificates from PKCS#12 keystores with password prompt

### 0.1.4

- Initial release — local certificate viewing
