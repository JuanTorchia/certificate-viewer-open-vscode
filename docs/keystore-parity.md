# Keystore management parity

Research checked on 2026-12-05. Product names and download counts are snapshots,
not compatibility guarantees.

## Public competitor surface

| Capability | SSL-Toolbox | Key Explorer | CertView 1.4 / 0.10 target |
| --- | --- | --- | --- |
| Open and inspect certificate/keystore entries | Yes | Free core | Yes, free |
| Create/import/export certificates | Yes | Classical import/export is free | Yes, free |
| Add, remove, rename and update keystore entries | Yes | In-place editing is Pro | Yes, free |
| Change keystore or entry protection | Described as entry updates | Re-encrypting is Pro | Yes, free |
| JKS and PKCS#12 | Java KeyStore focus | Yes; also JCEKS, BKS and UBER | JKS and PKCS#12 |
| PEM certificate/key-pair bundles | Requested/limited in the public project | Free inspection; editing/export varies by tier | Yes |
| Generate keys and certificates | Yes, including renewal | Generation/CA workflows vary by tier | Self-signed certificate or CSR |
| Compare entries | No explicit public claim | Analysis is free | Yes |
| Offline local operation | Local IDE workflow | Native IDE toolkit | Yes; no telemetry |

SSL-Toolbox's Marketplace listing and public repository describe certificate
creation/import/export, entry add/remove/update, certificate viewing and renewal.
Its public README does not document exact supported algorithms, password-change
semantics or transactional file safety, so the table does not infer them.

Key Explorer's Marketplace listing documents PKCS#12, JKS and JCEKS plus BKS,
UBER and PKCS#11, and its 2026.2 release notes distinguish the free inspection,
analysis and classical-export core from Pro in-place editing (add, delete,
modify, re-encrypt and save). Its listing also documents PEM private keys,
encrypted keys, combined key-pair files, CSRs and CRLs. CertView deliberately
targets the common local-file JKS/PKCS#12/PEM workflow rather than HSM, ACME,
local-CA, post-quantum or CBOR/COSE features.

Sources:

- [SSL-Toolbox Marketplace](https://plugins.jetbrains.com/plugin/25216-ssl-toolbox)
- [SSL-Toolbox public repository](https://github.com/cortiz/ssl-toolbox)
- [Key Explorer Marketplace](https://plugins.jetbrains.com/plugin/32157-key-explorer)
- [Key Explorer 2026.2.2 release notes](https://plugins.jetbrains.com/plugin/32157-key-explorer/versions/stable/1168307)

At the research date the Marketplace public API reported roughly 77,000
SSL-Toolbox downloads and 21,000 Key Explorer downloads. Download totals are
context only; they do not affect the parity definition.

## CertView management contract

The two CertView editions expose the same local operations:

- create an empty JKS or PKCS#12 keystore;
- import a PEM/DER certificate, a PEM private key plus chain, or entries from a
  PKCS#12 file;
- export a certificate, certificate chain, unencrypted PKCS#8 PEM key (only
  after an explicit private-key export warning), or a password-protected
  PKCS#12 entry;
- rename or delete an alias;
- change the keystore password and a private-key entry password;
- convert JKS to PKCS#12, PKCS#12 to JKS, or either to a PEM bundle;
- generate RSA/EC key pairs with a self-signed certificate, or a PKCS#10 CSR,
  directly into a keystore;
- compare any two certificate-bearing entries using the existing field-by-field
  comparison.

JCEKS remains readable for compatibility but is not a write target. Secret-key
entries are listed but are never exported or converted.

## Safety and privacy

- Every mutation is prepared in memory first. Existing destination files are
  never replaced until the user confirms the exact path.
- A confirmed replacement first writes a sibling `<name>.bak`; if that name
  exists, CertView chooses `.bak-2`, `.bak-3`, and so on.
- Password prompts mask input. Passwords live in process memory only and are
  cleared where the platform permits. IDE PasswordSafe/SecretStorage is
  opt-in, never the default.
- Passwords, private-key bytes and decrypted keystore contents are never sent
  to logs, telemetry, notifications or exception details.
- All parsing and writing is offline. The only CertView network feature remains
  the separately invoked TLS chain fetcher.
- Imports reject duplicate aliases unless the user chooses a different alias;
  rename rejects an existing target alias.
- Private-key export has a separate, explicit confirmation because PEM output
  is unencrypted. PKCS#12 is the recommended export for private keys.

## Interoperability evidence

Fixtures are generated during tests with JDK `keytool` and OpenSSL when those
tools are available. Tests reopen files written by CertView, verify aliases,
chains and password changes, and invoke `keytool -list` against generated JKS
and PKCS#12 outputs. Committed fixtures contain no production credentials.
