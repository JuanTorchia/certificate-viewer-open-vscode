# CertView diffusion drafts

These drafts are intentionally not posted. They are ready for Juan's review and
should be adapted to each community's rules before publication.

## Ranked channels

1. **VS Code Marketplace release notes** — reaches users already looking for an
   extension and can point to the real screenshots and safe examples.
2. **Open VSX release notes** — reaches VSCodium, Cursor, Windsurf, and Gitpod
   users through the channel they already trust.
3. **Dev.to or Hashnode technical article** — CertView has enough implementation
   depth for a useful article about safe local certificate inspection rather than
   a promotional announcement.
4. **Relevant certificate/PKI community** — a concise request for feedback on
   diagnostics and examples can reach practitioners, but only after checking the
   community's self-promotion policy.
5. **Hacker News Show HN** — broad reach, but a lower-fit audience and a higher
   bar for a concrete technical story.
6. **Curated VS Code/security awesome lists** — durable discovery, provided the
   list accepts commercial-maintainer open-source extensions.

## Marketplace and Open VSX short copy

> CertView inspects X.509 certificates, chains, CSRs, CRLs, keys, JKS and PKCS#12
> stores inside VS Code. It works locally without telemetry, adds expiry and
> profile diagnostics to Problems, and includes Certificate Radar, cert-manager
> validation, explicit remote TLS checks, and safe synthetic examples.

## Community post draft

**Title:** CertView: inspect and lint X.509 files locally in VS Code

I maintain CertView, an MIT-licensed VS Code extension for inspecting X.509
certificates without sending certificate or key material to a service. It opens
PEM/DER certificates, chains, CSRs, CRLs, JKS/PKCS#12 stores, and keys; surfaces
expiry and profile findings in Problems; and includes certificate Radar and
cert-manager YAML checks. Remote TLS and revocation checks are explicit actions,
not background telemetry. The repository now includes synthetic examples with
asserted diagnostics: https://github.com/JuanTorchia/certificate-viewer-open-vscode/tree/main/examples

Feedback on misleading diagnostics, missing synthetic fixtures, and editor
compatibility is especially useful. Please do not attach production certificates
or private keys to public reports.

## Show HN draft

**Title:** Show HN: CertView – offline X.509 inspection and certificate radar in VS Code

CertView is an MIT-licensed VS Code extension that turns common certificate
review tasks into an editor workflow: certificate/CSR/CRL details, ASN.1 trees,
chain-order and expiry diagnostics, workspace radar, cert-manager manifests, and
JKS/PKCS#12 inspection. Local files stay local and there is no telemetry; network
checks happen only when requested. The parser is exercised against a pinned
public interoperability corpus and the repository ships synthetic examples with
expected findings. Source: https://github.com/JuanTorchia/certificate-viewer-open-vscode

## Technical article outline

**Working title:** What a certificate viewer should check beyond `openssl x509 -text`

1. Treat certificates, chains, CSRs, CRLs, keys, and keystores as different data models.
2. Separate structural linting from trust and RFC 5280 path validation claims.
3. Put findings where developers work: the editor, Problems, and workspace scans.
4. Keep private-key handling and network checks explicit and bounded.
5. Test malformed inputs and real interoperability corpora without shipping secrets.
6. Give readers synthetic examples they can reproduce locally.

## Awesome-list pull request draft

> Add CertView, an MIT-licensed VS Code/Open VSX extension for offline X.509,
> CSR, CRL, key, and keystore inspection. It includes native diagnostics,
> certificate expiry radar, cert-manager validation, and synthetic examples.
