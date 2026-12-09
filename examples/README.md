# CertView examples

These fixtures are synthetic and safe to commit. Open this folder in VS Code with
CertView installed; none of the files contains a usable private key or production
certificate.

| Example | What to try | Expected result |
| --- | --- | --- |
| [`certificates/expired.pem`](certificates/expired.pem) | Open normally and inspect Problems | The viewer opens and the certificate is reported as expired |
| [`certificates/unordered-chain.pem`](certificates/unordered-chain.pem) | Open as text, then use the lightbulb on the chain warning | One `chain-order` warning; **Reorder certificate chain** produces leaf → intermediate → root |
| [`cert-manager/certificate-with-findings.yaml`](cert-manager/certificate-with-findings.yaml) | Open with the Red Hat YAML extension installed through CertView | Completion and hover work; six intentional CertView diagnostics appear |
| [`remote-hosts/certview-hosts.yaml`](remote-hosts/certview-hosts.yaml) | Run **CertView: Scan Hosts** only when network access is acceptable | The manifest has two valid entries and no syntax diagnostics; the scan makes explicit outbound TLS handshakes |
| [`conversion/README.md`](conversion/README.md) | Generate a local DER file, open it, and run **Convert to PEM** | CertView opens the DER certificate and creates a sibling PEM file without overwriting existing files |

CI reads these exact files and asserts the expected parser and diagnostic results.
When adding an example, keep it deterministic, synthetic, and free of secrets.
