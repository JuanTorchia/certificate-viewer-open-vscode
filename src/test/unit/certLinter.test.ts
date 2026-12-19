import * as assert from "assert";
import * as crypto from "crypto";
import { CertificateExtension, CertificateFinding } from "../../models/certificate";
import * as fs from "fs";
import * as path from "path";
import { validateCertificate } from "../../parsers/certLinter";
import { parseCertificateFile } from "../../parsers/certParser";
import { CT_LOG_NAMES } from "../../parsers/ctLogs";

suite("certLinter", () => {
  test("flags duplicate extensions and weak RSA keys in isolation", () => {
    const x509 = {
      serialNumber: "01",
      validFrom: "Jan 01 00:00:00 2026 GMT",
      validTo: "Jan 01 00:00:00 2027 GMT",
      subjectAltName: undefined,
      ca: false,
    } as unknown as crypto.X509Certificate;
    const extensions: CertificateExtension[] = [
      { oid: "2.5.29.17", name: "Subject Alternative Name", critical: false, value: "DNS:example.com" },
      { oid: "2.5.29.17", name: "Subject Alternative Name", critical: false, value: "DNS:www.example.com" },
    ];

    const findings = validateCertificate({
      x509,
      subject: { commonName: "example.com" },
      keyUsage: [],
      extendedKeyUsage: ["TLS Web Server Authentication"],
      extensions,
      publicKeyAlgorithm: "RSA",
      publicKeySize: 1024,
      signatureAlgorithm: "sha256WithRSAEncryption",
    });

    assert.ok(findings.some(finding => finding.message.includes("Duplicate extension OID 2.5.29.17")));
    assert.ok(findings.some(finding => finding.message.includes("RSA public key is 1024 bits")));
  });

  test("serverAuth CA certificates without SAN are not flagged; serverAuth leaves without SAN are", () => {
    const sanWarning = (ca: boolean): CertificateFinding[] => validateCertificate({
      x509: { serialNumber: "01", validFrom: "Jan 01 00:00:00 2026 GMT", validTo: "Jan 01 00:00:00 2036 GMT", subjectAltName: undefined, ca } as unknown as crypto.X509Certificate,
      subject: { commonName: ca ? "Issuing CA" : "leaf.example.test" },
      keyUsage: ca ? ["keyCertSign"] : ["digitalSignature"],
      extendedKeyUsage: ["serverAuth"],
      extensions: [{ oid: "2.5.29.19", name: "Basic Constraints", critical: true, value: ca ? "CA:TRUE" : "CA:FALSE" }],
      basicConstraints: { ca },
      publicKeyAlgorithm: "EC",
      signatureAlgorithm: "ecdsa-with-SHA256",
    }).filter(finding => finding.message.includes("subjectAltName") && finding.rfc === "RFC 6125 §6.4.4");
    assert.strictEqual(sanWarning(true).length, 0);
    assert.strictEqual(sanWarning(false).length, 1);
  });

  test("a serverAuth intermediate from a real chain gets no SAN warning, and validity nesting is not a warning", () => {
    const certs = parseCertificateFile(fs.readFileSync(path.resolve(__dirname, "../fixtures/certs/chrome-p256/cloudflare-chain.pem"), "utf8"));
    assert.deepStrictEqual(certs.map(cert => cert.findings.filter(finding => finding.message.includes("subjectAltName")).length), [0, 0, 0]);
    assert.ok(certs[1].extendedKeyUsage.some(usage => /serverAuth|1\.3\.6\.1\.5\.5\.7\.3\.1|Server/.test(usage)));
    assert.deepStrictEqual(certs.flatMap(cert => cert.findings).filter(finding => /nested|validity/i.test(finding.message) && finding.severity !== "info"), []);
  });
});

suite("CT log names", () => {
  test("includes current and recent logs from major operators", () => {
    const names = Object.values(CT_LOG_NAMES);
    assert.ok(names.length >= 50);
    for (const expected of [
      "Google Argon2026h1",
      "Google Xenon2026h2",
      "Cloudflare Nimbus2027",
      "DigiCert Wyvern2026h1",
      "Sectigo Mammoth2026h1",
      "Sectigo Sabre2026h2",
      "TrustAsia HETU2027",
    ]) {
      assert.ok(names.includes(expected), `${expected} missing`);
    }
  });
});
