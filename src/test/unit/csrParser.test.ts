import * as assert from "assert";
import * as forge from "node-forge";
import { parseCsrDer, parseCsrFile } from "../../parsers/csrParser";
import { splitPemBlocks } from "../../parsers/pemParser";

suite("csrParser", () => {
  test("extracts SANs, requested extensions, SPKI fingerprints, and RSA exponent", () => {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keys.publicKey;
    csr.setSubject([{ name: "commonName", value: "csr.example.com" }]);
    csr.setAttributes([{ name: "extensionRequest", extensions: [{ name: "subjectAltName", altNames: [{ type: 2, value: "csr.example.com" }, { type: 1, value: "admin@example.com" }] }] }]);
    csr.sign(keys.privateKey, forge.md.sha256.create());

    const parsed = parseCsrFile(forge.pki.certificationRequestToPem(csr))[0];

    assert.strictEqual(parsed.subject.commonName, "csr.example.com");
    assert.ok(parsed.publicKeyAlgorithm.includes("RSA"));
    assert.strictEqual(parsed.publicKeySize, 2048);
    assert.strictEqual(parsed.publicKeyDisplay, "RSA-2048");
    assert.strictEqual(parsed.publicKeyExponent, "65537");
    assert.ok(parsed.publicKeyPem?.includes("BEGIN PUBLIC KEY"));
    assert.match(parsed.fingerprints.sha256, /^[A-F0-9:]+$/);
    assert.notStrictEqual(parsed.fingerprints.sha256, parsed.spkiFingerprints?.sha256);
    assert.match(parsed.spkiFingerprints?.sha256 ?? "", /^[A-F0-9:]+$/);
    assert.ok(parsed.subjectAltNames.includes("DNS:csr.example.com"));
    assert.ok(parsed.subjectAltNames.includes("email:admin@example.com"));
    assert.ok(parsed.requestedExtensions.includes("subjectAltName"));
  });

  test("parses a binary DER PKCS#10 request", () => {
    const keys = forge.pki.rsa.generateKeyPair(2048);
    const csr = forge.pki.createCertificationRequest();
    csr.publicKey = keys.publicKey;
    csr.setSubject([{ name: "commonName", value: "der-csr.example.com" }]);
    csr.sign(keys.privateKey, forge.md.sha256.create());
    const block = splitPemBlocks(forge.pki.certificationRequestToPem(csr))[0];

    const parsed = parseCsrDer(Buffer.from(block.base64, "base64"));

    assert.strictEqual(parsed.subject.commonName, "der-csr.example.com");
    assert.strictEqual(parsed.publicKeySize, 2048);
    assert.ok(parsed.pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
  });
});
