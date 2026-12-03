import * as assert from "assert";
import * as crypto from "crypto";
import * as forge from "node-forge";
import { base64ValueCertificates, certificatesPem, decodeCertificateText, isX509Der } from "../../parsers/certificateText";
import { MAX_INPUT_BYTES } from "../../parsers/limits";
import { keyFixtures } from "../bundleKeyFixtures";

const body = (pem: string): string => pem.replace(/-----[^-]+-----|\s/g, "");
const der = (pem: string): Buffer => Buffer.from(body(pem), "base64");
const cn = (bytes: Uint8Array): string => new crypto.X509Certificate(Buffer.from(bytes)).subject;
const b64 = (text: string | Buffer): string => Buffer.from(text).toString("base64");

function csrDer(): Buffer {
  const keys = forge.pki.rsa.generateKeyPair(1024);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: "commonName", value: "csr.example.test" }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return Buffer.from(forge.asn1.toDer(forge.pki.certificationRequestToAsn1(csr)).getBytes(), "binary");
}

suite("Certificates in text", function () {
  this.timeout(60_000);

  test("isX509Der accepts certificates and rejects other DER, truncated DER and trailing bytes", () => {
    const { leaf } = keyFixtures();
    const spki = new crypto.X509Certificate(leaf).publicKey.export({ type: "spki", format: "der" });
    assert.ok(isX509Der(der(leaf)));
    assert.ok(!isX509Der(spki));
    assert.ok(!isX509Der(csrDer()));
    assert.ok(!isX509Der(der(leaf).subarray(0, der(leaf).length - 10)));
    assert.ok(!isX509Der(Buffer.concat([der(leaf), Buffer.from([0])])));
    assert.ok(!isX509Der(crypto.randomBytes(600)));
  });

  test("PEM blocks inside YAML, with other text around them", () => {
    const { leaf, root } = keyFixtures();
    const yaml = `server:\n  cert: |\n${leaf.trim().split("\n").map(line => `    ${line}`).join("\n")}\n  ca: |\n${root.trim().split("\n").map(line => `    ${line}`).join("\n")}\n`;
    assert.deepStrictEqual(decodeCertificateText(yaml).map(cn), ["CN=keys.example.test", "CN=CertView Key Test Root CA"]);
  });

  test("PEM inside a JSON or Java string with escaped line breaks", () => {
    const { leaf } = keyFixtures();
    const json = JSON.stringify({ certificate: leaf });
    assert.ok(json.includes("\\n"));
    assert.deepStrictEqual(decodeCertificateText(json).map(cn), ["CN=keys.example.test"]);
  });

  test("PEM body without BEGIN/END lines, base64 DER on one line, and base64url", () => {
    const { leaf } = keyFixtures();
    const wrapped = leaf.split("\n").filter(line => line && !line.startsWith("-----")).join("\n");
    assert.strictEqual(decodeCertificateText(wrapped).length, 1);
    assert.strictEqual(decodeCertificateText(`  "${body(leaf)}",`).length, 1);
    const base64url = der(leaf).toString("base64url");
    assert.strictEqual(decodeCertificateText(base64url).length, 1);
  });

  test("Two headerless certificates separated by a blank line", () => {
    const { leaf, root } = keyFixtures();
    assert.strictEqual(decodeCertificateText(`${body(leaf)}\n\n${body(root)}`).length, 2);
  });

  test("Kubernetes Secret value: base64 of a PEM chain, with the key line selected too", () => {
    const { leaf, intermediate, leafKey } = keyFixtures();
    const secret = `data:\n  tls.crt: ${b64(leaf + intermediate)}\n  tls.key: ${b64(leafKey)}\n`;
    assert.deepStrictEqual(decodeCertificateText(secret).map(cn), ["CN=keys.example.test", "CN=CertView Key Test Intermediate CA"]);
    assert.strictEqual(base64ValueCertificates(b64(leaf + intermediate)).length, 2);
  });

  test("Private keys, encoded private keys and random base64 yield nothing", () => {
    const { leafKey } = keyFixtures();
    assert.deepStrictEqual(decodeCertificateText(leafKey), []);
    assert.deepStrictEqual(decodeCertificateText(b64(leafKey)), []);
    assert.deepStrictEqual(base64ValueCertificates(b64(leafKey)), []);
    assert.deepStrictEqual(decodeCertificateText(body(leafKey)), []);
    assert.deepStrictEqual(decodeCertificateText(crypto.randomBytes(900).toString("base64")), []);
    assert.deepStrictEqual(decodeCertificateText("just some text"), []);
  });

  test("Duplicates are dropped and the output PEM holds only certificates", () => {
    const { leaf } = keyFixtures();
    const ders = decodeCertificateText(leaf + leaf);
    assert.strictEqual(ders.length, 1);
    const pem = certificatesPem(ders);
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 1);
    assert.strictEqual(cn(new crypto.X509Certificate(pem).raw), "CN=keys.example.test");
  });

  test("Text over the input limit is refused", () => {
    assert.throws(() => decodeCertificateText("A".repeat(MAX_INPUT_BYTES + 1)), /decodes at most/);
  });
});
