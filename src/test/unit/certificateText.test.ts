import * as assert from "assert";
import * as crypto from "crypto";
import * as forge from "node-forge";
import * as fs from "fs";
import * as path from "path";
import { base64ValueCertificates, certificatesPem, decodeCertificateText, findEmbeddedCertificates, isX509Der } from "../../parsers/certificateText";
import { MAX_INPUT_BYTES } from "../../parsers/limits";
import { keyFixtures } from "../bundleKeyFixtures";

const body = (pem: string): string => pem.replace(/-----[^-]+-----|\s/g, "");
const der = (pem: string): Buffer => Buffer.from(body(pem), "base64");
const cn = (bytes: Uint8Array): string => new crypto.X509Certificate(Buffer.from(bytes)).subject;
const b64 = (text: string | Buffer): string => Buffer.from(text).toString("base64");
const embedded = (name: string): string => fs.readFileSync(path.resolve(__dirname, "../fixtures/embedded", name), "utf8");
const subjects = (text: string): string[][] => findEmbeddedCertificates(text).map(item => item.ders.map(bytes => cn(bytes).split("\n").pop()!));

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

suite("Embedded certificates in documents", function () {
  this.timeout(60_000);

  test("Kubernetes Secret in YAML: tls.crt and ca.crt ranges, tls.key ignored", () => {
    const { leaf, intermediate, root, leafKey } = keyFixtures();
    const yaml = [
      "apiVersion: v1",
      "kind: Secret",
      "type: kubernetes.io/tls",
      "data:",
      `  tls.crt: ${b64(leaf + intermediate)}`,
      `  tls.key: ${b64(leafKey)}`,
      `  ca.crt: ${b64(root)}`,
      "",
    ].join("\n");
    const found = findEmbeddedCertificates(yaml);
    assert.deepStrictEqual(found.map(item => item.ders.length), [2, 1]);
    assert.strictEqual(yaml.slice(found[0].start, found[0].end), b64(leaf + intermediate));
    assert.strictEqual(yaml.slice(found[1].start, found[1].end), b64(root));
    assert.ok(found.every(item => !yaml.slice(item.start, item.end).includes(b64(leafKey))));
  });

  test("JSON Secret, Helm values with DER base64 and caBundle", () => {
    const { leaf, root } = keyFixtures();
    const json = JSON.stringify({ kind: "Secret", data: { "tls.crt": b64(leaf), "ca.crt": der(root).toString("base64") } }, undefined, 2);
    assert.deepStrictEqual(findEmbeddedCertificates(json).map(item => item.ders.map(cn)), [["CN=keys.example.test"], ["CN=CertView Key Test Root CA"]]);
    const values = `ingress:\n  tls:\n    tls.crt: "${der(leaf).toString("base64")}"\nwebhook:\n  caBundle: ${b64(root)}\n`;
    assert.strictEqual(findEmbeddedCertificates(values).length, 2);
  });

  test("PEM blocks in any file, including escaped strings, with exact ranges", () => {
    const { leaf, root, leafKey } = keyFixtures();
    const text = `# config\ncert = """\n${leaf}"""\nkey = """\n${leafKey}"""\nca = ${JSON.stringify(root)}\n`;
    const found = findEmbeddedCertificates(text);
    assert.strictEqual(found.length, 2);
    assert.ok(text.slice(found[0].start, found[0].end).startsWith("-----BEGIN CERTIFICATE-----"));
    assert.ok(text.slice(found[0].start, found[0].end).endsWith("-----END CERTIFICATE-----"));
    assert.deepStrictEqual(found[1].ders.map(cn), ["CN=CertView Key Test Root CA"]);
  });

  test("Base64 values that are not certificates are never reported", () => {
    const { leafKey } = keyFixtures();
    const yaml = `data:\n  tls.crt: ${crypto.randomBytes(900).toString("base64")}\n  ca.crt: ${b64(leafKey)}\n  other: ${b64(keyFixtures().leaf)}\n`;
    assert.deepStrictEqual(findEmbeddedCertificates(yaml), []);
    assert.deepStrictEqual(findEmbeddedCertificates("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----"), []);
  });

  test("kubeconfig: certificate-authority-data and client-certificate-data, client-key-data ignored", () => {
    const text = embedded("kubeconfig.yaml");
    assert.deepStrictEqual(subjects(text), [["CN=CertView Test Public Root P-384"], ["CN=p256.example.test"]]);
    const keyLine = text.split("\n").find(line => line.includes("client-key-data"))!;
    assert.ok(findEmbeddedCertificates(text).every(item => !keyLine.includes(text.slice(item.start, item.end))));
  });

  test("Traefik acme.json: base64 PEM bundle in \"certificate\", private keys ignored", () => {
    const text = embedded("acme.json");
    const found = findEmbeddedCertificates(text);
    assert.deepStrictEqual(subjects(text), [["CN=p256.example.test", "CN=CertView Test Issuing CA rsa"]]);
    assert.ok(text.slice(found[0].start - 16, found[0].start).includes("\"certificate\""));
  });

  test("SAML metadata: ds:X509Certificate and unprefixed X509Certificate, also wrapped over lines", () => {
    const text = embedded("saml-metadata.xml");
    const found = findEmbeddedCertificates(text);
    assert.deepStrictEqual(subjects(text), [["CN=p256.example.test"], ["CN=CertView Test Public Root P-384"]]);
    assert.ok(found.every(item => /^[A-Za-z0-9+/]/.test(text.slice(item.start, item.end)) && /[A-Za-z0-9+/=]$/.test(text.slice(item.start, item.end))));
  });

  test("JWKS: each x5c element", () => {
    const text = embedded("jwks.json");
    assert.deepStrictEqual(subjects(text), [["CN=p256.example.test"], ["CN=CertView Test Issuing CA rsa"]]);
  });

  test("Random base64 under the new keys is not reported", () => {
    const random = (): string => crypto.randomBytes(900).toString("base64");
    const text = [
      `certificate-authority-data: ${random()}`,
      `client-certificate-data: ${random()}`,
      JSON.stringify({ certificate: random(), x5c: [random(), random()] }),
      `<ds:X509Certificate>${random()}</ds:X509Certificate>`,
      `"n": "${random()}"`,
    ].join("\n");
    assert.deepStrictEqual(findEmbeddedCertificates(text), []);
  });

  test("A large YAML is scanned quickly and oversized text is skipped", () => {
    const { leaf } = keyFixtures();
    const filler = Array.from({ length: 40_000 }, (_, i) => `  key${i}: value-${i}-${"x".repeat(40)}`).join("\n");
    const yaml = `${filler}\ndata:\n  tls.crt: ${b64(leaf)}\n${filler}\n`;
    assert.ok(yaml.length > 3 * 1024 * 1024);
    const started = Date.now();
    assert.strictEqual(findEmbeddedCertificates(yaml).length, 1);
    assert.ok(Date.now() - started < 1_000, `took ${Date.now() - started}ms`);
    assert.deepStrictEqual(findEmbeddedCertificates(`${"#".repeat(MAX_INPUT_BYTES)}\n${leaf}`), []);
  });
});
