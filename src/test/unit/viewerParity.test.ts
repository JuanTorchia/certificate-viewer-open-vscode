import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { CertificateInfo, summarizeValidity } from "../../models/certificate";
import { buildAsn1Tree, derForAsn1View } from "../../parsers/asn1Tree";
import { parseDocument } from "../../parsers/documentParser";
import { findViewablePemHeader } from "../../parsers/pemParser";
import { describeValidity } from "../../utils/formatters";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const DAY = 24 * 60 * 60 * 1000;

function cert(notAfterInDays: number, notBeforeInDays = -365): CertificateInfo {
  return {
    pem: "", version: 3, serialNumber: "01", subject: {}, issuer: {},
    validity: { notBefore: new Date(Date.now() + notBeforeInDays * DAY), notAfter: new Date(Date.now() + notAfterInDays * DAY) },
    subjectAltNames: [], keyUsage: [], extendedKeyUsage: [], extensions: [], signatureAlgorithm: "", publicKeyAlgorithm: "",
    publicKeyDisplay: "", fingerprints: { sha1: "", sha256: "" }, isSelfSigned: false, isCA: false, findings: [],
  };
}

suite("validity banner summary", () => {
  test("ranks expired over not yet valid over expiring over valid, with the earliest date", () => {
    const expiredEarly = cert(-20);
    const summary = summarizeValidity([cert(100), cert(5), cert(-3), expiredEarly, cert(50, 2)], 30)!;
    assert.strictEqual(summary.status, "expired");
    assert.strictEqual(summary.count, 2);
    assert.strictEqual(summary.earliestNotAfter, expiredEarly.validity.notAfter);
    assert.match(describeValidity(summary, 30), /^2 of 5 certificates expired · earliest expired \d{4}-\d{2}-\d{2}$/);

    assert.strictEqual(summarizeValidity([cert(100), cert(50, 2), cert(5)], 30)!.status, "not-yet-valid");
    assert.strictEqual(summarizeValidity([cert(100), cert(5)], 30)!.status, "expiring-soon");
    assert.match(describeValidity(summarizeValidity([cert(100), cert(5)], 30)!, 30), /^1 of 2 certificates expiring within 30 days/);
    assert.match(describeValidity(summarizeValidity([cert(100), cert(400)], 30)!, 30), /^All 2 certificates valid · earliest expiry/);
    assert.strictEqual(summarizeValidity([], 30), undefined);
  });

  test("uses the configured threshold", () => {
    assert.strictEqual(summarizeValidity([cert(45)], 30)!.status, "valid");
    assert.strictEqual(summarizeValidity([cert(45)], 60)!.status, "expiring-soon");
  });
});

suite("ASN.1 view", () => {
  const doc = parseDocument(fs.readFileSync(path.join(FIXTURES, "chain.pem")), "chain.pem");

  test("decodes a certificate with OID names and encapsulated extension values", () => {
    const der = derForAsn1View(doc, "cert", 0)!;
    const tree = buildAsn1Tree(der);
    assert.strictEqual(tree.truncated, false);
    assert.deepStrictEqual(tree.lines[0], { depth: 0, tag: "SEQUENCE" });
    assert.ok(tree.lines.some(line => line.tag === "OBJECT IDENTIFIER" && line.detail === "1.2.840.113549.1.1.11 (sha256WithRSAEncryption)"));
    assert.ok(tree.lines.some(line => line.tag === "OCTET STRING" && line.detail === "encapsulates"));
    assert.ok(tree.lines.some(line => line.tag === "BIT STRING" && /^\d+ bit, encapsulates$/.test(line.detail ?? "")), "public key BIT STRING");
    assert.ok(tree.lines.some(line => line.tag === "UTCTime" || line.tag === "GeneralizedTime"));
  });

  test("caps the number of nodes", () => {
    const tree = buildAsn1Tree(derForAsn1View(doc, "cert", 0)!, 5);
    assert.strictEqual(tree.truncated, true);
    assert.strictEqual(tree.lines.length, 5);
  });

  test("rejects malformed DER and indefinite lengths", () => {
    assert.throws(() => buildAsn1Tree(Buffer.from([0x30, 0x05, 0x02, 0x01])), /truncated/);
    assert.throws(() => buildAsn1Tree(Buffer.from([0x30, 0x80, 0x00, 0x00])), /Indefinite/);
  });

  test("finds DER for CSR and CRL items and nothing for out-of-range indexes", () => {
    const crl = parseDocument(fs.readFileSync(path.join(FIXTURES, "test.crl")), "test.crl");
    assert.ok(derForAsn1View(crl, "crl", 0));
    assert.strictEqual(derForAsn1View(doc, "cert", 99), undefined);
    assert.strictEqual(derForAsn1View(doc, "csr", 0), undefined);
  });
});

suite("opened by content", () => {
  const pem = fs.readFileSync(path.join(FIXTURES, "self-signed.pem"), "utf8");

  test("finds certificate, CSR and CRL headers but not keys or plain text", () => {
    assert.strictEqual(findViewablePemHeader(`notes\n${pem}`), 1);
    assert.strictEqual(findViewablePemHeader("-----BEGIN CERTIFICATE REQUEST-----\nAA==\n"), 0);
    assert.strictEqual(findViewablePemHeader("  -----BEGIN X509 CRL-----\r\n"), 0);
    assert.strictEqual(findViewablePemHeader("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"), undefined);
    assert.strictEqual(findViewablePemHeader("hello world"), undefined);
    assert.strictEqual(findViewablePemHeader(`${"x".repeat(70 * 1024)}\n${pem}`), undefined);
  });

  test("a certificate saved as .key or .txt parses as a certificate", () => {
    for (const name of ["server.key", "server.txt", "server"]) {
      const parsed = parseDocument(Buffer.from(pem), name);
      assert.strictEqual(parsed.type, "certificates", name);
    }
  });
});
