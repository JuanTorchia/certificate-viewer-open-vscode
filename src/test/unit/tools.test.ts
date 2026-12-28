import * as assert from "assert";
import * as crypto from "crypto";
import * as forge from "node-forge";
import * as path from "path";
import { parseCertificateFile } from "../../parsers/certParser";
import { parsePkcs12 } from "../../parsers/pkcs12Parser";
import { certificatesToPem, compareCertificates, comparisonText, nextFreeBaseName } from "../../tools/certificateTools";
import { generateSelfSigned, SelfSignedKeyType } from "../../tools/selfSigned";
import { isValidDnsName, parseIdentifiers } from "../../tools/subjectAltNames";
import { keyFixtures } from "../bundleKeyFixtures";

const DAY = 24 * 60 * 60 * 1000;
/** Generated per run so no password literal is committed. */
const PASSWORD = crypto.randomBytes(12).toString("hex");


suite("Generate self-signed certificate", function () {
  this.timeout(60_000);

  for (const keyType of ["RSA-2048", "EC-P256", "EC-P384"] as SelfSignedKeyType[]) {
    test(`${keyType}: a v3 server certificate that verifies with its own key, inside a password-protected PKCS#12`, () => {
      const result = generateSelfSigned({
        commonName: "Acme, Inc dev", dnsNames: ["app.example.test", "*.api.example.test"], validityDays: 30, keyType, password: PASSWORD,
      });
      assert.ok(!/PRIVATE KEY/.test(result.certificatePem));
      const x509 = new crypto.X509Certificate(result.certificatePem);
      assert.ok(x509.verify(x509.publicKey), "signature");
      assert.strictEqual(x509.subject, "CN=Acme\\, Inc dev");
      assert.strictEqual(x509.subjectAltName, "DNS:app.example.test, DNS:*.api.example.test");
      assert.strictEqual(x509.ca, false);
      assert.ok(Math.abs(new Date(x509.validTo).getTime() - (Date.now() + 30 * DAY)) < 2 * 60_000);

      const info = parseCertificateFile(result.certificatePem)[0];
      assert.deepStrictEqual(info.extendedKeyUsage.length, 1);
      assert.ok(info.keyUsage.includes("digitalSignature"));
      assert.strictEqual(info.keyUsage.includes("keyEncipherment"), keyType.startsWith("RSA"));
      const critical = info.extensions.filter(ext => ext.critical).map(ext => ext.oid).sort();
      assert.deepStrictEqual(critical, ["2.5.29.15", "2.5.29.19"]);
      assert.ok(info.extensions.some(ext => ext.oid === "2.5.29.14"), "subject key identifier");
      assert.deepStrictEqual(info.findings.filter(finding => finding.severity === "error"), []);

      const fromPkcs12 = parsePkcs12(result.pkcs12, PASSWORD);
      assert.deepStrictEqual(fromPkcs12.map(cert => cert.fingerprints.sha256), [info.fingerprints.sha256]);
      assert.throws(() => parsePkcs12(result.pkcs12, `${PASSWORD}-wrong`));

      const pfx = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(result.pkcs12.toString("binary")), false, PASSWORD);
      const keyBag = pfx.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag]![0];
      const privateKeyInfo = keyBag.key ? forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(keyBag.key)) : keyBag.asn1!;
      const privateKey = crypto.createPrivateKey({ key: Buffer.from(forge.asn1.toDer(privateKeyInfo).getBytes(), "binary"), format: "der", type: "pkcs8" });
      assert.ok(x509.checkPrivateKey(privateKey), "PKCS#12 key matches the certificate");
    });
  }

  test("uses GeneralizedTime for dates from 2050", () => {
    const result = generateSelfSigned({ commonName: "late", dnsNames: ["late.example.test"], validityDays: 400, keyType: "EC-P256", password: PASSWORD, now: new Date(Date.UTC(2049, 6, 1)) });
    const der = Buffer.from(result.certificatePem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const validity = ((forge.asn1.fromDer(der.toString("binary")).value as forge.asn1.Asn1[])[0].value as forge.asn1.Asn1[])[4].value as forge.asn1.Asn1[];
    assert.deepStrictEqual(validity.map(node => node.type), [forge.asn1.Type.UTCTIME, forge.asn1.Type.GENERALIZEDTIME]);
    assert.strictEqual(new crypto.X509Certificate(result.certificatePem).validTo.includes("2050"), true);
  });

  test("validates DNS names", () => {
    assert.deepStrictEqual(parseIdentifiers("a.example.test, *.b.example.test  C.example.test;a.example.test"), ["a.example.test", "*.b.example.test", "c.example.test"]);
    for (const bad of ["exa mple", "*.*.example", "-bad.example", "a..b", "foo_bar.example", "*", "10.0.0.256"]) {
      assert.strictEqual(isValidDnsName(bad), false, bad);
    }
    assert.throws(() => parseIdentifiers("ok.example bad_name"), /bad_name/);
    assert.throws(() => generateSelfSigned({ commonName: "x", dnsNames: [], validityDays: 1, keyType: "EC-P256", password: PASSWORD }), /DNS name/);
  });
});

suite("Certificate tools", () => {
  test("writes distinct certificates as PEM and never keys", () => {
    const { leaf, root } = keyFixtures();
    const certs = parseCertificateFile(`${leaf}${root}${leaf}`);
    const pem = certificatesToPem(certs);
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 2);
    assert.ok(!pem.includes("PRIVATE KEY"));
    assert.deepStrictEqual(parseCertificateFile(pem).map(cert => cert.fingerprints.sha256), [certs[0].fingerprints.sha256, certs[1].fingerprints.sha256]);
  });

  test("never overwrites: picks name, name-2, name-3 across all extensions", async () => {
    const taken = new Set(["/d/server.pem", "/d/server-2.p12"].map(p => path.normalize(p)));
    const exists = async (candidate: string): Promise<boolean> => taken.has(candidate);
    assert.strictEqual(await nextFreeBaseName("/d", "other", [".pem"], exists), "other");
    assert.strictEqual(await nextFreeBaseName("/d", "server", [".pem"], exists), "server-2");
    assert.strictEqual(await nextFreeBaseName("/d", "server", [".p12", ".pem"], exists), "server-3");
  });

  test("comparing a renewal shows exactly serial, dates and fingerprints as different", () => {
    const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    const issue = (serial: string, start: number): string => {
      const cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = serial;
      cert.validity.notBefore = new Date(Date.UTC(2026, start, 1));
      cert.validity.notAfter = new Date(Date.UTC(2027, start, 1));
      cert.setSubject([{ name: "commonName", value: "renewal.example.test" }]);
      cert.setIssuer([{ name: "commonName", value: "renewal.example.test" }]);
      cert.setExtensions([{ name: "subjectAltName", altNames: [{ type: 2, value: "renewal.example.test" }] }]);
      cert.sign(keys.privateKey, forge.md.sha256.create());
      return forge.pki.certificateToPem(cert);
    };
    const [before] = parseCertificateFile(issue("01", 0));
    const [after] = parseCertificateFile(issue("02", 6));
    const rows = compareCertificates(before, after);
    assert.deepStrictEqual(rows.filter(row => row.differs).map(row => row.field), ["Serial Number", "Not Before", "Not After", "SHA-1", "SHA-256"]);
    const left = comparisonText(before, rows, "left").split("\n");
    const right = comparisonText(after, rows, "right").split("\n");
    assert.strictEqual(left.length, right.length);
    assert.ok(left.includes("Subject: CN=renewal.example.test"));
  });
});
