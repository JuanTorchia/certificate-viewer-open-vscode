import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { parseCertificateFile } from "../../parsers/certParser";
import { parseDocument } from "../../parsers/documentParser";
import { MAX_CERTIFICATES } from "../../parsers/limits";
import { parseJavaKeystore } from "../../parsers/javaKeystoreParser";
import { buildJavaKeystore } from "../javaKeystoreFixtures";
import { CertificateInfo } from "../../models/certificate";

// This suite also runs under VS Code's Electron (BoringSSL) in CI: the key types below are the ones
// BoringSSL cannot decode, so a regression there fails the Electron job even when Node passes.
const INTEROP = path.resolve(__dirname, "../fixtures/certs/interop");
const PQC = path.resolve(__dirname, "../fixtures/certs/pqc");
const read = (file: string): string => fs.readFileSync(file, "utf8");
const interop = (name: string): string => read(path.join(INTEROP, name));

function only(file: string): CertificateInfo {
  const certs = parseCertificateFile(file);
  assert.strictEqual(certs.length, 1);
  return certs[0];
}

// The parser's `import * as crypto` reads through to the module object, so patch the module itself.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const nodeCrypto: { X509Certificate: unknown } = require("crypto");

function withRejectingRuntime<T>(run: () => T): T {
  const original = nodeCrypto.X509Certificate;
  nodeCrypto.X509Certificate = class {
    constructor() { throw new Error("error:0b00007d:X.509 certificate routines:OPENSSL_internal:PUBLIC_KEY_DECODE_ERROR"); }
  };
  try {
    return run();
  } finally {
    nodeCrypto.X509Certificate = original;
  }
}

suite("certificates whose keys VS Code's BoringSSL cannot decode", () => {
  const cases: Array<[string, string, string]> = [
    ["brainpoolP256r1", path.join(INTEROP, "brainpool.pem"), "EC-brainpoolP256r1"],
    ["RSA-PSS", path.join(INTEROP, "rsa-pss.pem"), "RSA-PSS-2048"],
    ["Ed448", path.join(PQC, "ed448-ca.pem"), "ED448"],
    ["SLH-DSA", path.join(PQC, "slhdsa-sha2-128s-ca.pem"), "SLH-DSA-SHA2-128S"],
    ["ML-DSA", path.join(PQC, "mldsa44-ca.pem"), "ML-DSA-44"],
  ];

  for (const [name, file, display] of cases) {
    test(`opens a ${name} certificate`, () => {
      const cert = only(read(file));
      assert.strictEqual(cert.publicKeyDisplay, display);
      assert.match(cert.publicKeyPem ?? "", /^-----BEGIN PUBLIC KEY-----\n/);
      assert.match(cert.fingerprints.sha256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    });
  }

  test("names the brainpool curve and the RSA-PSS modulus", () => {
    assert.strictEqual(only(interop("brainpool.pem")).publicKeyCurve, "brainpoolP256r1");
    const pss = only(interop("rsa-pss.pem"));
    assert.strictEqual(pss.publicKeySize, 2048);
    assert.strictEqual(pss.publicKeyExponent, "65537");
  });

  test("opens a chain that mixes Ed25519, brainpool, RSA-PSS and Ed448", () => {
    const certs = parseCertificateFile(interop("mixed-algorithms.pem"));
    assert.deepStrictEqual(certs.map(cert => cert.publicKeyDisplay), ["ED25519", "EC-brainpoolP256r1", "RSA-PSS-2048", "ED448"]);
  });

  test("reads the certificate from its DER when the runtime rejects it outright", () => {
    for (const name of ["brainpool.pem", "rsa-pss.pem", "utf8-names.pem", "netlock-arany-class-gold.pem"]) {
      const native = only(interop(name));
      const fallback = withRejectingRuntime(() => only(interop(name)));
      for (const field of ["serialNumber", "subject", "issuer", "validity", "subjectAltNames", "keyUsage", "basicConstraints",
        "publicKeyDisplay", "publicKeySize", "publicKeyCurve", "publicKeyExponent", "publicKeyPem", "fingerprints", "isSelfSigned", "isCA"] as const) {
        assert.deepStrictEqual(fallback[field], native[field], `${name}: ${field}`);
      }
    }
  });

  test("still reports a certificate that cannot be read at all", () => {
    assert.throws(() => withRejectingRuntime(() => parseCertificateFile("-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n")), /Certificate #1/);
  });
});

suite("one unreadable certificate does not hide the rest of the file", () => {
  const broken = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";

  test("the viewer shows the readable certificates and lists the unreadable one", () => {
    const doc = parseDocument(Buffer.from(interop("brainpool.pem") + broken + interop("rsa-pss.pem")), "bundle.pem");
    assert.strictEqual(doc.type, "certificates");
    if (doc.type !== "certificates") return;
    assert.deepStrictEqual(doc.items.map(cert => cert.subject.commonName), ["brainpool.example", "rsa-pss.example"]);
    assert.strictEqual(doc.unreadable?.length, 1);
    assert.match(doc.unreadable![0], /^Certificate #2: /);
  });

  test("a file with no readable certificate is still an error", () => {
    const doc = parseDocument(Buffer.from(broken), "broken.pem");
    assert.strictEqual(doc.type, "error");
  });

  test("callers without a handler keep the strict behaviour", () => {
    assert.throws(() => parseCertificateFile(interop("brainpool.pem") + broken), /Certificate #2/);
  });
});

suite("system trust bundles", () => {
  test("opens a bundle larger than 100 certificates", () => {
    const pem = interop("brainpool.pem");
    const certs = parseCertificateFile(pem.repeat(150));
    assert.strictEqual(certs.length, 150);
  });

  test("opens a Java truststore larger than 100 certificates, like the JDK cacerts", () => {
    const cert = interop("brainpool.pem");
    const store = buildJavaKeystore("JKS", "changeit", Array.from({ length: 150 }, (_, i) => ({ kind: "trusted-certificate" as const, alias: `ca${i}`, cert })));
    assert.strictEqual(parseJavaKeystore(store, "changeit").certificatePems.length, 150);
  });

  test("still refuses more than the certificate limit", () => {
    assert.throws(() => parseCertificateFile(interop("x509-certificate.pem").repeat(MAX_CERTIFICATES + 1)), /maximum/);
  });

  test("opens the system bundle when the machine has one", function () {
    const bundle = "/etc/ssl/certs/ca-certificates.crt";
    if (!fs.existsSync(bundle)) this.skip();
    const doc = parseDocument(fs.readFileSync(bundle), "ca-certificates.crt");
    assert.strictEqual(doc.type, "certificates");
    if (doc.type === "certificates") assert.ok(doc.items.length > 100, `${doc.items.length} certificates`);
  });
});

suite("PEM certificate labels", () => {
  test("TRUSTED CERTIFICATE shows the certificate and ignores the trust settings after it", () => {
    const trusted = only(interop("trusted-certificate.pem"));
    const plain = only(interop("brainpool.pem"));
    assert.strictEqual(trusted.fingerprints.sha256, plain.fingerprints.sha256);
    assert.match(trusted.pem, /^-----BEGIN CERTIFICATE-----/);
  });

  test("TRUSTED CERTIFICATE opens in the viewer", () => {
    const doc = parseDocument(Buffer.from(interop("trusted-certificate.pem")), "ca-bundle.trust.crt");
    assert.strictEqual(doc.type, "certificates");
  });

  test("X509 CERTIFICATE is read as a certificate", () => {
    assert.strictEqual(only(interop("x509-certificate.pem")).subject.commonName, "ed25519.example");
  });
});

suite("distinguished names and serial numbers", () => {
  test("decodes UTF8String names (NetLock Arany root from the Mozilla store)", () => {
    const cert = only(interop("netlock-arany-class-gold.pem"));
    assert.strictEqual(cert.subject.commonName, "NetLock Arany (Class Gold) Főtanúsítvány");
    assert.deepStrictEqual(cert.subject.organizationalUnit, ["Tanúsítványkiadók (Certification Services)"]);
    assert.deepStrictEqual(cert.issuer, cert.subject);
  });

  test("decodes accented names and keeps every common name", () => {
    const cert = only(interop("utf8-names.pem"));
    assert.strictEqual(cert.subject.commonName, "www.ñandú.example");
    assert.deepStrictEqual(cert.subject.commonNames, ["Müñoz", "www.ñandú.example"]);
    assert.deepStrictEqual(cert.subject.organization, ["Ñandú S.A."]);
    assert.deepStrictEqual(cert.subject.organizationalUnit, ["Señal & Co."]);
    assert.deepStrictEqual(cert.subject.locality, ["São Paulo"]);
  });

  test("decodes BMPString names", () => {
    const cert = only(interop("bmp-string.pem"));
    assert.strictEqual(cert.subject.commonName, "Ωmega Ελλάδα");
    assert.deepStrictEqual(cert.subject.organization, ["Örnek"]);
  });

  test("leaves commonNames unset for a single common name", () => {
    assert.strictEqual(only(interop("brainpool.pem")).subject.commonNames, undefined);
  });

  test("formats a negative serial number and flags it", () => {
    const cert = only(interop("utf8-names.pem"));
    assert.strictEqual(cert.serialNumber, "-30:39");
    assert.ok(cert.findings.some(finding => /serial number is negative/.test(finding.message)));
    assert.ok(!cert.findings.some(finding => /serial number is empty/.test(finding.message)));
  });
});
