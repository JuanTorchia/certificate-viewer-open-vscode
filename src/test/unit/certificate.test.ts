import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import {
  getCertificateStatus,
  getDaysUntilExpiry,
  getExpiryDescription,
  expiryWarningDays,
  CertificateInfo,
} from "../../models/certificate";
import { parseCertificateFile } from "../../parsers/certParser";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const CERT_FIXTURES = {
  "expired.pem": path.join(FIXTURES, "expired.pem"),
  "self-signed.pem": path.join(FIXTURES, "self-signed.pem"),
};
const readText = (f: keyof typeof CERT_FIXTURES): string => fs.readFileSync(CERT_FIXTURES[f], "utf-8");

function makeCert(notBefore: Date, notAfter: Date): CertificateInfo {
  return {
    pem: "",
    version: 3,
    serialNumber: "01",
    subject: { commonName: "test" },
    issuer: { commonName: "test" },
    validity: { notBefore, notAfter },
    subjectAltNames: [],
    keyUsage: [],
    extendedKeyUsage: [],
    extensions: [],
    signatureAlgorithm: "sha256WithRSAEncryption",
    publicKeyAlgorithm: "RSA",
    publicKeyDisplay: "RSA-2048",
    publicKeySize: 2048,
    fingerprints: { sha1: "", sha256: "" },
    isSelfSigned: true,
    isCA: false,
    findings: [],
  };
}

suite("getCertificateStatus", () => {
  test("returns 'valid' for cert valid for 100 days", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 365 * 86400000),
      new Date(now.getTime() + 100 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "valid");
  });

  test("returns 'expired' for cert whose notAfter is in the past", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 200 * 86400000),
      new Date(now.getTime() - 365 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "expired");
  });

  test("returns 'expiring-soon' for cert expiring in 15 days (default threshold=30)", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 365 * 86400000),
      new Date(now.getTime() + 15 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "expiring-soon");
  });

  test("returns 'expiring-soon' exactly at threshold boundary (30 days)", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 365 * 86400000),
      new Date(now.getTime() + 30 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "expiring-soon");
  });

  test("returns 'valid' above threshold", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 365 * 86400000),
      new Date(now.getTime() + 32 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "valid");
  });

  test("returns 'not-yet-valid' for cert whose notBefore is in the future", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() + 86400000),
      new Date(now.getTime() + 365 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert), "not-yet-valid");
  });

  test("respects custom warningDays parameter", () => {
    const now = new Date();
    const cert = makeCert(
      new Date(now.getTime() - 365 * 86400000),
      new Date(now.getTime() + 15 * 86400000)
    );
    assert.strictEqual(getCertificateStatus(cert, 10), "valid");
    assert.strictEqual(getCertificateStatus(cert, 20), "expiring-soon");
  });
});

suite("getCertificateStatus — short-lived certificates", () => {
  test("caps the threshold at a third of the lifetime", () => {
    const now = Date.now();
    const issuedToday = makeCert(new Date(now - 3_600_000), new Date(now + 6 * 86400000 - 3_600_000));
    assert.strictEqual(getCertificateStatus(issuedToday, 30), "valid", "fresh 6-day certificate is not expiring");
    const lastDays = makeCert(new Date(now - 4.5 * 86400000), new Date(now + 1.5 * 86400000));
    assert.strictEqual(getCertificateStatus(lastDays, 30), "expiring-soon");
    assert.strictEqual(getExpiryDescription(issuedToday, 30), issuedToday.validity.notAfter.toLocaleDateString());
    const fortySeven = makeCert(new Date(now - 10 * 86400000), new Date(now + 37 * 86400000));
    assert.strictEqual(getCertificateStatus(fortySeven, 30), "valid", "47-day certificate warns at a third of its lifetime, not 30 days");
    assert.strictEqual(expiryWarningDays(fortySeven, 30), 47 / 3);
    assert.strictEqual(expiryWarningDays(makeCert(new Date(now - 300 * 86400000), new Date(now + 65 * 86400000)), 30), 30);
  });
});

suite("getCertificateStatus — with real fixtures", () => {
  test("expired fixture returns 'expired'", () => {
    const [cert] = parseCertificateFile(readText("expired.pem"));
    assert.strictEqual(getCertificateStatus(cert), "expired");
  });

  test("synthetic near-expiry cert returns 'expiring-soon'", () => {
    const now = new Date();
    const cert = makeCert(new Date(now.getTime() - 365 * 86400000), new Date(now.getTime() + 10 * 86400000));
    assert.strictEqual(getCertificateStatus(cert, 30), "expiring-soon");
  });

  test("self-signed fixture returns 'valid'", () => {
    const [cert] = parseCertificateFile(readText("self-signed.pem"));
    assert.strictEqual(getCertificateStatus(cert), "valid");
  });
});

suite("getDaysUntilExpiry", () => {
  test("returns negative days for expired cert", () => {
    const [cert] = parseCertificateFile(readText("expired.pem"));
    assert.ok(getDaysUntilExpiry(cert) < 0);
  });

  test("returns positive days for valid cert", () => {
    const [cert] = parseCertificateFile(readText("self-signed.pem"));
    assert.ok(getDaysUntilExpiry(cert) > 0);
  });

  test("returns approximately 10 days for synthetic near-expiry cert", () => {
    const now = new Date();
    const cert = makeCert(new Date(now.getTime() - 365 * 86400000), new Date(now.getTime() + 10 * 86400000));
    const days = getDaysUntilExpiry(cert);
    assert.ok(days >= 0 && days <= 12, `Expected 0-12 days, got ${days}`);
  });
});

suite("getExpiryDescription", () => {
  const DAY = 24 * 60 * 60 * 1000;
  const expiringIn = (days: number): CertificateInfo =>
    makeCert(new Date(Date.now() - 365 * DAY), new Date(Date.now() + days * DAY + 60 * 60 * 1000));

  test("labels expired certificates", () => {
    const cert = makeCert(new Date(Date.now() - 365 * DAY), new Date(Date.now() - 3 * DAY - 60 * 60 * 1000));
    assert.strictEqual(getExpiryDescription(cert, 30), "Expired 4d ago");
  });

  test("uses the configured warning threshold", () => {
    assert.strictEqual(getExpiryDescription(expiringIn(45), 60), "Expires in 45d");
    assert.strictEqual(getExpiryDescription(expiringIn(45), 30), expiringIn(45).validity.notAfter.toLocaleDateString());
    assert.strictEqual(getExpiryDescription(expiringIn(10), 5), expiringIn(10).validity.notAfter.toLocaleDateString());
    assert.strictEqual(getExpiryDescription(expiringIn(10), 30), "Expires in 10d");
  });
});
