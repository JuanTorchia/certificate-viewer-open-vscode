import * as assert from "assert";
import * as crypto from "crypto";
import * as forge from "node-forge";
import { CertificateInfo } from "../../models/certificate";
import { ParsedDocument } from "../../models/parsedDocument";
import { parseCertificateFile } from "../../parsers/certParser";
import { parseDocument } from "../../parsers/documentParser";
import { inspectCertificates, inspectPemChainOrder } from "../../radar/radarRules";
import { describeRadarScan, RadarScanDependencies, scanForRadar, summarizeRadar } from "../../radar/radarScanner";
import { keystoreVaultKey, PasswordVault } from "../../utils/keystoreUnlock";
import { checkChainRevocation } from "../../revocation/revocationChecker";
import { keyFixtures } from "../bundleKeyFixtures";
import { buildJavaKeystore } from "../javaKeystoreFixtures";

const DAY = 24 * 60 * 60 * 1000;

/** Self-signed certificate made at test time; the key is discarded. */
function selfSigned(options: { cn: string; days: number; bits?: number; ca?: boolean }): string {
  const keys = forge.pki.rsa.generateKeyPair({ bits: options.bits ?? 2048, e: 0x10001 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = crypto.randomBytes(8).toString("hex").replace(/^[89a-f]/, "1");
  cert.validity.notBefore = new Date(Date.now() - Math.max(90, -options.days + 2) * DAY);
  cert.validity.notAfter = new Date(Date.now() + options.days * DAY);
  cert.setSubject([{ name: "commonName", value: options.cn }]);
  cert.setIssuer([{ name: "commonName", value: options.cn }]);
  cert.setExtensions([{ name: "basicConstraints", cA: options.ca ?? false, critical: true }]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificateToPem(cert);
}

function single(pem: string): CertificateInfo[] {
  return parseCertificateFile(pem);
}

function withCurve(cert: CertificateInfo, curve: string): CertificateInfo {
  return { ...cert, publicKeyAlgorithm: "EC", publicKeySize: undefined, publicKeyCurve: curve, isSelfSigned: false };
}

class MemoryVault implements PasswordVault {
  readonly values = new Map<string, string>();
  async get(key: string): Promise<string | undefined> { return this.values.get(key); }
  async store(key: string, value: string): Promise<void> { this.values.set(key, value); }
  async delete(key: string): Promise<void> { this.values.delete(key); }
}

suite("Certificate Radar rules", function () {
  this.timeout(20_000);
  const ca = { cn: "Radar Root", days: 365, ca: true };

  test("reports expired as error and expiring within the threshold as warning", () => {
    const expired = inspectCertificates(single(selfSigned({ ...ca, days: -3 })), 30);
    assert.deepStrictEqual(expired.map(f => [f.severity, f.kind]), [["error", "expired"]]);
    const expiring = inspectCertificates(single(selfSigned({ ...ca, days: 10 })), 30);
    assert.deepStrictEqual(expiring.map(f => [f.severity, f.kind]), [["warning", "expiring"]]);
    assert.match(expiring[0].message, /^Expires in (9|10) days \(\d{4}-\d{2}-\d{2}\)$/);
    assert.deepStrictEqual(inspectCertificates(single(selfSigned({ ...ca, days: 45 })), 30), []);
    assert.strictEqual(inspectCertificates(single(selfSigned({ ...ca, days: 45 })), 60)[0].kind, "expiring");
  });

  test("reports RSA under 2048 bits and EC under 256 bits", () => {
    const weakRsa = inspectCertificates(single(selfSigned({ ...ca, bits: 1024 })), 30);
    assert.deepStrictEqual(weakRsa.map(f => f.kind), ["weak-key"]);
    assert.match(weakRsa[0].message, /1024 bits/);
    const base = single(selfSigned(ca))[0];
    assert.deepStrictEqual(inspectCertificates([withCurve(base, "secp224r1")], 30).map(f => f.kind), ["weak-key"]);
    assert.deepStrictEqual(inspectCertificates([withCurve(base, "prime192v1")], 30).map(f => f.kind), ["weak-key"]);
    assert.deepStrictEqual(inspectCertificates([withCurve(base, "secp256r1 / prime256v1 / P-256")], 30), []);
    assert.deepStrictEqual(inspectCertificates([withCurve(base, "secp384r1 / P-384")], 30), []);
  });

  test("reports SC-081 lifetime and automation needs", () => {
    const base = single(selfSigned({ ...ca, days: 365 }))[0];
    function publicTls(days: number): CertificateInfo {
      const notBefore = new Date();
      return {
        ...base,
        isCA: false,
        isSelfSigned: false,
        validity: { notBefore, notAfter: new Date(notBefore.getTime() + days * DAY - 1000) },
        subjectAltNames: [{ type: "dns", value: "public.example.test" }],
        extendedKeyUsage: ["serverAuth"],
        extensions: [...base.extensions, { oid: "1.3.6.1.4.1.11129.2.4.2", name: "SCT", critical: false, value: "present" }],
      };
    }

    assert.deepStrictEqual(inspectCertificates([publicTls(201)], 30).map(f => f.kind), ["lifetime-limit"]);
    assert.deepStrictEqual(inspectCertificates([publicTls(80)], 30).map(f => f.kind), ["automation"]);
    assert.deepStrictEqual(inspectCertificates([publicTls(47)], 30), []);
  });

  test("scales the expiring threshold to short-lived certificates", () => {
    const base = single(selfSigned({ ...ca, days: 365 }))[0];
    const sixDay = (issuedDaysAgo: number): CertificateInfo => {
      const notBefore = new Date(Date.now() - issuedDaysAgo * DAY);
      return { ...base, isCA: false, isSelfSigned: false, validity: { notBefore, notAfter: new Date(notBefore.getTime() + 6 * DAY) } };
    };
    assert.deepStrictEqual(inspectCertificates([sixDay(0)], 30), []);
    assert.deepStrictEqual(inspectCertificates([sixDay(2.5)], 30), []);
    assert.deepStrictEqual(inspectCertificates([sixDay(4.5)], 30).map(f => [f.kind, f.message.split(" (")[0]]), [["expiring", "Expires in 1 day"]]);
  });

  test("notes public TLS certificates that still assert clientAuth", () => {
    const base = single(selfSigned({ ...ca, days: 365 }))[0];
    const publicTls = (notBefore: Date, extendedKeyUsage: string[]): CertificateInfo => ({
      ...base,
      isCA: false,
      isSelfSigned: false,
      validity: { notBefore, notAfter: new Date(notBefore.getTime() + 45 * DAY) },
      subjectAltNames: [{ type: "dns", value: "public.example.test" }],
      extendedKeyUsage,
      extensions: [...base.extensions, { oid: "1.3.6.1.4.1.11129.2.4.2", name: "SCT", critical: false, value: "present" }],
    });
    const now = new Date(Date.now() - DAY);
    const both = ["serverAuth", "clientAuth"];
    assert.deepStrictEqual(inspectCertificates([publicTls(now, both)], 30).map(f => [f.severity, f.kind]), [["info", "client-auth-eku"]]);
    assert.match(inspectCertificates([publicTls(now, both)], 30)[0].message, /2027-03-15.*Chrome Root Program Policy 1\.8/);
    assert.deepStrictEqual(inspectCertificates([publicTls(new Date("2027-04-01T00:00:00Z"), ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"])], 30, { now: Date.parse("2027-04-02T00:00:00Z") }).map(f => [f.severity, f.kind]), [["warning", "client-auth-eku"]]);
    assert.deepStrictEqual(inspectCertificates([publicTls(now, ["serverAuth"])], 30), []);
    assert.deepStrictEqual(inspectCertificates([publicTls(now, both)], 30, { clientAuthNotice: false }), []);
    assert.deepStrictEqual(inspectCertificates([{ ...publicTls(now, both), extensions: base.extensions }], 30), [], "private CA certificates are out of scope");
  });

  test("reports self-signed end-entity certificates but not self-signed roots", () => {
    assert.deepStrictEqual(inspectCertificates(single(selfSigned({ cn: "leaf.example.test", days: 365 })), 30).map(f => [f.severity, f.kind]), [["info", "self-signed"]]);
    assert.deepStrictEqual(inspectCertificates(single(selfSigned(ca)), 30), []);
  });

  test("reports a chain out of order", () => {
    const { leaf, intermediate, root } = keyFixtures();
    assert.deepStrictEqual(inspectPemChainOrder(`${root}${leaf}${intermediate}`).map(f => f.kind), ["chain-order"]);
    assert.deepStrictEqual(inspectPemChainOrder(`${leaf}${intermediate}${root}`), []);
  });
});

suite("Certificate Radar scanner", function () {
  this.timeout(20_000);

  function deps(files: Record<string, Uint8Array>, vault: PasswordVault = new MemoryVault()): RadarScanDependencies {
    return {
      stat: async uri => ({ size: uri.includes("huge") ? 6 * 1024 * 1024 : files[uri].length }),
      readFile: async uri => files[uri],
      parse: async (uri, fsPath): Promise<ParsedDocument> => parseDocument(files[uri], fsPath),
      parseCertificates: async (pems): Promise<ParsedDocument> => ({ type: "certificates", items: pems.flatMap(pem => parseCertificateFile(pem)) }),
      vault,
      warningDays: 30,
    };
  }

  test("collects findings per file, skips large files and leaves clean files out", async () => {
    const { leaf, intermediate, root } = keyFixtures();
    const files: Record<string, Uint8Array> = {
      "file:///w/expired.pem": Buffer.from(selfSigned({ cn: "old.example.test", days: -1 })),
      "file:///w/chain.pem": Buffer.from(`${root}${leaf}${intermediate}`),
      "file:///w/chain-utf16.pem": Buffer.from(`\uFEFF${root}${leaf}${intermediate}`, "utf16le"),
      "file:///w/ok.pem": Buffer.from(`${leaf}${intermediate}${root}`),
      "file:///w/huge.pem": Buffer.alloc(1),
    };
    const result = await scanForRadar(Object.keys(files).map(uri => ({ uri, fsPath: uri.slice(7) })), deps(files));
    assert.deepStrictEqual(result.files.map(entry => [entry.file.fsPath, entry.findings.map(f => f.kind)]), [
      ["/w/expired.pem", ["expired", "self-signed"]],
      ["/w/chain.pem", ["chain-order"]],
      ["/w/chain-utf16.pem", ["chain-order"]],
    ]);
    assert.strictEqual(result.scanned, 4);
    assert.strictEqual(result.skippedLarge, 1);
    assert.deepStrictEqual(summarizeRadar(result), { expired: 1, expiring: 0, total: 4 });
    assert.strictEqual(describeRadarScan(result, 2000), "4 findings in 4 files · 1 skipped (larger than 5 MB) · scan limited to 2000 files");
  });

  test("reads keystores only with a remembered password and never prompts", async () => {
    const store = buildJavaKeystore("JKS", "changeit", [{ kind: "trusted-certificate", alias: "soon", cert: selfSigned({ cn: "Soon CA", days: 5, ca: true }) }]);
    const uri = "file:///w/store.jks";
    const locked = await scanForRadar([{ uri, fsPath: "/w/store.jks" }], deps({ [uri]: store }));
    assert.deepStrictEqual(locked.files[0].findings.map(f => [f.severity, f.kind]), [["info", "keystore-locked"]]);

    const vault = new MemoryVault();
    vault.values.set(keystoreVaultKey(uri), "changeit");
    const unlocked = await scanForRadar([{ uri, fsPath: "/w/store.jks" }], deps({ [uri]: store }, vault));
    assert.deepStrictEqual(unlocked.files[0].findings.map(f => f.kind), ["expiring"]);
  });

  test("explains the revocation exemption of short-lived certificates instead of warning", async () => {
    const pem = selfSigned({ cn: "leaf.example.test", days: 365 });
    const sixDay = { ...parseCertificateFile(pem)[0], isSelfSigned: false, validity: { notBefore: new Date(), notAfter: new Date(Date.now() + 6 * DAY) } };
    const uri = "file:///w/six-day.pem";
    const result = await scanForRadar([{ uri, fsPath: "/w/six-day.pem" }], {
      ...deps({ [uri]: Buffer.from(pem) }),
      parse: async (): Promise<ParsedDocument> => ({ type: "certificates", items: [sixDay] }),
      checkRevocation: async certs => (await checkChainRevocation([...certs, { ...certs[0], isCA: true }])).slice(0, 1),
    });
    const revocation = result.files[0].findings.find(f => f.kind === "revocation-unknown");
    assert.strictEqual(revocation?.severity, "info");
    assert.match(revocation?.message ?? "", /Baseline Requirements exempt it from OCSP and CRL/);
  });
});
