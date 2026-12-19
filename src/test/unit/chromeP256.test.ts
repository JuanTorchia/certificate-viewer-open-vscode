import * as assert from "assert";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { CertificateFinding, CertificateInfo } from "../../models/certificate";
import { parseCertificateFile } from "../../parsers/certParser";
import { addChainFindings } from "../../parsers/certLinter";
import { publicP256CaDependencies } from "../../parsers/chromeP256";
import { inspectCertificates } from "../../radar/radarRules";
import { assessRemoteHost } from "../../radar/remoteHosts";
import { FetchedChain } from "../../tools/hostChain";
import * as os from "os";
import { createLocalCa, issueLocalCertificate, localCaPaths } from "../../tools/localDevCa";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs/chrome-p256");
const read = (name: string): string => fs.readFileSync(path.join(FIXTURES, name), "utf8");
const pems = (text: string): string[] => text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\n?/g) ?? [];
const anchors = [read("public-root-p384.pem")];
const p256Findings = (certs: CertificateInfo[]): CertificateFinding[] => certs.flatMap(cert => cert.findings).filter(finding => /P-256/.test(finding.message));

function fetched(chain: string): FetchedChain {
  return { ders: pems(chain).map(pem => new crypto.X509Certificate(pem).raw), checkedName: "p256.example.test", trusted: true, hostnameMatch: true };
}

suite("Chrome P-256 CA distrust", () => {
  test("flags a publicly-trusted chain with a P-256 intermediate, not the P-256 leaf", () => {
    const dependencies = publicP256CaDependencies(pems(read("p256-intermediate-chain.pem")), anchors);
    assert.deepStrictEqual(dependencies.map(dependency => [dependency.index, dependency.caName, dependency.inChain]), [[1, "CertView Test Issuing CA p256", true]]);
  });

  test("RSA and P-384 intermediates with a P-256 leaf are not flagged", () => {
    assert.deepStrictEqual(publicP256CaDependencies(pems(read("rsa-intermediate-chain.pem")), anchors), []);
    assert.deepStrictEqual(publicP256CaDependencies(pems(read("p384-intermediate-chain.pem")), anchors), []);
  });

  test("private PKIs are not flagged: the chain does not reach a public root", () => {
    assert.deepStrictEqual(publicP256CaDependencies(pems(read("p256-intermediate-chain.pem")), []), []);
    assert.deepStrictEqual(publicP256CaDependencies(pems(read("p256-intermediate-chain.pem"))), []);
  });

  test("Local Dev CA certificates (P-256 leaves) are never flagged", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-p256-"));
    try {
      createLocalCa(directory, "certview-test-password", "CertView Local Dev CA test@host");
      const leaf = issueLocalCertificate(directory, "certview-test-password", ["localhost"], 30, "certview-output-password");
      const ca = fs.readFileSync(localCaPaths(directory).certificate, "utf8");
      assert.strictEqual(new crypto.X509Certificate(leaf.certificatePem).publicKey.asymmetricKeyDetails?.namedCurve, "prime256v1");
      assert.deepStrictEqual(publicP256CaDependencies([leaf.certificatePem, ca]), []);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  test("a P-256 root that is not in the file is reported on the certificate it issued", () => {
    const [leaf, intermediate] = pems(read("p256-intermediate-chain.pem"));
    assert.deepStrictEqual(publicP256CaDependencies([leaf], [intermediate]).map(dependency => [dependency.index, dependency.caName, dependency.inChain]), [[0, "CertView Test Issuing CA p256", false]]);
  });

  test("a trust bundle of roots alone is not flagged", () => {
    const [, intermediate] = pems(read("p256-intermediate-chain.pem"));
    assert.deepStrictEqual(publicP256CaDependencies([intermediate], [intermediate]), []);
  });

  test("the real Google Trust Services WE1 chain is flagged against the bundled public roots", () => {
    const dependencies = publicP256CaDependencies(pems(read("cloudflare-chain.pem")));
    assert.deepStrictEqual(dependencies.map(dependency => [dependency.index, dependency.caName]), [[1, "WE1"]]);
  });

  test("chain view findings: warning before 2027-03-15, error from then", () => {
    const certs = parseCertificateFile(read("p256-intermediate-chain.pem"));
    certs.forEach(cert => { cert.findings = cert.findings.filter(finding => !/P-256/.test(finding.message)); });
    addChainFindings(certs, { anchors, now: Date.parse("2027-01-01T00:00:00Z") });
    assert.deepStrictEqual(p256Findings(certs).map(finding => finding.severity), ["warning"]);
    assert.match(certs[1].findings.find(finding => /P-256/.test(finding.message))!.message, /Chrome 164/);
    certs.forEach(cert => { cert.findings = []; });
    addChainFindings(certs, { anchors, now: Date.parse("2027-03-15T00:00:00Z") });
    assert.deepStrictEqual(p256Findings(certs).map(finding => finding.severity), ["error"]);
    const rsa = parseCertificateFile(read("rsa-intermediate-chain.pem"));
    rsa.forEach(cert => { cert.findings = []; });
    addChainFindings(rsa, { anchors });
    assert.deepStrictEqual(p256Findings(rsa), []);
  });

  test("Certificate Radar reports the P-256 CA", () => {
    const now = Date.parse("2027-01-01T00:00:00Z");
    const p256 = inspectCertificates(parseCertificateFile(read("p256-intermediate-chain.pem")), 30, { anchors, now }).filter(finding => finding.kind === "p256-ca");
    assert.deepStrictEqual(p256.map(finding => [finding.severity, finding.certificate]), [["warning", "CertView Test Issuing CA p256"]]);
    assert.deepStrictEqual(inspectCertificates(parseCertificateFile(read("p384-intermediate-chain.pem")), 30, { anchors, now }).filter(finding => finding.kind === "p256-ca"), []);
    assert.deepStrictEqual(inspectCertificates(parseCertificateFile(read("p256-intermediate-chain.pem")), 30, { now }).filter(finding => finding.kind === "p256-ca"), []);
  });

  test("remote host check reports the P-256 CA", () => {
    const entry = { host: "p256.example.test", port: 443, line: 1 };
    const now = Date.parse("2027-01-01T00:00:00Z");
    assert.ok(assessRemoteHost(entry, fetched(read("p256-intermediate-chain.pem")), now, anchors).statuses.includes("P-256 CA (Chrome 164)"));
    assert.ok(!assessRemoteHost(entry, fetched(read("rsa-intermediate-chain.pem")), now, anchors).statuses.includes("P-256 CA (Chrome 164)"));
    assert.ok(!assessRemoteHost(entry, fetched(read("p256-intermediate-chain.pem")), now).statuses.includes("P-256 CA (Chrome 164)"));
  });
});
