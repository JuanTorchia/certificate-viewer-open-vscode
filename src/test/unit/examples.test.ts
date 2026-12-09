import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { reviewPemBundle } from "../../parsers/bundleReview";
import { parseCertificateFile } from "../../parsers/certParser";
import { parseManifestResources, validateCertManagerResources } from "../../parsers/certManager";
import { parseRemoteHostsManifest } from "../../radar/remoteHosts";

const EXAMPLES = path.resolve(__dirname, "../../../examples");
const read = (...parts: string[]): string => fs.readFileSync(path.join(EXAMPLES, ...parts), "utf8");

suite("public examples", () => {
  test("expired certificate parses and reports expiry", () => {
    const certificates = parseCertificateFile(read("certificates", "expired.pem"));
    assert.strictEqual(certificates.length, 1);
    assert.ok(certificates[0].findings.some(finding => finding.severity === "error" && finding.message === "Certificate is expired."));
  });

  test("unordered chain has exactly the documented review finding", () => {
    const review = reviewPemBundle(read("certificates", "unordered-chain.pem"));
    assert.deepStrictEqual(review.findings.map(finding => [finding.code, finding.severity]), [["chain-order", "warning"]]);
    assert.ok(review.reorderedText, "the example must keep demonstrating the reorder quick fix");
  });

  test("cert-manager example has exactly the six documented findings", () => {
    const text = read("cert-manager", "certificate-with-findings.yaml");
    const resources = parseManifestResources(text);
    const codes = validateCertManagerResources(text, { resources, complete: true }).map(finding => finding.code);
    assert.deepStrictEqual(new Set(codes), new Set([
      "duration-too-short",
      "renew-before-duration",
      "weak-rsa-key",
      "rotation-policy-never",
      "issuer-not-found",
      "secret-host-mismatch",
    ]));
  });

  test("remote hosts example is valid without making a network request", () => {
    const manifest = parseRemoteHostsManifest(read("remote-hosts", "certview-hosts.yaml"));
    assert.deepStrictEqual(manifest.problems, []);
    assert.strictEqual(manifest.entries.length, 2);
    assert.deepStrictEqual(manifest.entries.map(entry => entry.host), ["example.com", "example.org"]);
  });
});
