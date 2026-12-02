import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { CompanionFile, reviewPemBundle } from "../../parsers/bundleReview";
import { locatePemBlocks, splitPemBlocks } from "../../parsers/pemParser";
import { keyFixtures } from "../bundleKeyFixtures";

const BUNDLES = path.resolve(__dirname, "../fixtures/certs/bundles");
const read = (file: string): string => fs.readFileSync(path.join(BUNDLES, file), "utf8");
const codes = (text: string, other?: CompanionFile): string[] => reviewPemBundle(text, other).findings.map(f => f.code);
const chainParts = (): string[] => read("ordered-chain.pem").split(/(?<=-----END CERTIFICATE-----\n)/);
const certBodies = (text: string): string[] => splitPemBlocks(text).filter(b => b.type === "CERTIFICATE").map(b => b.base64);

suite("PEM bundle review — chain order", () => {
  test("ordered chain (leaf → intermediate → root) has no findings", () => {
    const review = reviewPemBundle(read("ordered-chain.pem"));
    assert.deepStrictEqual(review.findings, []);
    assert.strictEqual(review.reorderedText, undefined);
  });

  test("unordered chain reports chain-order and offers a reordered file", () => {
    const text = read("unordered-chain.pem");
    const review = reviewPemBundle(text);
    assert.deepStrictEqual(review.findings.map(f => [f.code, f.severity]), [["chain-order", "warning"]]);
    assert.match(review.findings[0].message, /bundle\.example\.test → CertView Bundle Test Intermediate CA → CertView Bundle Test Root CA/);
    assert.strictEqual(review.findings[0].location.line, 1, "points at the first misplaced BEGIN line");
    assert.ok(review.reorderedText);
    assert.deepStrictEqual(certBodies(review.reorderedText), certBodies(read("ordered-chain.pem")));
  });

  test("reordering preserves block text, attached headers, and is idempotent", () => {
    const text = read("unordered-chain.pem");
    const reordered = reviewPemBundle(text).reorderedText!;
    assert.strictEqual(reordered.length, text.length);
    for (const block of locatePemBlocks(text)) {
      assert.ok(reordered.includes(text.slice(block.start, block.end)), "every PEM block is kept byte for byte");
    }
    assert.match(reordered, /^subject=CN=bundle\.example\.test\n-----BEGIN CERTIFICATE-----/);
    assert.match(reordered, /subject=CN=CertView Bundle Test Root CA\n-----BEGIN CERTIFICATE-----\n[^]*-----END CERTIFICATE-----\n$/);
    assert.deepStrictEqual(reviewPemBundle(reordered).findings, []);
  });

  test("reordering keeps CRLF line endings and key blocks in place", () => {
    const [leaf, intermediate, root] = chainParts();
    const keyBlock = "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----\n";
    const text = (intermediate + root + leaf + keyBlock).replace(/\n/g, "\r\n");
    const review = reviewPemBundle(text);
    assert.deepStrictEqual(review.findings.map(f => f.code), ["chain-order"]);
    const reordered = review.reorderedText!;
    assert.ok(!/[^\r]\n/.test(reordered), "no bare LF introduced");
    const types = locatePemBlocks(reordered).map(b => b.type);
    assert.deepStrictEqual(types, ["CERTIFICATE", "CERTIFICATE", "CERTIFICATE", "PRIVATE KEY"]);
    assert.deepStrictEqual(certBodies(reordered), certBodies(read("ordered-chain.pem")));
  });

  test("unrelated certificates (CA bundle of roots) are not reordered", () => {
    const otherRoot = fs.readFileSync(path.resolve(BUNDLES, "../self-signed.pem"), "utf8");
    assert.deepStrictEqual(codes(otherRoot + "\n" + chainParts()[2]), []);
  });
});

suite("PEM bundle review — private key match", () => {
  const keys = keyFixtures();
  const pair = (fileName: string, text: string): CompanionFile => ({ fileName, text });

  test("matching key in the same file has no key finding", () => {
    assert.deepStrictEqual(codes(keys.leaf + keys.leafKey + keys.intermediate), []);
  });

  test("mismatching key in the same file is an error on the key block", () => {
    const text = keys.leaf + keys.otherKey + keys.intermediate;
    const finding = reviewPemBundle(text).findings.find(f => f.code === "key-mismatch");
    assert.ok(finding);
    assert.strictEqual(finding.severity, "error");
    assert.match(finding.message, /does not match certificate "keys\.example\.test".*key values mismatch/);
    assert.strictEqual(finding.location.line, locatePemBlocks(text)[1].line);
  });

  test("key that belongs to another certificate in the file says so", () => {
    const review = reviewPemBundle(keys.leaf + keys.intermediateKey + keys.intermediate);
    assert.deepStrictEqual(review.findings.map(f => f.code), ["key-mismatch"]);
    assert.match(review.findings[0].message, /It matches "CertView Key Test Intermediate CA" instead\./);
  });

  test("encrypted key is reported as not verifiable (info), never as a mismatch", () => {
    const review = reviewPemBundle(keys.leaf + keys.encryptedLeafKey + keys.intermediate + keys.root);
    assert.deepStrictEqual(review.findings.map(f => [f.code, f.severity]), [["key-encrypted", "info"]]);
    assert.match(review.findings[0].message, /does not ask for key passwords/);
  });

  test("findings never include private key material", () => {
    for (const text of [keys.leaf + keys.otherKey, keys.leaf + keys.leafKey, keys.leaf + keys.encryptedLeafKey]) {
      assert.ok(!/PRIVATE KEY-----/.test(JSON.stringify(reviewPemBundle(text))));
    }
  });

  test("certificate file checks its same-named .key companion", () => {
    const mismatch = reviewPemBundle(keys.leaf, pair("server.key", keys.otherKey));
    assert.deepStrictEqual(mismatch.findings.map(f => f.code), ["key-mismatch"]);
    assert.match(mismatch.findings[0].message, /Private key in server\.key does not match certificate "keys\.example\.test"/);
    assert.deepStrictEqual(codes(keys.leaf, pair("server.key", keys.leafKey)), []);
  });

  test("key file checks its same-named certificate companion", () => {
    const mismatch = reviewPemBundle(keys.otherKey, pair("server.crt", keys.leaf + keys.intermediate));
    assert.deepStrictEqual(mismatch.findings.map(f => f.code), ["key-mismatch"]);
    assert.match(mismatch.findings[0].message, /in server\.crt/);
    assert.deepStrictEqual(codes(keys.leafKey, pair("server.crt", keys.leaf)), []);
  });

  test("a lone certificate or key without companion has no findings", () => {
    assert.deepStrictEqual(codes(keys.leaf), []);
    assert.deepStrictEqual(codes(keys.leafKey), []);
  });
});

suite("PEM bundle review — missing intermediate", () => {
  test("leaf + root without the intermediate is info, not error", () => {
    const review = reviewPemBundle(read("missing-intermediate.pem"));
    assert.deepStrictEqual(review.findings.map(f => [f.code, f.severity]), [["missing-issuer", "info"]]);
    assert.match(review.findings[0].message, /CN=CertView Bundle Test Intermediate CA/);
    assert.strictEqual(review.findings[0].location.line, 0);
  });

  test("leaf + key without its issuer reports the missing intermediate", () => {
    const keys = keyFixtures();
    assert.deepStrictEqual(codes(keys.leaf + keys.leafKey), ["missing-issuer"]);
  });

  test("leaf + intermediate without root (normal fullchain) is not reported", () => {
    const [leaf, intermediate] = chainParts();
    assert.deepStrictEqual(codes(leaf + intermediate), []);
  });
});

suite("locatePemBlocks", () => {
  test("reports offsets and BEGIN lines that match splitPemBlocks", () => {
    const text = "  header\r\n  -----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----  \r\n";
    const [block] = locatePemBlocks(text);
    assert.strictEqual(block.line, 1);
    assert.strictEqual(text.slice(block.start, block.end), "-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----");
    assert.deepStrictEqual(splitPemBlocks(text), [{ type: block.type, base64: block.base64, pem: block.pem }]);
  });
});
