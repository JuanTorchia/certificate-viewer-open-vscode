import * as assert from "assert";
import { parseDocument } from "../../parsers/documentParser";
import { MAX_CRL_INPUT_BYTES, MAX_INPUT_BYTES, maxInputBytesFor } from "../../parsers/limits";
import { largeCrl } from "../crlFixtures";

suite("CRL size limit", () => {
  test("CRLs get their own, larger and bounded, limit", () => {
    assert.ok(MAX_CRL_INPUT_BYTES > MAX_INPUT_BYTES);
    assert.ok(MAX_CRL_INPUT_BYTES <= 32 * 1024 * 1024);
    assert.strictEqual(maxInputBytesFor("/tmp/revoked.CRL"), MAX_CRL_INPUT_BYTES);
    assert.strictEqual(maxInputBytesFor("/tmp/server.pem"), MAX_INPUT_BYTES);
  });

  test("a DER CRL larger than the general limit opens with every entry counted", () => {
    const entries = 180_000;
    const crl = largeCrl(entries);
    assert.ok(crl.byteLength > MAX_INPUT_BYTES, `${crl.byteLength}`);
    const doc = parseDocument(crl, "large.crl");
    assert.strictEqual(doc.type, "crl", doc.type === "error" ? doc.detail : "");
    if (doc.type !== "crl") return;
    assert.strictEqual(doc.revokedCount, entries);
    assert.strictEqual(doc.issuer, "CN=Large CRL Test CA");
  });

  test("a CRL over the CRL limit is still refused", () => {
    assert.throws(() => parseDocument(Buffer.alloc(MAX_CRL_INPUT_BYTES + 1, 0x30), "huge.crl"), /refuses to parse/);
  });

  test("other files keep the general limit", () => {
    assert.throws(() => parseDocument(Buffer.alloc(MAX_INPUT_BYTES + 1, 0x30), "huge.pem"), /refuses to parse/);
    assert.throws(() => parseDocument(Buffer.alloc(MAX_INPUT_BYTES + 1, 0x30), "huge.der"), /refuses to parse/);
  });
});
