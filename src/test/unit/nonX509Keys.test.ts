import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { parseDocument } from "../../parsers/documentParser";
import { KeyInfo } from "../../parsers/keyParser";
import { writePrivateKeyFixtures } from "../nonX509KeyFixtures";

const NON_X509_FIXTURES = path.resolve(__dirname, "../fixtures/certs/non-x509");
const GENERATED = writePrivateKeyFixtures(NON_X509_FIXTURES);
const ED25519_FINGERPRINT = "SHA256:b6fOeTFE3FEyeuJkMU3CWwBx8bCo8ovzri/SpEWsBlA";
const RSA_FINGERPRINT = "SHA256:jqwSve9GQvlgXGRXu/79lqzUIJ1fIKGa5nx4Rj9W4lw";

function keysOf(file: string): KeyInfo[] {
  const dir = fs.existsSync(path.join(NON_X509_FIXTURES, file)) ? NON_X509_FIXTURES : GENERATED;
  const doc = parseDocument(fs.readFileSync(path.join(dir, file)), file);
  assert.strictEqual(doc.type, "keys", `${file}: ${doc.type === "error" ? doc.detail : doc.type}`);
  return doc.type === "keys" ? doc.items : [];
}

suite("parseDocument — SSH, PGP, minisign and WireGuard keys", () => {
  test("every non-X.509 key fixture opens without an error", () => {
    const files = [...fs.readdirSync(NON_X509_FIXTURES), ...fs.readdirSync(GENERATED)];
    assert.strictEqual(files.length, 13);
    for (const file of files) assert.ok(keysOf(file).length > 0, file);
  });

  test("OpenSSH Ed25519 public key shows type and SHA256 fingerprint", () => {
    const [key] = keysOf("id_ed25519.pub");
    assert.strictEqual(key.kind, "public");
    assert.strictEqual(key.algorithm, "Ed25519");
    assert.strictEqual(key.format, "OpenSSH");
    assert.strictEqual(key.fingerprint, ED25519_FINGERPRINT);
  });

  test("OpenSSH RSA public key shows the modulus size", () => {
    const [key] = keysOf("id_rsa.pub");
    assert.strictEqual(key.algorithm, "RSA");
    assert.strictEqual(key.keySize, 2048);
    assert.strictEqual(key.fingerprint, RSA_FINGERPRINT);
  });

  test("OpenSSH certificate shows the fingerprint of the certified key", () => {
    const [key] = keysOf("id_ed25519-cert.pub");
    assert.strictEqual(key.format, "OpenSSH certificate");
    assert.strictEqual(key.algorithm, "Ed25519");
    assert.strictEqual(key.fingerprint, ED25519_FINGERPRINT);
  });

  test("RFC 4716 public key matches the OpenSSH fingerprint", () => {
    const [key] = keysOf("rfc4716.pub");
    assert.strictEqual(key.format, "RFC 4716 (SSH2)");
    assert.strictEqual(key.keySize, 2048);
    assert.strictEqual(key.fingerprint, RSA_FINGERPRINT);
  });

  test("OpenSSH private key with .key extension shows its public key fingerprint", () => {
    const [key] = keysOf("id_ed25519.key");
    assert.strictEqual(key.kind, "private");
    assert.strictEqual(key.algorithm, "Ed25519");
    assert.strictEqual(key.encrypted, undefined);
    assert.strictEqual(key.fingerprint, ED25519_FINGERPRINT);
  });

  test("OpenSSH private key saved as .pem opens like the .key file", () => {
    assert.deepStrictEqual(keysOf("id_ed25519.pem"), keysOf("id_ed25519.key"));
  });

  test("encrypted OpenSSH private key is reported as encrypted", () => {
    const [key] = keysOf("id_ed25519-encrypted.key");
    assert.strictEqual(key.kind, "private");
    assert.strictEqual(key.encrypted, true);
    assert.match(key.fingerprint ?? "", /^SHA256:/);
  });

  test("minisign, WireGuard and OpenPGP keys are recognised", () => {
    assert.strictEqual(keysOf("minisign.pub")[0].format, "minisign");
    assert.strictEqual(keysOf("minisign.key")[0].kind, "private");
    assert.strictEqual(keysOf("wireguard.pub")[0].format, "WireGuard");
    assert.strictEqual(keysOf("wireguard.key")[0].kind, "private");
    assert.strictEqual(keysOf("pgp-public.pub")[0].format, "OpenPGP");
    assert.strictEqual(keysOf("pgp-private.key")[0].kind, "private");
  });

  test("random text in a .pub file is still an error", () => {
    const doc = parseDocument(Buffer.from("hello world\n"), "notes.pub");
    assert.strictEqual(doc.type, "error");
  });
});
