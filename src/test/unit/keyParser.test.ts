import * as assert from "assert";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { parseDocument } from "../../parsers/documentParser";
import { KeyInfo, parseKeyFile } from "../../parsers/keyParser";
// The module object itself, not the esModuleInterop namespace copy, so the stub reaches keyParser.
// eslint-disable-next-line @typescript-eslint/no-require-imports
import nodeCrypto = require("crypto");

const KEYS = path.resolve(__dirname, "../fixtures/certs/pqc/keys");
const read = (name: string): Buffer => fs.readFileSync(path.join(KEYS, name));

/** SHA-256 of the SPKI that OpenSSL wrote, computed without loading the key in this runtime. */
function expectedSpkiSha256(pubFile: string): string {
  const base64 = read(pubFile).toString("utf8").replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return crypto.createHash("sha256").update(Buffer.from(base64, "base64")).digest("hex").toUpperCase().match(/.{2}/g)!.join(":");
}

/**
 * structure: the public key is embedded in the private key, so every runtime shows it.
 * seed: the runtime must expand an ML-DSA/ML-KEM seed (Node 24+, VS Code's Electron).
 * expanded: the runtime must load an expanded ML-DSA key (OpenSSL 3.5, not BoringSSL).
 */
type Fingerprint = "structure" | "seed" | "expanded";

interface KeyCase { file: string; pub: string; algorithm: string; encoding?: string; format: string; fingerprint: Fingerprint; bytes: () => Buffer }

/** Private key fixtures are committed as DER only; the PEM variant is wrapped at test time. */
function privateKeyCases(name: string, pub: string, algorithm: string, encoding: string, fingerprint: Fingerprint): KeyCase[] {
  return [
    { file: `${name}.der`, pub, algorithm, encoding, format: "DER", fingerprint, bytes: () => read(`${name}.der`) },
    { file: `${name}.key`, pub, algorithm, encoding, format: "PEM", fingerprint, bytes: () => privateKeyPem(`${name}.der`) },
  ];
}

const SLH_DSA_ENCODING = "SK.seed + SK.prf + PK.seed + PK.root (64 bytes)";
const CASES: KeyCase[] = [
  ...privateKeyCases("mldsa65-seed", "mldsa65.pub", "ML-DSA-65", "seed (32 bytes)", "seed"),
  ...privateKeyCases("mldsa65-both", "mldsa65.pub", "ML-DSA-65", "seed + expanded (32 + 4032 bytes)", "seed"),
  ...privateKeyCases("mldsa65-expanded", "mldsa65.pub", "ML-DSA-65", "expanded (4032 bytes)", "expanded"),
  ...privateKeyCases("mlkem768-seed", "mlkem768.pub", "ML-KEM-768", "seed (64 bytes)", "seed"),
  ...privateKeyCases("mlkem768-both", "mlkem768.pub", "ML-KEM-768", "seed + expanded (64 + 2400 bytes)", "structure"),
  ...privateKeyCases("mlkem768-expanded", "mlkem768.pub", "ML-KEM-768", "expanded (2400 bytes)", "structure"),
  ...privateKeyCases("slhdsa-sha2-128s", "slhdsa-sha2-128s.pub", "SLH-DSA-SHA2-128S", SLH_DSA_ENCODING, "structure"),
  { file: "slhdsa-sha2-128s.pub", pub: "slhdsa-sha2-128s.pub", algorithm: "SLH-DSA-SHA2-128S", format: "PEM", fingerprint: "structure", bytes: () => read("slhdsa-sha2-128s.pub") },
];

function privateKeyPem(derFile: string): Buffer {
  const body = read(derFile).toString("base64").match(/.{1,64}/g)!.join("\n");
  return Buffer.from(`-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`);
}

const SEED_SUPPORT = runtimeSupports("ml-dsa-65") && runtimeSupports("ml-kem-768");

function assertPqcKey(info: KeyInfo, item: KeyCase, expandedSupport: boolean): void {
  assert.strictEqual(info.algorithm, item.algorithm, item.file);
  assert.strictEqual(info.display, item.algorithm, item.file);
  assert.strictEqual(info.format, item.format, item.file);
  assert.strictEqual(info.encoding, item.encoding, item.file);
  const required = item.fingerprint === "structure" || (item.fingerprint === "seed" && SEED_SUPPORT) || (item.fingerprint === "expanded" && expandedSupport);
  if (required || info.spkiFingerprints) {
    assert.strictEqual(info.spkiFingerprints?.sha256, expectedSpkiSha256(item.pub), item.file);
    assert.ok(info.publicKeyPem?.includes("BEGIN PUBLIC KEY"), item.file);
  } else {
    assert.ok(info.note, item.file);
  }
}

/** Mimics VS Code's Electron/BoringSSL: only seed-only ML-DSA/ML-KEM PKCS#8 loads and SLH-DSA is unknown. */
function withBoringSslLikeCrypto(run: () => void): void {
  const createPrivateKey = crypto.createPrivateKey;
  const createPublicKey = crypto.createPublicKey;
  const toDer = (input: unknown): Buffer => {
    const key = typeof input === "object" && input !== null && !Buffer.isBuffer(input) && !(input instanceof crypto.KeyObject) ? (input as { key: unknown }).key : input;
    if (Buffer.isBuffer(key)) return key;
    if (typeof key === "string") return Buffer.from(key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
    return Buffer.alloc(0);
  };
  const oid = (der: Buffer, arc: number, low: number, high: number): boolean => {
    const prefix = Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc]);
    for (let index = der.indexOf(prefix); index >= 0; index = der.indexOf(prefix, index + 1)) {
      if (der[index + prefix.length] >= low && der[index + prefix.length] <= high) return true;
    }
    return false;
  };
  const slhDsa = (der: Buffer): boolean => oid(der, 0x03, 0x14, 0x1f);
  const mlKey = (der: Buffer): boolean => oid(der, 0x03, 0x11, 0x13) || oid(der, 0x04, 0x01, 0x03);
  const seedOnly = (der: Buffer): boolean => der.includes(Buffer.from([0x04, 0x22, 0x80, 0x20])) || der.includes(Buffer.from([0x04, 0x42, 0x80, 0x40]));
  const stub = nodeCrypto as unknown as Record<string, unknown>;
  stub.createPrivateKey = (input: Parameters<typeof crypto.createPrivateKey>[0]): crypto.KeyObject => {
    const der = toDer(input);
    if (slhDsa(der)) throw new Error("error:06000080:public key routines:OPENSSL_internal:UNSUPPORTED_ALGORITHM");
    if (mlKey(der) && !seedOnly(der)) throw new Error("error:0600008b:public key routines:OPENSSL_internal:PRIVATE_KEY_WAS_NOT_SEED");
    return createPrivateKey(input);
  };
  stub.createPublicKey = (input: Parameters<typeof crypto.createPublicKey>[0]): crypto.KeyObject => {
    if (!(input instanceof crypto.KeyObject) && slhDsa(toDer(input))) throw new Error("error:06000080:public key routines:OPENSSL_internal:UNSUPPORTED_ALGORITHM");
    return createPublicKey(input);
  };
  try {
    run();
  } finally {
    stub.createPrivateKey = createPrivateKey;
    stub.createPublicKey = createPublicKey;
  }
}

function loadsExpandedMlDsa(): boolean {
  try {
    crypto.createPrivateKey({ key: read("mldsa65-expanded.der"), format: "der", type: "pkcs8" });
    return true;
  } catch {
    return false;
  }
}

function runtimeSupports(algorithm: string): boolean {
  try {
    (crypto.generateKeyPairSync as (type: string) => crypto.KeyPairKeyObjectResult)(algorithm);
    return true;
  } catch {
    return false;
  }
}

suite("keyParser — ML-DSA, ML-KEM and SLH-DSA private keys", () => {
  for (const item of CASES) {
    test(`${item.file} (${item.format}) shows algorithm, encoding and SPKI fingerprint in this runtime`, () => {
      assertPqcKey(parseKeyFile(item.bytes(), item.file)[0], item, SEED_SUPPORT && loadsExpandedMlDsa());
    });

    test(`${item.file} (${item.format}) shows algorithm, encoding and SPKI fingerprint under BoringSSL`, () => {
      withBoringSslLikeCrypto(() => assertPqcKey(parseKeyFile(item.bytes(), item.file)[0], item, false));
    });
  }

  test("an ML-DSA certificate bundle with a seed + expanded key names the key under BoringSSL", function () {
    if (!SEED_SUPPORT) this.skip();
    withBoringSslLikeCrypto(() => {
      const bundle = Buffer.concat([read("mldsa65-cert.pem"), privateKeyPem("mldsa65-both.der")]);
      const doc = parseDocument(bundle, "mldsa65-bundle.pem");
      assert.strictEqual(doc.type, "bundle");
      assert.strictEqual(doc.keys.length, 1);
      assert.strictEqual(doc.keys[0].algorithm, "ML-DSA-65");
      assert.strictEqual(doc.keys[0].spkiFingerprints?.sha256, expectedSpkiSha256("mldsa65.pub"));
    });
  });

  test("an ML-DSA expanded key under BoringSSL explains that the public key needs the seed", () => {
    withBoringSslLikeCrypto(() => {
      const info = parseKeyFile(privateKeyPem("mldsa65-expanded.der"), "mldsa65-expanded.key")[0];
      assert.strictEqual(info.spkiFingerprints, undefined);
      assert.match(info.note ?? "", /seed/);
    });
  });

  test("a truncated SLH-DSA private key is not given a made-up public key", () => {
    withBoringSslLikeCrypto(() => {
      const der = read("slhdsa-sha2-128s.der");
      const truncated = Buffer.from(der.subarray(0, der.length - 1));
      truncated[1] -= 1;
      truncated[19] -= 1;
      const info = parseKeyFile(truncated, "truncated.der")[0];
      assert.strictEqual(info.algorithm, "SLH-DSA-SHA2-128S");
      assert.strictEqual(info.spkiFingerprints, undefined);
      assert.match(info.note ?? "", /63 bytes/);
    });
  });

  test("non-PQC key failures still surface the runtime error", () => {
    assert.throws(() => parseKeyFile(Buffer.from("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"), "broken.key"));
  });
});
