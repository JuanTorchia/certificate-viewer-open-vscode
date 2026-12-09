import * as assert from "assert";
import { execFileSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as forge from "node-forge";
import { extractPkcs12CertPems, inspectPkcs12Algorithms, parsePkcs12, Pkcs12PasswordError } from "../../parsers/pkcs12Parser";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs/malformed/pkcs12");
const PKCS12_FIXTURES = {
  "empty.p12": path.join(FIXTURES, "empty.p12"),
  "non-pkcs12-der.p12": path.join(FIXTURES, "non-pkcs12-der.p12"),
  "truncated.p12": path.join(FIXTURES, "truncated.p12"),
  "wrong-password.p12": path.join(FIXTURES, "wrong-password.p12"),
} as const;
const readBin = (f: keyof typeof PKCS12_FIXTURES): Buffer => fs.readFileSync(PKCS12_FIXTURES[f]);

suite("pkcs12Parser — corrupt input handling", () => {
  test("identifies legacy RC2-40, 3DES and SHA-1 MAC algorithms", () => {
    const rc2 = inspectPkcs12Algorithms(minimalPfxWithVisibleAlgorithm(pkcs12PbeAlgorithm("\x01", "1.2.840.113549.1.12.1.6")));
    assert.deepStrictEqual(rc2.encryption, ["RC2-40-CBC (PKCS#12 PBE/SHA-1)"]);
    assert.strictEqual(rc2.legacy, true);

    const tripleDes = inspectPkcs12Algorithms(minimalPfxWithVisibleAlgorithm(pkcs12PbeAlgorithm("\x01")));
    assert.deepStrictEqual(tripleDes.encryption, ["3DES-CBC (PKCS#12 PBE/SHA-1)"]);
    assert.strictEqual(tripleDes.legacy, true);
  });

  test("opens an OpenSSL legacy RC2-40 3DES SHA-1 store", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-legacy-p12-"));
    try {
      const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
      const cert = forge.pki.createCertificate();
      cert.publicKey = keys.publicKey;
      cert.serialNumber = "01";
      cert.validity.notBefore = new Date(Date.now() - 60_000);
      cert.validity.notAfter = new Date(Date.now() + 86_400_000);
      cert.setSubject([{ name: "commonName", value: "legacy.example.test" }]);
      cert.setIssuer([{ name: "commonName", value: "legacy.example.test" }]);
      cert.sign(keys.privateKey, forge.md.sha256.create());
      const keyPath = path.join(directory, "key.pem");
      const certPath = path.join(directory, "cert.pem");
      const storePath = path.join(directory, "legacy.p12");
      fs.writeFileSync(keyPath, forge.pki.privateKeyToPem(keys.privateKey), { mode: 0o600 });
      fs.writeFileSync(certPath, forge.pki.certificateToPem(cert));
      execFileSync("openssl", [
        "pkcs12", "-export", "-legacy", "-inkey", keyPath, "-in", certPath, "-out", storePath,
        "-passout", "pass:changeit", "-name", "legacy", "-keypbe", "PBE-SHA1-3DES",
        "-certpbe", "PBE-SHA1-RC2-40", "-macalg", "sha1",
      ]);

      const pfx = fs.readFileSync(storePath);
      const algorithms = inspectPkcs12Algorithms(pfx);
      assert.ok(algorithms.encryption.some(value => value.includes("RC2-40")));
      assert.ok(algorithms.encryption.some(value => value.includes("3DES")));
      assert.strictEqual(algorithms.mac, "SHA-1");
      assert.strictEqual(parsePkcs12(pfx, "changeit")[0].subject.commonName, "legacy.example.test");
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
  test("distinguishes wrong passwords from generic parser failures", () => {
    assert.throws(
      () => parsePkcs12(readBin("wrong-password.p12"), "incorrect-password"),
      (error: unknown) => error instanceof Pkcs12PasswordError
    );
  });

  test("extracts certificates from the password-protected fixture with the right password", () => {
    const certs = parsePkcs12(readBin("wrong-password.p12"), "correct-password");
    assert.strictEqual(certs.length, 1);
    assert.strictEqual(certs[0].subject.commonName, "pkcs12-test.example.com");
  });

  test("extracts public certificate PEMs without linting them", () => {
    const pems = extractPkcs12CertPems(readBin("wrong-password.p12"), "correct-password");
    assert.strictEqual(pems.length, 1);
    assert.ok(pems[0].startsWith("-----BEGIN CERTIFICATE-----"));
    assert.ok(!pems[0].includes("PRIVATE KEY"));
    assert.throws(
      () => extractPkcs12CertPems(readBin("wrong-password.p12"), "incorrect-password"),
      (error: unknown) => error instanceof Pkcs12PasswordError
    );
  });

  test("throws controlled parser errors for corrupt PKCS#12 fixtures", () => {
    for (const fixture of ["empty.p12", "truncated.p12", "non-pkcs12-der.p12"] as const) {
      assert.throws(
        () => parsePkcs12(readBin(fixture), ""),
        (error: unknown) => {
          assert.ok(error instanceof Error);
          assert.ok(error.message.length > 0, fixture);
          assert.ok(!(error instanceof Pkcs12PasswordError), fixture);
          return true;
        },
        fixture
      );
    }
  });

  for (const [label, build] of [
    ["MAC", minimalPfxWithMacIterations],
    ["PBES2", (value: string): Buffer => minimalPfxWithVisibleAlgorithm(pbes2Algorithm(value))],
    ["PBE", (value: string): Buffer => minimalPfxWithVisibleAlgorithm(pkcs12PbeAlgorithm(value))],
  ] as const) {
    test(`rejects non-positive ${label} iterations without reporting a password error`, () => {
      const originalParser = forge.pkcs12.pkcs12FromAsn1;
      let parserCalled = false;
      forge.pkcs12.pkcs12FromAsn1 = (): never => {
        parserCalled = true;
        throw new Error("Unexpected parser invocation");
      };
      try {
        for (const encoded of ["", "\x00", "\xff"]) {
          assert.throws(() => parsePkcs12(build(encoded), ""), (error: unknown) => {
            assert.ok(error instanceof Error);
            assert.ok(!(error instanceof Pkcs12PasswordError));
            assert.match(error.message, /iteration count must be a positive integer/);
            return true;
          });
        }
        assert.strictEqual(parserCalled, false);
      } finally {
        forge.pkcs12.pkcs12FromAsn1 = originalParser;
      }
    });
  }

  test("rejects an enormous MAC iteration count before invoking node-forge PKCS#12 parsing", function (): void {
    this.timeout(2_000);
    const pfx = minimalPfxWithMacIterations("\x00" + "\xff".repeat(128));
    const originalParser = forge.pkcs12.pkcs12FromAsn1;
    let forgeParserCalled = false;
    forge.pkcs12.pkcs12FromAsn1 = (): never => {
      forgeParserCalled = true;
      throw new Error("node-forge PKCS#12 parser must not be called");
    };

    try {
      const startedAt = process.hrtime.bigint();
      assert.throws(
        () => parsePkcs12(pfx, ""),
        (error: unknown) => {
          assert.ok(error instanceof Error);
          assert.match(error.message, /PKCS#12 MAC iteration count exceeds the maximum/);
          return true;
        }
      );
      const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      assert.ok(elapsedMs < 500, `Expected rejection below 500 ms, took ${elapsedMs.toFixed(1)} ms`);
      assert.strictEqual(forgeParserCalled, false);
    } finally {
      forge.pkcs12.pkcs12FromAsn1 = originalParser;
    }
  });

  test("rejects an enormous visible PBES2 iteration count before invoking node-forge PKCS#12 parsing", function (): void {
    this.timeout(2_000);
    const pfx = minimalPfxWithVisibleAlgorithm(pbes2Algorithm("\x00" + "\xff".repeat(128)));
    const originalParser = forge.pkcs12.pkcs12FromAsn1;
    let forgeParserCalled = false;
    forge.pkcs12.pkcs12FromAsn1 = (): never => {
      forgeParserCalled = true;
      throw new Error("node-forge PKCS#12 parser must not be called");
    };

    try {
      const startedAt = process.hrtime.bigint();
      assert.throws(
        () => parsePkcs12(pfx, ""),
        (error: unknown) => {
          assert.ok(error instanceof Error);
          assert.match(error.message, /PKCS#12 PBES2 iteration count exceeds the maximum/);
          return true;
        }
      );
      const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      assert.ok(elapsedMs < 500, `Expected rejection below 500 ms, took ${elapsedMs.toFixed(1)} ms`);
      assert.strictEqual(forgeParserCalled, false);
    } finally {
      forge.pkcs12.pkcs12FromAsn1 = originalParser;
    }
  });

  test("rejects an enormous visible PKCS#12 PBE iteration count before invoking node-forge PKCS#12 parsing", function (): void {
    this.timeout(2_000);
    const pfx = minimalPfxWithVisibleAlgorithm(pkcs12PbeAlgorithm("\x00" + "\xff".repeat(128)));
    const originalParser = forge.pkcs12.pkcs12FromAsn1;
    let forgeParserCalled = false;
    forge.pkcs12.pkcs12FromAsn1 = (): never => {
      forgeParserCalled = true;
      throw new Error("node-forge PKCS#12 parser must not be called");
    };

    try {
      const startedAt = process.hrtime.bigint();
      assert.throws(
        () => parsePkcs12(pfx, ""),
        (error: unknown) => {
          assert.ok(error instanceof Error);
          assert.match(error.message, /PKCS#12 PBE iteration count exceeds the maximum/);
          return true;
        }
      );
      const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      assert.ok(elapsedMs < 500, `Expected rejection below 500 ms, took ${elapsedMs.toFixed(1)} ms`);
      assert.strictEqual(forgeParserCalled, false);
    } finally {
      forge.pkcs12.pkcs12FromAsn1 = originalParser;
    }
  });
});

function minimalPfxWithMacIterations(iterations: string): Buffer {
  const asn1 = forge.asn1;
  const emptyAuthenticatedSafe = asn1.toDer(
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [])
  ).getBytes();
  const pfx = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, "\x03"),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(forge.pki.oids.data).getBytes()),
      asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, emptyAuthenticatedSafe),
      ]),
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
          asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(forge.pki.oids.sha256).getBytes()),
        ]),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, "\x00".repeat(32)),
      ]),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, "12345678"),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, iterations),
    ]),
  ]);
  return Buffer.from(asn1.toDer(pfx).getBytes(), "binary");
}

function minimalPfxWithVisibleAlgorithm(algorithm: forge.asn1.Asn1): Buffer {
  const asn1 = forge.asn1;
  const safeContents = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [algorithm]);
  const authenticatedSafe = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    dataContentInfo(asn1.toDer(safeContents).getBytes()),
  ]);
  const pfx = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, "\x03"),
    dataContentInfo(asn1.toDer(authenticatedSafe).getBytes()),
  ]);
  return Buffer.from(asn1.toDer(pfx).getBytes(), "binary");
}

function dataContentInfo(payload: string): forge.asn1.Asn1 {
  const asn1 = forge.asn1;
  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(forge.pki.oids.data).getBytes()),
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, payload),
    ]),
  ]);
}

function pbes2Algorithm(iterations: string): forge.asn1.Asn1 {
  const asn1 = forge.asn1;
  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer("1.2.840.113549.1.5.13").getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer("1.2.840.113549.1.5.12").getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
          asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, "12345678"),
          asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, iterations),
        ]),
      ]),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer("2.16.840.1.101.3.4.1.42").getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, "\x00".repeat(16)),
      ]),
    ]),
  ]);
}

function pkcs12PbeAlgorithm(iterations: string, oid = "1.2.840.113549.1.12.1.3"): forge.asn1.Asn1 {
  const asn1 = forge.asn1;
  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oid).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, "12345678"),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, iterations),
    ]),
  ]);
}
