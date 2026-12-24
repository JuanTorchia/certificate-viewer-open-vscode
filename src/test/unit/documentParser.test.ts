/**
 * documentParser tests — pipeline completo desde bytes hasta ParsedDocument.
 *
 * Estos tests simulan exactamente lo que el usuario experimenta:
 * "abro este archivo → ¿qué ve en el viewer?"
 *
 * Cada test corresponde a un escenario real de usuario, no a una unidad interna.
 */
import * as assert from "assert";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { parseDocument } from "../../parsers/documentParser";
import { splitPemBlocks } from "../../parsers/pemParser";
import { CertificateInfo, getCertificateStatus } from "../../models/certificate";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const CERT_FIXTURES = {
  "self-signed.pem": path.join(FIXTURES, "self-signed.pem"),
  "chain.pem": path.join(FIXTURES, "chain.pem"),
  "expired.pem": path.join(FIXTURES, "expired.pem"),
  "declared-length-too-long.der": path.join(FIXTURES, "malformed", "declared-length-too-long.der"),
  "self-signed.cer": path.join(FIXTURES, "self-signed.cer"),
  "self-signed-der.cer": path.join(FIXTURES, "self-signed-der.cer"),
  "self-signed.der": path.join(FIXTURES, "self-signed.der"),
  "truncated-sequence.der": path.join(FIXTURES, "malformed", "truncated-sequence.der"),
  "unexpected-top-level-tag.der": path.join(FIXTURES, "malformed", "unexpected-top-level-tag.der"),
  "bundle.p7b": path.join(FIXTURES, "bundle.p7b"),
  "bundle-der.p7b": path.join(FIXTURES, "bundle-der.p7b"),
  "test.crl": path.join(FIXTURES, "test.crl"),
  "bom.pem": path.join(FIXTURES, "bom.pem"),
  "crlf.pem": path.join(FIXTURES, "crlf.pem"),
} as const;
const load = (f: keyof typeof CERT_FIXTURES): Buffer => fs.readFileSync(CERT_FIXTURES[f]);

// ── Escenario: usuario abre un .pem estándar ──────────────────────────────────

suite("parseDocument — usuario abre .pem", () => {
  test("devuelve type=certificates (no error)", () => {
    const doc = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(doc.type, "certificates");
  });

  test("el CN del certificado es correcto", () => {
    const doc = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items[0].subject.commonName, "self-signed.example.com");
  });

  test("cadena de 2 certs muestra 2 items", () => {
    const doc = parseDocument(load("chain.pem"), "chain.pem");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items.length, 2);
  });

  test("cert vencido muestra notAfter en el pasado", () => {
    const doc = parseDocument(load("expired.pem"), "expired.pem");
    assert.strictEqual(doc.type, "certificates");
    assert.ok(doc.items[0].validity.notAfter < new Date());
  });
});

// ── Escenario: usuario abre un .cer (formato ambiguo) ────────────────────────

suite("parseDocument — usuario abre .cer", () => {
  test(".cer con contenido PEM → se parsea como certificado", () => {
    const doc = parseDocument(load("self-signed.cer"), "self-signed.cer");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items[0].subject.commonName, "self-signed.example.com");
  });

  test(".cer con contenido DER → se parsea como certificado (no error)", () => {
    // Caso real: Windows exporta certs como .cer en formato DER
    const doc = parseDocument(load("self-signed-der.cer"), "self-signed-der.cer");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items[0].subject.commonName, "self-signed.example.com");
  });

  test(".cer PEM y .cer DER dan el mismo fingerprint", () => {
    const fromPem = parseDocument(load("self-signed.cer"), "self-signed.cer");
    const fromDer = parseDocument(load("self-signed-der.cer"), "self-signed-der.cer");
    assert.strictEqual(fromPem.type, "certificates");
    assert.strictEqual(fromDer.type, "certificates");
    assert.strictEqual(
      fromPem.items[0].fingerprints.sha256,
      fromDer.items[0].fingerprints.sha256
    );
  });
});

// ── Escenario: usuario abre un .der ──────────────────────────────────────────

suite("parseDocument — usuario abre .der", () => {
  test("archivo DER devuelve el certificado correcto", () => {
    const doc = parseDocument(load("self-signed.der"), "self-signed.der");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items[0].subject.commonName, "self-signed.example.com");
  });

  test("DER y PEM del mismo cert tienen fingerprints idénticos", () => {
    const fromDer = parseDocument(load("self-signed.der"), "self-signed.der");
    const fromPem = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(fromDer.type, "certificates");
    assert.strictEqual(fromPem.type, "certificates");
    assert.strictEqual(
      fromDer.items[0].fingerprints.sha256,
      fromPem.items[0].fingerprints.sha256
    );
  });
});

// ── Escenario: usuario abre un .p7b (bundle PKCS7) ───────────────────────────

suite("parseDocument — usuario abre .p7b", () => {
  test("bundle PEM devuelve 2 certificados", () => {
    const doc = parseDocument(load("bundle.p7b"), "bundle.p7b");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items.length, 2);
  });

  test("bundle DER devuelve 2 certificados", () => {
    const doc = parseDocument(load("bundle-der.p7b"), "bundle-der.p7b");
    assert.strictEqual(doc.type, "certificates");
    assert.strictEqual(doc.items.length, 2);
  });

  test("bundle contiene leaf.example.com y Test CA", () => {
    const doc = parseDocument(load("bundle.p7b"), "bundle.p7b");
    assert.strictEqual(doc.type, "certificates");
    const cns = doc.items.map(c => c.subject.commonName);
    assert.deepStrictEqual(cns, ["leaf.example.com", "Test CA"]);
  });
});

// ── Escenario: usuario abre un .crl ──────────────────────────────────────────

suite("parseDocument — PKCS#7 binario con extensión de certificado", () => {
  for (const ext of [".cer", ".crt", ".der", ".pem"]) {
    test(`DER y BER abren como ${ext} igual que como .p7b`, () => {
      for (const file of ["bundle-der.p7b", "pkcs7/ber-signed.p7b"]) {
        const raw = fs.readFileSync(path.join(FIXTURES, file));
        const expected = parseDocument(raw, "bundle.p7b");
        assert.strictEqual(expected.type === "certificates" && expected.items.length, 2);
        assert.deepStrictEqual(parseDocument(raw, `bundle${ext}`), expected);
      }
    });
  }

  test("PKCS#7 truncado sigue siendo un error", () => {
    assert.strictEqual(parseDocument(load("bundle-der.p7b").subarray(0, 400), "bundle.cer").type, "error");
  });
});

suite("parseDocument — usuario abre .crl", () => {
  test("CRL devuelve type=crl (no certificates)", () => {
    const doc = parseDocument(load("test.crl"), "test.crl");
    assert.strictEqual(doc.type, "crl");
  });

  test("CRL muestra el issuer del CA que la firmó", () => {
    const doc = parseDocument(load("test.crl"), "test.crl");
    assert.strictEqual(doc.type, "crl");
    // extractCrlIssuer debe encontrar "Test CA" o "CertView Tests"
    assert.notStrictEqual(doc.issuer, "Unknown", "Issuer no fue extraído — extractCrlIssuer falló");
    assert.ok(doc.issuer.length > 0);
  });

  test("CRL muestra fechas, conteo, algoritmo y fingerprints", () => {
    const doc = parseDocument(load("test.crl"), "test.crl");
    assert.strictEqual(doc.type, "crl");
    assert.notStrictEqual(doc.thisUpdate, "See raw file");
    assert.notStrictEqual(doc.nextUpdate, "See raw file");
    assert.ok(doc.revokedCount >= 0);
    assert.ok(doc.signatureAlgorithm);
    assert.match(doc.fingerprints?.sha256 ?? "", /^[A-F0-9:]+$/);
  });

  test("CRL DER binaria se abre y conserva una representación PEM exportable", () => {
    const block = splitPemBlocks(load("test.crl").toString("utf8"))[0];
    const doc = parseDocument(Buffer.from(block.base64, "base64"), "revocations.crl");
    assert.strictEqual(doc.type, "crl");
    if (doc.type !== "crl") return;
    assert.ok(doc.issuer.includes("Test CA"));
    assert.ok(doc.rawPem.startsWith("-----BEGIN X509 CRL-----"));
    assert.ok(doc.rawPem.endsWith("-----END X509 CRL-----"));
  });
});

// ── Escenario: usuario abre un archivo con BOM (editores Windows) ─────────────

suite("parseDocument — usuario abre PEM con BOM (UTF-8)", () => {
  test("PEM con BOM se parsea sin error", () => {
    const doc = parseDocument(load("bom.pem"), "bom.pem");
    assert.notStrictEqual(doc.type, "error",
      `Falló con BOM: ${doc.type === "error" ? doc.message : ""}`);
    assert.strictEqual(doc.type, "certificates");
  });

  test("PEM con BOM devuelve el mismo CN que sin BOM", () => {
    const withBom = parseDocument(load("bom.pem"), "bom.pem");
    const withoutBom = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(withBom.type, "certificates");
    assert.strictEqual(withoutBom.type, "certificates");
    assert.strictEqual(
      withBom.items[0].subject.commonName,
      withoutBom.items[0].subject.commonName
    );
  });
});

// ── Escenario: PEM guardado con `>` en Windows PowerShell 5.1 (UTF-16 con BOM) ──

suite("parseDocument — usuario abre PEM UTF-16", () => {
  const utf16le = (text: string): Buffer => Buffer.from(`\uFEFF${text}`, "utf16le");
  const utf16be = (text: string): Buffer => utf16le(text).swap16();
  const encodings: Array<[string, (text: string) => Buffer]> = [["LE", utf16le], ["BE", utf16be]];

  for (const [name, encode] of encodings) {
    for (const ext of [".pem", ".cer", ".crt", ".der"]) {
      test(`UTF-16${name} con BOM abre como ${ext} igual que en UTF-8`, () => {
        const text = load("self-signed.pem").toString("utf8");
        assert.deepStrictEqual(parseDocument(encode(text), `server${ext}`), parseDocument(Buffer.from(text), "server.pem"));
      });
    }

    test(`cadena, PKCS#7 y llave pública en UTF-16${name}`, () => {
      const chain = parseDocument(encode(load("chain.pem").toString("utf8")), "chain.pem");
      assert.strictEqual(chain.type === "certificates" && chain.items.length, 2);
      const pkcs7 = parseDocument(encode(load("bundle.p7b").toString("utf8")), "bundle.p7b");
      assert.strictEqual(pkcs7.type === "certificates" && pkcs7.items.length, 2);
      const key = parseDocument(encode(fs.readFileSync(path.join(FIXTURES, "non-x509/id_ed25519.pub"), "utf8")), "id_ed25519.pub");
      assert.strictEqual(key.type, "keys");
    });
  }

  test("texto UTF-16 truncado o sin PEM sigue siendo un error, no una excepción", () => {
    const encoded = utf16le(load("self-signed.pem").toString("utf8"));
    for (const raw of [encoded.subarray(0, 2), encoded.subarray(0, 401), utf16le("notes"), utf16be("notes").subarray(0, 5)]) {
      assert.strictEqual(parseDocument(raw, "broken.pem").type, "error");
    }
  });
});

// ── Escenario: usuario abre PEM con CRLF (Windows line endings) ──────────────

suite("parseDocument — usuario abre PEM con CRLF", () => {
  test("PEM con CRLF se parsea sin error", () => {
    const doc = parseDocument(load("crlf.pem"), "crlf.pem");
    assert.notStrictEqual(doc.type, "error",
      `Falló con CRLF: ${doc.type === "error" ? doc.message : ""}`);
    assert.strictEqual(doc.type, "certificates");
  });

  test("PEM con CRLF devuelve el mismo fingerprint que LF", () => {
    const crlf = parseDocument(load("crlf.pem"), "crlf.pem");
    const lf   = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(crlf.type, "certificates");
    assert.strictEqual(lf.type, "certificates");
    assert.strictEqual(
      crlf.items[0].fingerprints.sha256,
      lf.items[0].fingerprints.sha256
    );
  });
});

// ── Escenario: usuario abre PEM con texto explicativo (RFC 7468 §2) ─────────

suite("parseDocument — usuario abre PEM con texto antes de BEGIN", () => {
  const selfSigned = (): string => load("self-signed.pem").toString("utf-8").trim();
  const chainCerts = (): string[] =>
    load("chain.pem").toString("utf-8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  const sha256 = (doc: ReturnType<typeof parseDocument>): string[] => {
    assert.strictEqual(doc.type, "certificates", doc.type === "error" ? `${doc.message}: ${doc.detail}` : doc.type);
    return doc.items.map(item => item.fingerprints.sha256);
  };

  test("salida de openssl x509 -text antes del bloque se ignora", () => {
    const text = [
      "Certificate:",
      "    Data:",
      "        Version: 3 (0x2)",
      "        Subject: CN = self-signed.example.com",
      selfSigned(),
    ].join("\n");
    const doc = parseDocument(Buffer.from(text), "explanatory.pem");
    assert.deepStrictEqual(sha256(doc), sha256(parseDocument(load("self-signed.pem"), "self-signed.pem")));
  });

  test("Bag Attributes de un export PKCS#12 se ignoran", () => {
    const text = [
      "Bag Attributes",
      "    localKeyID: 01 00 00 00",
      "    friendlyName: self-signed",
      "subject=CN = self-signed.example.com",
      "issuer=CN = self-signed.example.com",
      selfSigned(),
    ].join("\n");
    const doc = parseDocument(Buffer.from(text), "bag.crt");
    assert.strictEqual(sha256(doc).length, 1);
  });

  test("varios certificados con texto entre ellos se parsean todos", () => {
    const [leaf, ca] = chainCerts();
    const text = ["subject=CN = leaf", leaf, "", "subject=CN = Test CA", ca, "trailing note"].join("\n");
    const doc = parseDocument(Buffer.from(text), "chain-with-text.pem");
    assert.deepStrictEqual(sha256(doc), sha256(parseDocument(load("chain.pem"), "chain.pem")));
  });

  test("texto explicativo con CRLF se parsea", () => {
    const text = ["Certificate:", "    Subject: CN = self-signed.example.com", selfSigned()].join("\n").replace(/\n/g, "\r\n");
    const doc = parseDocument(Buffer.from(text), "explanatory-crlf.pem");
    assert.strictEqual(sha256(doc).length, 1);
  });
});

// ── Escenario: usuario arrastra un archivo equivocado ─────────────────────────

suite("parseDocument — usuario abre archivo incorrecto", () => {
  test("archivo de texto plano → type=error (no crash)", () => {
    const garbage = Buffer.from("this is not a certificate at all");
    const doc = parseDocument(garbage, "garbage.txt");
    assert.strictEqual(doc.type, "error");
  });

  test("mensaje de error menciona el nombre del archivo", () => {
    const garbage = Buffer.from("this is not a certificate at all");
    const doc = parseDocument(garbage, "my-cert.pem");
    assert.strictEqual(doc.type, "error");
    assert.ok(doc.message.includes("my-cert.pem"),
      `Expected filename in error message, got: "${doc.message}"`);
  });

  test("buffer vacío → type=error (no crash)", () => {
    const doc = parseDocument(new Uint8Array(0), "empty.pem");
    assert.strictEqual(doc.type, "error");
  });

  test("invalid PEM private key block → type=error", () => {
    const privateKey = Buffer.from(
      "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----"
    );
    const doc = parseDocument(privateKey, "key.pem");
    assert.strictEqual(doc.type, "error");
  });

  test("malformed DER and ASN.1 fixtures return controlled errors", () => {
    for (const fixture of ["truncated-sequence.der", "declared-length-too-long.der", "unexpected-top-level-tag.der"] as const) {
      const doc = parseDocument(load(fixture), fixture);
      assert.strictEqual(doc.type, "error", fixture);
      assert.ok(doc.message.includes(fixture), doc.message);
      assert.ok(doc.detail && doc.detail.length > 0, fixture);
    }
  });
});

suite("parseDocument — usuario abre llaves", () => {
  test("mixed PEM certificate and private key returns certificate and key bundle", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const doc = parseDocument(Buffer.concat([load("self-signed.pem"), Buffer.from("\n" + keyPem)]), "mixed.pem");
    assert.strictEqual(doc.type, "bundle");
    assert.strictEqual(doc.certificates[0].subject.commonName, "self-signed.example.com");
    assert.strictEqual(doc.keys[0].kind, "private");
    assert.ok(doc.keys[0].spkiFingerprints?.sha256);
  });

  test("mixed PEM preserves certificates when a key block is malformed", () => {
    const badKey = "-----BEGIN PRIVATE KEY-----\naGVsbG8=\n-----END PRIVATE KEY-----";
    const doc = parseDocument(Buffer.concat([load("self-signed.pem"), Buffer.from("\n" + badKey)]), "mixed.pem");
    assert.strictEqual(doc.type, "bundle");
    assert.strictEqual(doc.certificates[0].subject.commonName, "self-signed.example.com");
    assert.strictEqual(doc.keys[0].algorithm, "Unsupported private key");
    assert.ok(doc.keys[0].note);
  });

  test("mixed PEM bundle is detected even with .key extension", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const doc = parseDocument(Buffer.concat([load("self-signed.pem"), Buffer.from("\n" + keyPem)]), "mixed.key");
    assert.strictEqual(doc.type, "bundle");
    assert.strictEqual(doc.certificates[0].subject.commonName, "self-signed.example.com");
    assert.strictEqual(doc.keys[0].kind, "private");
  });

  test("JWK public key is rendered as a key document", () => {
    const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = publicKey.export({ format: "jwk" });
    const doc = parseDocument(Buffer.from(JSON.stringify(jwk)), "key.jwk");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].algorithm, "RSA");
    assert.strictEqual(doc.items[0].display, "RSA-2048");
    assert.strictEqual(doc.items[0].format, "JWK");
    assert.ok(doc.items[0].spkiFingerprints?.sha256);
  });

  test("ML-DSA public key is rendered when runtime supports it", function () {
    let publicKey: crypto.KeyObject;
    try {
      const generateKeyPairSync = crypto.generateKeyPairSync as (type: string) => crypto.KeyPairKeyObjectResult;
      publicKey = generateKeyPairSync("ml-dsa-65").publicKey;
    } catch {
      this.skip();
      return;
    }
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const doc = parseDocument(Buffer.from(pem), "mldsa.pub");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].algorithm, "ML-DSA-65");
  });

  test("encrypted private keys are detected without password prompts", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const encrypted = privateKey.export({
      type: "pkcs8",
      format: "pem",
      cipher: "aes-256-cbc",
      passphrase: "secret",
    });
    const doc = parseDocument(Buffer.from(encrypted), "encrypted.key");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].kind, "private");
    assert.strictEqual(doc.items[0].encrypted, true);
    assert.ok(doc.items[0].note?.includes("does not prompt"));
    assert.strictEqual(doc.items[0].publicKeyPem, undefined);
  });

  test("DER SPKI public key is rendered as a key document", () => {
    const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const der = publicKey.export({ type: "spki", format: "der" });
    const doc = parseDocument(der, "public.pub");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].kind, "public");
    assert.strictEqual(doc.items[0].algorithm, "RSA");
    assert.strictEqual(doc.items[0].display, "RSA-2048");
    assert.strictEqual(doc.items[0].format, "DER");
    assert.match(doc.items[0].spkiFingerprints?.sha256 ?? "", /^[A-F0-9:]+$/);
  });

  test("DER SPKI public key with .der extension falls back to key parsing", () => {
    const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const der = publicKey.export({ type: "spki", format: "der" });
    const doc = parseDocument(der, "public.der");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].kind, "public");
    assert.strictEqual(doc.items[0].format, "DER");
  });

  test("DER PKCS#8 private key is rendered as a key document", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const der = privateKey.export({ type: "pkcs8", format: "der" });
    const doc = parseDocument(der, "private.key");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].kind, "private");
    assert.strictEqual(doc.items[0].algorithm, "RSA");
    assert.strictEqual(doc.items[0].display, "RSA-2048");
    assert.strictEqual(doc.items[0].format, "DER");
  });

  test("DER PKCS#8 private key with .der extension falls back to key parsing", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const der = privateKey.export({ type: "pkcs8", format: "der" });
    const doc = parseDocument(der, "private.der");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].kind, "private");
    assert.strictEqual(doc.items[0].format, "DER");
  });

  test("DER encrypted PKCS#8 private key is detected without decryption", () => {
    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const der = privateKey.export({ type: "pkcs8", format: "der", cipher: "aes-256-cbc", passphrase: "secret" });
    const doc = parseDocument(der, "encrypted.key");
    assert.strictEqual(doc.type, "keys");
    assert.strictEqual(doc.items[0].encrypted, true);
    assert.strictEqual(doc.items[0].publicKeyPem, undefined);
  });
});

// ── Escenario: configuración warningDays afecta lo que ve el usuario ──────────

suite("parseDocument + getCertificateStatus — warningDays config", () => {
  function nearExpiryCert(): CertificateInfo {
    const doc = parseDocument(load("self-signed.pem"), "self-signed.pem");
    assert.strictEqual(doc.type, "certificates");
    const now = new Date();
    return {
      ...doc.items[0],
      validity: {
        notBefore: new Date(now.getTime() - 365 * 86400000),
        notAfter: new Date(now.getTime() + 10 * 86400000),
      },
    };
  }

  test("cert que vence en 10 días: con warningDays=30 → expiring-soon", () => {
    assert.strictEqual(getCertificateStatus(nearExpiryCert(), 30), "expiring-soon");
  });

  test("cert que vence en 10 días: con warningDays=5 → valid", () => {
    // Con threshold de 5 días, 10 días restantes es "valid"
    assert.strictEqual(getCertificateStatus(nearExpiryCert(), 5), "valid");
  });

  test("cambiar warningDays cambia el status que ve el usuario", () => {
    const cert = nearExpiryCert();
    // El mismo cert puede ser "valid" o "expiring-soon" según la config del usuario
    const withHighThreshold = getCertificateStatus(cert, 30);
    const withLowThreshold  = getCertificateStatus(cert, 5);
    assert.strictEqual(withHighThreshold, "expiring-soon");
    assert.strictEqual(withLowThreshold, "valid");
  });
});

// ── Escenario: CRL y CSR firmados con algoritmos post-cuánticos (OpenSSL 3.5) ──

suite("parseDocument — CRL/CSR con ML-DSA, SLH-DSA y Ed448", () => {
  const PQC = path.join(FIXTURES, "pqc");
  const cases: Array<[string, string]> = [
    ["mldsa44", "ML-DSA-44"],
    ["mldsa87", "ML-DSA-87"],
    ["slhdsa-sha2-128s", "SLH-DSA-SHA2-128s"],
    ["slhdsa-shake-256f", "SLH-DSA-SHAKE-256f"],
    ["ed448", "Ed448"],
  ];
  for (const [file, name] of cases) {
    test(`${file}.crl nombra la firma ${name}`, () => {
      const doc = parseDocument(fs.readFileSync(path.join(PQC, `${file}.crl`)), `${file}.crl`);
      assert.strictEqual(doc.type, "crl");
      if (doc.type !== "crl") return;
      assert.strictEqual(doc.signatureAlgorithm, name);
      assert.strictEqual(doc.issuer.includes(`${file} CA`), true, doc.issuer);
    });

    test(`${file}.csr nombra firma ${name}, clave y subject`, () => {
      const doc = parseDocument(fs.readFileSync(path.join(PQC, `${file}.csr`)), `${file}.csr`);
      assert.strictEqual(doc.type, "csr");
      if (doc.type !== "csr") return;
      const csr = doc.items[0];
      assert.strictEqual(csr.signatureAlgorithm, name);
      assert.strictEqual(csr.publicKeyAlgorithm.toUpperCase(), name.toUpperCase());
      assert.strictEqual(csr.subject.commonName, `${file}.example`);
    });
  }
});
