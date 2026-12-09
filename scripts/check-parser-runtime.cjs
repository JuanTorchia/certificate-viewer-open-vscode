// Run with Node 18 after compilation and before packaging cleans out/.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const forge = require("node-forge");
const { parseCertificateFile } = require("../out/parsers/certParser");
const { parseCsrDer, parseCsrFile } = require("../out/parsers/csrParser");
const { parseDocument } = require("../out/parsers/documentParser");
const { splitPemBlocks } = require("../out/parsers/pemParser");
const { parsePkcs12, Pkcs12PasswordError } = require("../out/parsers/pkcs12Parser");
const { parseJavaKeystore, KeystorePasswordError } = require("../out/parsers/javaKeystoreParser");
const { buildJavaKeystore } = require("../out/test/javaKeystoreFixtures");
const { generateSelfSigned } = require("../out/tools/selfSigned");

const fixtures = path.resolve(__dirname, "../out/test/fixtures/certs");
const certificate = fs.readFileSync(path.join(fixtures, "self-signed.pem"), "utf8");
assert.equal(parseCertificateFile(certificate).length, 1);

const pfx = fs.readFileSync(path.join(fixtures, "malformed/pkcs12/wrong-password.p12"));
assert.equal(parsePkcs12(pfx, "correct-password").length, 1);
assert.throws(() => parsePkcs12(pfx, "wrong-password"), Pkcs12PasswordError);

const jks = buildJavaKeystore("JCEKS", "changeit", [{ kind: "secret-key", alias: "aes" }, { kind: "trusted-certificate", alias: "ca", cert: certificate }]);
assert.equal(parseJavaKeystore(jks, "changeit").certificatePems.length, 1);
assert.throws(() => parseJavaKeystore(jks, "wrong"), KeystorePasswordError);

// Disposable self-signed EC certificate; its key exists only inside the in-memory PKCS#12.
const pkcs12Password = crypto.randomBytes(12).toString("hex");
const generated = generateSelfSigned({ commonName: "runtime-check", dnsNames: ["runtime-check.example.test"], validityDays: 1, keyType: "EC-P256", password: pkcs12Password });
assert.equal(parsePkcs12(generated.pkcs12, pkcs12Password)[0].subject.commonName, "runtime-check");

// Generate a disposable CSR in memory; never persist or print its private key.
const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const request = forge.pki.createCertificationRequest();
request.publicKey = forge.pki.publicKeyFromPem(keys.publicKey.export({ type: "spki", format: "pem" }).toString());
request.setSubject([{ name: "commonName", value: "runtime-check.example.com" }]);
request.sign(forge.pki.privateKeyFromPem(keys.privateKey.export({ type: "pkcs1", format: "pem" }).toString()), forge.md.sha256.create());
assert.equal(parseCsrFile(forge.pki.certificationRequestToPem(request))[0].subject.commonName, "runtime-check.example.com");
const requestBlock = splitPemBlocks(forge.pki.certificationRequestToPem(request))[0];
assert.equal(parseCsrDer(Buffer.from(requestBlock.base64, "base64")).subject.commonName, "runtime-check.example.com");

const crlBlock = splitPemBlocks(fs.readFileSync(path.join(fixtures, "test.crl"), "utf8"))[0];
assert.equal(parseDocument(Buffer.from(crlBlock.base64, "base64"), "runtime-check.crl").type, "crl");

assert.throws(() => parseCsrFile("-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE-----"), /does not match BEGIN/);
assert.throws(() => forge.pkcs12.generateKey("synthetic", forge.util.createBuffer("salt"), 3, 0, 32), /iteration count/);
console.log(`Parser compatibility checks passed on ${process.version}: certificate, CSR, PFX, JKS, self-signed generation and security rejection paths.`);
