import * as assert from "assert";
import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { detectJavaKeystore, KeystorePasswordError, parseJavaKeystore, privateKeyEntry, recoverJksPrivateKey, trustedCertificateEntry, writeJks } from "../../parsers/javaKeystoreParser";
import { isKeystoreContent, isKeystoreFile, isKeystorePasswordError, openKeystore } from "../../parsers/keystoreDocument";
import { parseCertificateFile } from "../../parsers/certParser";
import { keyFixtures } from "../bundleKeyFixtures";
import { buildJavaKeystore } from "../javaKeystoreFixtures";

suite("javaKeystoreParser", () => {
  test("detects JKS and JCEKS by magic number only", () => {
    assert.strictEqual(detectJavaKeystore(buildJavaKeystore("JKS", "x", [])), "JKS");
    assert.strictEqual(detectJavaKeystore(buildJavaKeystore("JCEKS", "x", [])), "JCEKS");
    assert.strictEqual(detectJavaKeystore(Buffer.from([0x30, 0x82, 0x01, 0x00])), undefined);
    assert.strictEqual(detectJavaKeystore(Buffer.alloc(2)), undefined);
  });

  test("reads private key chains and trusted certificates from a JKS", () => {
    const { leaf, intermediate, root } = keyFixtures();
    const store = buildJavaKeystore("JKS", "changeit", [
      { kind: "private-key", alias: "server", chain: [leaf, intermediate] },
      { kind: "trusted-certificate", alias: "root-ca", cert: root },
    ]);
    const parsed = parseJavaKeystore(store, "changeit");
    assert.strictEqual(parsed.type, "JKS");
    assert.deepStrictEqual(parsed.entries.map(entry => [entry.alias, entry.kind, entry.certificateIndexes]), [
      ["server", "private-key", [0, 1]],
      ["root-ca", "trusted-certificate", [2]],
    ]);
    assert.deepStrictEqual(commonNames(parsed.certificatePems), [
      "keys.example.test",
      "CertView Key Test Intermediate CA",
      "CertView Key Test Root CA",
    ]);
  });

  test("skips JCEKS secret key entries and keeps reading the entries after them", () => {
    const { root } = keyFixtures();
    const store = buildJavaKeystore("JCEKS", "secret", [
      { kind: "secret-key", alias: "aes" },
      { kind: "trusted-certificate", alias: "root", cert: root },
    ]);
    const parsed = parseJavaKeystore(store, "secret");
    assert.deepStrictEqual(parsed.entries.map(entry => entry.kind), ["secret-key", "trusted-certificate"]);
    assert.strictEqual(parsed.certificatePems.length, 1);
  });

  test("reports a wrong password as KeystorePasswordError", () => {
    const store = buildJavaKeystore("JKS", "right", [{ kind: "trusted-certificate", alias: "a", cert: keyFixtures().root }]);
    assert.throws(() => parseJavaKeystore(store, "wrong"), (error: unknown) => error instanceof KeystorePasswordError);
  });

  test("rejects truncated and corrupted keystores with a parser error, not a password error", () => {
    const store = buildJavaKeystore("JKS", "pw", [{ kind: "trusted-certificate", alias: "a", cert: keyFixtures().root }]);
    for (const broken of [store.subarray(0, 20), store.subarray(0, store.length - 1), Buffer.concat([store.subarray(0, 40), Buffer.alloc(30)])]) {
      assert.throws(() => parseJavaKeystore(broken, "pw"), (error: unknown) => error instanceof Error && !(error instanceof KeystorePasswordError));
    }
    assert.throws(() => parseJavaKeystore(Buffer.from("not a keystore"), "pw"), /Not a JKS or JCEKS keystore/);
  });

  test("reads keystores written by the JDK keytool", function (): void {
    if (!hasKeytool()) this.skip();
    this.timeout(30_000);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-keytool-"));
    try {
      const jks = path.join(dir, "store.jks");
      keytool(["-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=keytool.example.test",
        "-ext", "SAN=dns:keytool.example.test", "-validity", "30", "-storetype", "JKS", "-keystore", jks, "-storepass", "changeit", "-keypass", "changeit"]);
      const parsedJks = parseJavaKeystore(fs.readFileSync(jks), "changeit");
      assert.strictEqual(parsedJks.type, "JKS");
      assert.strictEqual(commonNames(parsedJks.certificatePems)[0], "keytool.example.test");

      const jceks = path.join(dir, "store.jceks");
      keytool(["-genseckey", "-alias", "aes", "-keyalg", "AES", "-keysize", "128", "-storetype", "JCEKS", "-keystore", jceks, "-storepass", "changeit", "-keypass", "changeit"]);
      keytool(["-genkeypair", "-alias", "server", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=jceks.example.test",
        "-validity", "30", "-storetype", "JCEKS", "-keystore", jceks, "-storepass", "changeit", "-keypass", "changeit"]);
      const parsedJceks = parseJavaKeystore(fs.readFileSync(jceks), "changeit");
      assert.deepStrictEqual(parsedJceks.entries.map(entry => entry.kind).sort(), ["private-key", "secret-key"]);
      assert.strictEqual(commonNames(parsedJceks.certificatePems)[0], "jceks.example.test");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("writes JKS private-key and certificate entries that keytool can read", function (): void {
    if (!hasKeytool()) this.skip();
    this.timeout(30_000);
    const fixture = keyFixtures();
    const pkcs8 = crypto.createPrivateKey(fixture.leafKey).export({ type: "pkcs8", format: "der" });
    const der = (pem: string): Buffer => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
    const written = writeJks([
      privateKeyEntry("server", pkcs8, [der(fixture.leaf), der(fixture.intermediate)], "entrypass"),
      trustedCertificateEntry("root", der(fixture.root)),
    ], "storepass");
    const parsed = parseJavaKeystore(written, "storepass");
    assert.deepStrictEqual(parsed.entries.map(entry => [entry.alias, entry.kind]), [["server", "private-key"], ["root", "trusted-certificate"]]);
    assert.deepStrictEqual(recoverJksPrivateKey(parsed.entries[0].protectedKey!, "entrypass"), pkcs8);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-written-jks-"));
    try {
      const target = path.join(dir, "store.jks");
      fs.writeFileSync(target, written);
      keytool(["-list", "-storetype", "JKS", "-keystore", target, "-storepass", "storepass"]);
      const exported = childProcess.spawnSync("keytool", ["-exportcert", "-rfc", "-alias", "server", "-keystore", target, "-storepass", "storepass"], { encoding: "utf8" });
      assert.strictEqual(exported.status, 0, exported.stderr);
      assert.match(exported.stdout, /BEGIN CERTIFICATE/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

function commonNames(pems: string[]): Array<string | undefined> {
  return pems.flatMap(pem => parseCertificateFile(pem)).map(cert => cert.subject.commonName);
}

function hasKeytool(): boolean {
  return childProcess.spawnSync("keytool", ["-help"], { stdio: "ignore" }).status === 0;
}

function keytool(args: string[]): void {
  const result = childProcess.spawnSync("keytool", ["-noprompt", ...args], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`keytool failed: ${result.stderr}`);
}

suite("keystoreDocument", () => {
  test("routes Java keystores and PKCS#12 by content and lists entries", () => {
    const store = buildJavaKeystore("JCEKS", "pw", [{ kind: "trusted-certificate", alias: "root", cert: keyFixtures().root }]);
    const doc = openKeystore(store, "pw");
    assert.deepStrictEqual(doc.keystore, { type: "JCEKS", entries: [{ alias: "root", kind: "trusted-certificate", certificates: 1 }] });
    assert.deepStrictEqual(commonNames(doc.pems), ["CertView Key Test Root CA"]);
    assert.ok(isKeystoreFile("debug.keystore") && isKeystoreFile("a.JKS") && isKeystoreFile("b.pfx"));
    assert.ok(["/jdk/lib/security/cacerts", "client.truststore", "/home/user/.keystore", ".truststore"].every(isKeystoreFile));
    assert.ok(!["a.pem", "cacerts.md", "keystore", "my-cacerts"].some(isKeystoreFile));
  });

  test("opens a cacerts written by keytool without a password, and leaves a PEM truststore to the PEM parser", () => {
    const cacerts = fs.readFileSync(path.resolve(__dirname, "../fixtures/keystores/cacerts"));
    assert.ok(isKeystoreContent("cacerts", cacerts));
    const store = openKeystore(cacerts, "");
    assert.strictEqual(store.keystore.type, "PKCS#12");
    assert.strictEqual(store.pems.length, 2);
    assert.strictEqual(store.keystore.notice, undefined);
    assert.ok(!isKeystoreContent("kafka.truststore", Buffer.from(store.pems[0])));
  });

  test("opens stores without certificates and says so", () => {
    for (const store of [buildJavaKeystore("JKS", "pw", []), buildJavaKeystore("JCEKS", "pw", [{ kind: "secret-key", alias: "token" }])]) {
      const doc = openKeystore(store, "pw");
      assert.deepStrictEqual(doc.pems, []);
      assert.match(doc.keystore.notice ?? "", /holds no certificates/);
    }
  });

  test("treats JKS and PKCS#12 password failures alike", () => {
    const store = buildJavaKeystore("JKS", "pw", []);
    assert.throws(() => openKeystore(store, "nope"), (error: unknown) => isKeystorePasswordError(error));
  });
});
