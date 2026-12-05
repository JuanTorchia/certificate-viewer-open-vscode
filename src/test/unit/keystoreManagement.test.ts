import * as assert from "assert";
import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { parseCsrFile } from "../../parsers/csrParser";
import { ManagedKeystore, writeKeystoreSafely } from "../../tools/keystoreManagement";
import { generateCsrWithKeystore } from "../../tools/selfSigned";
import { keyFixtures } from "../bundleKeyFixtures";

suite("Keystore management", () => {
  test("creates, edits and converts JKS and PKCS#12 with keytool interoperability", function (): void {
    this.timeout(30_000);
    const fixture = keyFixtures();
    const certificateBytes = (pem: string): Buffer => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
    const jks = ManagedKeystore.create("JKS");
    jks.importPrivateKey("server", fixture.leafKey, Buffer.from(fixture.leaf + fixture.intermediate), "entrypass");
    jks.importCertificate("root", certificateBytes(fixture.root));
    jks.rename("root", "trust");
    jks.changeEntryPassword("server", "entrypass", "newentry");

    const jksBytes = jks.bytes("storepass");
    const reopened = ManagedKeystore.open(jksBytes, "storepass");
    assert.match(reopened.exportPrivateKey("server", "newentry"), /BEGIN PRIVATE KEY/);
    assert.deepStrictEqual(reopened.entries().map(entry => entry.alias), ["server", "trust"]);

    const converted = reopened.convert("PKCS12", new Map([["server", "newentry"]]), "p12pass");
    const p12Bytes = converted.bytes("p12pass");
    const p12 = ManagedKeystore.open(p12Bytes, "p12pass");
    assert.ok(p12.entries().some(entry => entry.kind === "private-key"));
    assert.deepStrictEqual(p12.entries().map(entry => entry.alias), ["server", "trust"]);
    assert.strictEqual(new crypto.X509Certificate(p12.exportCertificate("server")).subject, "CN=keys.example.test");

    if (childProcess.spawnSync("keytool", ["-help"], { stdio: "ignore" }).status === 0) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-manager-"));
      try {
        const jksPath = path.join(dir, "managed.jks"); const p12Path = path.join(dir, "managed.p12");
        fs.writeFileSync(jksPath, jksBytes); fs.writeFileSync(p12Path, p12Bytes);
        assert.strictEqual(childProcess.spawnSync("keytool", ["-list", "-keystore", jksPath, "-storetype", "JKS", "-storepass", "storepass"]).status, 0);
        assert.strictEqual(childProcess.spawnSync("keytool", ["-list", "-keystore", p12Path, "-storetype", "PKCS12", "-storepass", "p12pass"]).status, 0);
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    }
  });

  test("generates a CSR and stores the same key in an importable PKCS#12", () => {
    const result = generateCsrWithKeystore({
      commonName: "csr.example.test", dnsNames: ["csr.example.test"], validityDays: 30,
      keyType: "RSA-2048", password: "changeit", friendlyName: "request",
    });
    const csr = parseCsrFile(result.csrPem)[0];
    assert.strictEqual(csr.subject.commonName, "csr.example.test");
    assert.deepStrictEqual(csr.subjectAltNames, ["DNS:csr.example.test"]);
    const store = ManagedKeystore.open(result.pkcs12, "changeit");
    assert.strictEqual(store.entries()[0].alias, "request");
  });

  test("refuses silent overwrite and creates unique backups", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-safe-write-"));
    try {
      const target = path.join(dir, "store.jks"); fs.writeFileSync(target, "old");
      await assert.rejects(writeKeystoreSafely(target, Buffer.from("new"), false), /Refusing to overwrite/);
      const first = await writeKeystoreSafely(target, Buffer.from("new"), true);
      const second = await writeKeystoreSafely(target, Buffer.from("newer"), true);
      assert.strictEqual(path.basename(first!), "store.jks.bak");
      assert.strictEqual(path.basename(second!), "store.jks.bak-2");
      assert.strictEqual(fs.readFileSync(first!, "utf8"), "old");
      assert.strictEqual(fs.readFileSync(target, "utf8"), "newer");
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
