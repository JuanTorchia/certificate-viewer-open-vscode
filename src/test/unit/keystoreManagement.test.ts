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

const certificateDer = (pem: string): Buffer => new crypto.X509Certificate(pem).raw;

interface KeytoolEntry { alias: string; type: string; chain: number }

/** What the JDK sees in a store: the exit code alone does not show dropped entries or shortened chains. */
function keytoolEntries(store: string, type: "JKS" | "PKCS12", password: string): KeytoolEntry[] {
  const output = keytool("-list", "-v", "-keystore", store, "-storetype", type, "-storepass", password);
  return output.split(/^Alias name: /m).slice(1).map(block => ({
    alias: block.split(/\r?\n/, 1)[0],
    type: /^Entry type: (\S+)/m.exec(block)![1],
    chain: Number(/^Certificate chain length: (\d+)/m.exec(block)?.[1] ?? 1),
  })).sort((a, b) => a.alias.localeCompare(b.alias));
}

function keytool(...args: string[]): string {
  const result = childProcess.spawnSync("keytool", ["-J-Duser.language=en", ...args], { encoding: "utf8" });
  assert.strictEqual(result.status, 0, `keytool ${args[0]}: ${result.stdout}${result.stderr}`);
  return result.stdout;
}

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
        assert.deepStrictEqual(keytoolEntries(jksPath, "JKS", "storepass"), [{ alias: "server", type: "PrivateKeyEntry", chain: 2 }, { alias: "trust", type: "trustedCertEntry", chain: 1 }]);
        // The JDK completes a PKCS#12 chain with any issuer in the store, so it also counts the trusted root.
        assert.deepStrictEqual(keytoolEntries(p12Path, "PKCS12", "p12pass"), [{ alias: "server", type: "PrivateKeyEntry", chain: 3 }, { alias: "trust", type: "trustedCertEntry", chain: 1 }]);
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    }
  });

  suite("rewrites that keytool can read", function () {
    this.timeout(60_000);
    let dir: string;
    const file = (name: string): string => path.join(dir, name);
    const save = (name: string, data: Uint8Array | string): string => { fs.writeFileSync(file(name), data); return file(name); };
    const open = (name: string): ManagedKeystore => ManagedKeystore.open(fs.readFileSync(file(name)), "changeit");

    suiteSetup(function () {
      if (childProcess.spawnSync("keytool", ["-help"], { stdio: "ignore" }).status !== 0) {
        assert.ok(!process.env.CI, "CI must provide keytool for the interoperability tests");
        this.skip();
      }
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-rewrite-"));
      const { root, intermediate, leaf, leafKey } = keyFixtures();
      for (const [alias, pem] of [["ca-one", root], ["ca-two", intermediate]]) {
        keytool("-importcert", "-noprompt", "-alias", alias, "-file", save(`${alias}.pem`, pem), "-keystore", file("trust.p12"), "-storetype", "PKCS12", "-storepass", "changeit");
      }
      // A JKS written by CertView is only the vehicle: keytool itself writes the PKCS#12 under test.
      const source = ManagedKeystore.create("JKS");
      source.importPrivateKey("server", leafKey, Buffer.from(leaf + intermediate + root), "changeit");
      source.importPrivateKey("second", leafKey, Buffer.from(leaf + intermediate + root), "changeit");
      keytool("-importkeystore", "-noprompt", "-srckeystore", save("source.jks", source.bytes("changeit")), "-srcstoretype", "JKS", "-srcstorepass", "changeit",
        "-destkeystore", file("two-keys.p12"), "-deststoretype", "PKCS12", "-deststorepass", "changeit");
      source.delete("second");
      keytool("-importkeystore", "-noprompt", "-srckeystore", save("source.jks", source.bytes("changeit")), "-srcstoretype", "JKS", "-srcstorepass", "changeit",
        "-destkeystore", file("server.p12"), "-deststoretype", "PKCS12", "-deststorepass", "changeit");
      keytool("-importcert", "-noprompt", "-alias", "extra-ca", "-file", file("ca-one.pem"), "-keystore", file("server.p12"), "-storetype", "PKCS12", "-storepass", "changeit");
    });
    suiteTeardown(() => { if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

    const trusted = (alias: string): KeytoolEntry => ({ alias, type: "trustedCertEntry", chain: 1 });
    const key = (alias: string, chain: number): KeytoolEntry => ({ alias, type: "PrivateKeyEntry", chain });

    test("a PKCS#12 truststore keeps its entries when rewritten, renamed or extended", () => {
      const store = open("trust.p12");
      assert.deepStrictEqual(keytoolEntries(save("same.p12", store.bytes("changeit")), "PKCS12", "changeit"), [trusted("ca-one"), trusted("ca-two")]);
      store.rename("ca-two", "renamed");
      store.importCertificate("added", certificateDer(keyFixtures().leaf));
      assert.deepStrictEqual(keytoolEntries(save("edited.p12", store.bytes("changeit")), "PKCS12", "changeit"), [trusted("added"), trusted("ca-one"), trusted("renamed")]);
    });

    test("a truststore converts between PKCS#12 and JKS in both directions", () => {
      const jks = open("trust.p12").convert("JKS", new Map(), "changeit");
      assert.deepStrictEqual(keytoolEntries(save("trust.jks", jks.bytes("changeit")), "JKS", "changeit"), [trusted("ca-one"), trusted("ca-two")]);
      const back = open("trust.jks").convert("PKCS12", new Map(), "changeit");
      assert.deepStrictEqual(keytoolEntries(save("back.p12", back.bytes("changeit")), "PKCS12", "changeit"), [trusted("ca-one"), trusted("ca-two")]);
    });

    test("a keytool PKCS#12 keeps the whole certificate chain", () => {
      const store = open("server.p12");
      assert.deepStrictEqual(store.entries().map(entry => [entry.alias, entry.kind, entry.certificateDers.length]), [["server", "private-key", 3], ["extra-ca", "trusted-certificate", 1]]);
      const expected = [trusted("extra-ca"), key("server", 3)];
      assert.deepStrictEqual(keytoolEntries(save("server-copy.p12", store.bytes("changeit")), "PKCS12", "changeit"), expected);
      const jks = store.convert("JKS", new Map(), "changeit");
      assert.deepStrictEqual(keytoolEntries(save("server.jks", jks.bytes("changeit")), "JKS", "changeit"), expected);
    });

    test("entries that share a chain each keep it", () => {
      const jks = open("two-keys.p12").convert("JKS", new Map(), "changeit");
      assert.deepStrictEqual(keytoolEntries(save("two-keys.jks", jks.bytes("changeit")), "JKS", "changeit"), [key("second", 3), key("server", 3)]);
    });

    test("an alias with uppercase letters can be used by keytool in a JKS", () => {
      const store = ManagedKeystore.create("PKCS12");
      store.importCertificate("My Server", certificateDer(keyFixtures().root));
      const target = save("alias.jks", store.convert("JKS", new Map(), "changeit").bytes("changeit"));
      assert.match(keytool("-exportcert", "-rfc", "-alias", "My Server", "-keystore", target, "-storetype", "JKS", "-storepass", "changeit"), /BEGIN CERTIFICATE/);
    });
  });

  test("aliases that differ only in case are rejected, but an alias can change case", () => {
    const { root, intermediate } = keyFixtures();
    for (const type of ["JKS", "PKCS12"] as const) {
      const store = ManagedKeystore.create(type);
      store.importCertificate("Root", certificateDer(root));
      assert.throws(() => store.importCertificate("root", certificateDer(intermediate)), /already exists/);
      store.rename("Root", "ROOT");
      assert.deepStrictEqual(store.entries().map(entry => entry.alias), ["ROOT"]);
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

  suite("file permissions", () => {
    let dir: string;
    let umask: number;
    const mode = (file: string): string => (fs.statSync(file).mode & 0o777).toString(8);
    const existing = (name: string, permissions: number): string => {
      const file = path.join(dir, name); fs.writeFileSync(file, "old"); fs.chmodSync(file, permissions); return file;
    };

    setup(function () {
      if (process.platform === "win32") this.skip();
      umask = process.umask(0o022);
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-permissions-"));
    });
    teardown(() => {
      if (process.platform === "win32") return;
      process.umask(umask); fs.rmSync(dir, { recursive: true, force: true });
    });

    for (const permissions of [0o600, 0o640, 0o664]) {
      test(`a rewrite and its backup keep mode ${permissions.toString(8)}`, async () => {
        const target = existing("store.p12", permissions);
        const backup = await writeKeystoreSafely(target, Buffer.from("new"), true);
        assert.strictEqual(fs.readFileSync(target, "utf8"), "new");
        assert.deepStrictEqual([mode(target), mode(backup!)], [permissions.toString(8), permissions.toString(8)]);
      });
    }

    test("a rewrite keeps the group that the mode refers to", async function () {
      const group = process.getgroups!().find(id => id !== process.getegid!());
      if (group === undefined) return this.skip();
      const target = existing("store.p12", 0o640); fs.chownSync(target, -1, group);
      await writeKeystoreSafely(target, Buffer.from("new"), true);
      assert.deepStrictEqual([fs.statSync(target).gid, mode(target)], [group, "640"]);
    });

    test("new files are owner-only unless the caller says they are public", async () => {
      const key = path.join(dir, "server.key"); const certificate = path.join(dir, "server.pem");
      await writeKeystoreSafely(key, Buffer.from("key"), false);
      await writeKeystoreSafely(certificate, Buffer.from("certificate"), false, 0o666);
      assert.deepStrictEqual([mode(key), mode(certificate)], ["600", "644"]);
    });

    test("a symbolic link stays a link and the file it points to is updated", async () => {
      fs.mkdirSync(path.join(dir, "real"));
      const real = existing("real/store.p12", 0o600); const link = path.join(dir, "store.p12");
      fs.symlinkSync(path.join("real", "store.p12"), link);
      const backup = await writeKeystoreSafely(link, Buffer.from("new"), true);
      assert.strictEqual(fs.readlinkSync(link), path.join("real", "store.p12"));
      assert.deepStrictEqual([fs.readFileSync(real, "utf8"), mode(real)], ["new", "600"]);
      assert.strictEqual(backup, `${link}.bak`);
      assert.deepStrictEqual([fs.readFileSync(backup!, "utf8"), mode(backup!)], ["old", "600"]);
      assert.deepStrictEqual(fs.readdirSync(path.join(dir, "real")), ["store.p12"]);
    });
  });
});
