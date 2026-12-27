import * as assert from "assert";
import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { extractPkcs12CertPems, Pkcs12PasswordError } from "../../parsers/pkcs12Parser";
import { ManagedKeystore } from "../../tools/keystoreManagement";
import { generateSelfSigned } from "../../tools/selfSigned";
import { keyFixtures } from "../bundleKeyFixtures";

const available = (command: string, arg: string): boolean => childProcess.spawnSync(command, [arg], { stdio: "ignore" }).status === 0;
const hasOpenssl = available("openssl", "version");
const hasKeytool = available("keytool", "-help");
const suffix = crypto.randomBytes(6).toString("hex");
const PASSWORDS: Array<[string, string]> = [["ñ", `contraseña-${suffix}`], ["€", `precio€-${suffix}`], ["emoji", `llave🔑-${suffix}`]];

suite("PKCS#12 passwords outside ASCII", function () {
  this.timeout(60_000);
  let directory: string;
  setup(() => { directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-p12-password-")); });
  teardown(() => fs.rmSync(directory, { recursive: true, force: true }));

  const file = (name: string): string => path.join(directory, name);
  const save = (name: string, data: string | Buffer): string => { fs.writeFileSync(file(name), data); return file(name); };
  const run = (command: string, args: string[]): string => {
    const result = childProcess.spawnSync(command, args, { encoding: "utf8" });
    assert.strictEqual(result.status, 0, `${command} ${args[0]}: ${result.stdout}${result.stderr}`);
    return result.stdout;
  };
  /** keytool decodes arguments with the locale, so the password goes through a UTF-8 file it reads with the default charset. */
  const keytool = (args: string[]): string => run("keytool", ["-J-Duser.language=en", "-J-Dfile.encoding=UTF-8", ...args]);

  const sameKey = (pem: string, expected: string): void => {
    const der = (key: string): Buffer => crypto.createPrivateKey(key).export({ type: "pkcs8", format: "der" }) as Buffer;
    assert.ok(der(pem).equals(der(expected)));
  };
  const assertOpens = (store: Buffer, password: string): void => {
    const { leaf, leafKey } = keyFixtures();
    assert.deepStrictEqual(extractPkcs12CertPems(store, password).map(pem => new crypto.X509Certificate(pem).fingerprint256), [new crypto.X509Certificate(leaf).fingerprint256]);
    const managed = ManagedKeystore.open(store, password);
    sameKey(managed.exportPrivateKey(managed.entries()[0].alias, password), leafKey);
    assert.throws(() => extractPkcs12CertPems(store, `${password}x`), Pkcs12PasswordError);
  };

  for (const [label, password] of PASSWORDS) {
    test(`${label}: opens a store that CertView generated`, () => {
      const generated = generateSelfSigned({ commonName: "localhost", dnsNames: ["localhost"], validityDays: 30, keyType: "EC-P256", password });
      const [pem] = extractPkcs12CertPems(generated.pkcs12, password);
      const managed = ManagedKeystore.open(generated.pkcs12, password);
      assert.strictEqual(new crypto.X509Certificate(pem).fingerprint256, new crypto.X509Certificate(generated.certificatePem).fingerprint256);
      assert.ok(new crypto.X509Certificate(pem).checkPrivateKey(crypto.createPrivateKey(managed.exportPrivateKey("localhost", password))));
    });

    for (const [scheme, args] of [
      ["AES-256 (PBES2)", ["-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC", "-macalg", "sha256"]],
      ["3DES (PKCS#12 PBE)", ["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"]],
    ] as Array<[string, string[]]>) {
      test(`${label}: opens an OpenSSL ${scheme} store`, function () {
        if (!hasOpenssl) this.skip();
        const { leaf, leafKey } = keyFixtures();
        run("openssl", ["pkcs12", "-export", "-inkey", save("key.pem", leafKey), "-in", save("cert.pem", leaf), "-name", "server", ...args,
          "-passout", `file:${save("password", password)}`, "-out", file("openssl.p12")]);
        assertOpens(fs.readFileSync(file("openssl.p12")), password);
      });
    }

    test(`${label}: opens a keytool store, and keytool and OpenSSL open one written by CertView`, function () {
      if (!hasOpenssl || !hasKeytool) this.skip();
      const { leaf, leafKey } = keyFixtures();
      const passwordFile = save("password", password);
      const store = ManagedKeystore.create("PKCS12");
      store.importPrivateKey("server", leafKey, Buffer.from(leaf), password);
      const written = save("certview.p12", store.bytes(password));

      sameKey(run("openssl", ["pkcs12", "-in", written, "-nocerts", "-nodes", "-passin", `file:${passwordFile}`]), leafKey);
      keytool(["-importkeystore", "-noprompt", "-srckeystore", written, "-srcstoretype", "PKCS12", "-srcstorepass:file", passwordFile,
        "-destkeystore", file("keytool.p12"), "-deststoretype", "PKCS12", "-deststorepass:file", passwordFile]);
      assertOpens(fs.readFileSync(file("keytool.p12")), password);
    });
  }
});
