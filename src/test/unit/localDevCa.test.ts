import * as assert from "assert";
import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createLocalCa, issueLocalCertificate, localCaPaths, trustStoreCommand } from "../../tools/localDevCa";
import { parseIdentifiers } from "../../tools/subjectAltNames";

suite("Local development CA", function () {
  this.timeout(60_000);
  const caPassword = crypto.randomBytes(12).toString("hex");
  const outputPassword = crypto.randomBytes(12).toString("hex");
  let directory: string;

  setup(() => { directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-ca-")); });
  teardown(() => fs.rmSync(directory, { recursive: true, force: true }));

  test("stores an encrypted CA key and issues DNS, wildcard, IPv4 and IPv6 SANs", () => {
    const info = createLocalCa(directory, caPassword, "CertView Local Dev CA test@host", new Date("2026-12-06T12:00:00Z"));
    assert.strictEqual(info.name, "CertView Local Dev CA test@host");
    const paths = localCaPaths(directory);
    const encryptedKey = fs.readFileSync(paths.privateKey, "utf8");
    assert.match(encryptedKey, /BEGIN ENCRYPTED PRIVATE KEY/);
    assert.throws(() => crypto.createPrivateKey(encryptedKey));

    const issued = issueLocalCertificate(directory, caPassword, ["localhost", "api.example.test", "*.dev.example.test", "127.0.0.1", "::1"], 825, outputPassword, new Date("2026-12-06T12:00:00Z"));
    const leaf = new crypto.X509Certificate(issued.certificatePem);
    const ca = new crypto.X509Certificate(fs.readFileSync(paths.certificate));
    assert.ok(leaf.verify(ca.publicKey));
    assert.strictEqual(leaf.ca, false);
    assert.match(leaf.subjectAltName!, /DNS:localhost/);
    assert.match(leaf.subjectAltName!, /DNS:\*\.dev\.example\.test/);
    assert.match(leaf.subjectAltName!, /IP Address:127\.0\.0\.1/);
    assert.match(leaf.subjectAltName!, /IP Address:0:0:0:0:0:0:0:1|IP Address:::1/);
    assert.match(issued.privateKeyPem, /BEGIN PRIVATE KEY/);

    const leafPath = path.join(directory, "leaf.pem");
    const p12Path = path.join(directory, "leaf.p12");
    const jksPath = path.join(directory, "leaf.jks");
    fs.writeFileSync(leafPath, issued.certificatePem);
    fs.writeFileSync(p12Path, issued.pkcs12);
    fs.writeFileSync(jksPath, issued.jks);
    assertCommand("openssl", ["verify", "-CAfile", paths.certificate, leafPath]);
    assertCommand("keytool", ["-list", "-keystore", p12Path, "-storetype", "PKCS12", "-storepass", outputPassword]);
    assertCommand("keytool", ["-list", "-keystore", jksPath, "-storetype", "JKS", "-storepass", outputPassword]);
  });

  test("validates identifiers, validity, passwords and builds explicit trust commands", () => {
    assert.deepStrictEqual(parseIdentifiers("LOCALHOST, *.example.test 127.0.0.1;::1 localhost"), ["localhost", "*.example.test", "127.0.0.1", "::1"]);
    assert.throws(() => parseIdentifiers("bad_name"), /not a valid/);
    assert.throws(() => createLocalCa(directory, "short"), /8 characters/);
    createLocalCa(directory, caPassword, "CertView Local Dev CA test@host");
    assert.throws(() => issueLocalCertificate(directory, caPassword, ["localhost"], 826, outputPassword), /825/);
    const certificate = localCaPaths(directory).certificate;
    assert.match(trustStoreCommand("os", "install", certificate, "linux"), /update-ca-certificates/);
    assert.match(trustStoreCommand("os", "uninstall", certificate, "darwin"), /delete-certificate/);
    assert.match(trustStoreCommand("os", "install", certificate, "win32"), /certutil -addstore -user Root/);
    assert.match(trustStoreCommand("jdk", "install", certificate, "linux", "/opt/jdk"), /keytool.*-importcert.*certview-local-dev-ca/);
  });
});

function assertCommand(command: string, args: string[]): void {
  const result = childProcess.spawnSync(command, args, { encoding: "utf8", timeout: 30_000 });
  assert.strictEqual(result.status, 0, `${command} ${args.join(" ")}\n${result.stdout}\n${result.stderr}`);
}
