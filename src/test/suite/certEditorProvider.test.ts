import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { MAX_CRL_INPUT_BYTES } from "../../parsers/limits";
import { largeCrl } from "../crlFixtures";
import { writePrivateKeyFixtures } from "../nonX509KeyFixtures";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const uri = (f: string): vscode.Uri => vscode.Uri.file(path.join(FIXTURES, f));
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "certview-provider-"));
const tempUri = (f: string): vscode.Uri => vscode.Uri.file(path.join(tempRoot, f));
const exec = (cmd: string, ...args: unknown[]): Promise<unknown> =>
  Promise.resolve(vscode.commands.executeCommand(cmd, ...args));

suite("CertEditorProvider — registration", () => {
  test("extension activates successfully", async () => {
    const ext = vscode.extensions.getExtension("gmm.certview");
    assert.ok(ext, "Extension not found — check publisher.name in package.json");
    const started = performance.now();
    await ext!.activate();
    const elapsed = performance.now() - started;
    assert.ok(ext!.isActive);
    assert.ok(elapsed < 1_000, `Extension activation took ${elapsed.toFixed(1)} ms`);
  });

  test("certview.certEditor viewType is registered", async () => {
    await assert.doesNotReject(exec("vscode.openWith", uri("self-signed.pem"), "certview.certEditor"));
    await exec("workbench.action.closeAllEditors");
  });

  test("certview.keyEditor viewType is registered", async () => {
    fs.writeFileSync(path.join(tempRoot, "private.key"), [
      "-----BEGIN PRIVATE KEY-----",
      "MC4CAQAwBQYDK2VwBCIEICsrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysr",
      "-----END PRIVATE KEY-----",
      "",
    ].join("\n"));
    await assert.doesNotReject(exec("vscode.openWith", tempUri("private.key"), "certview.keyEditor"));
    await exec("workbench.action.closeAllEditors");
  });
});

suite("CertEditorProvider — command: certview.openCertificate", () => {
  test("command is registered", async () => {
    const cmds = await vscode.commands.getCommands(true);
    assert.ok(cmds.includes("certview.openCertificate"), "certview.openCertificate not found");
  });

  test("opens a PEM file without throwing", async () => {
    await assert.doesNotReject(exec("certview.openCertificate", uri("self-signed.pem")));
    await exec("workbench.action.closeAllEditors");
  });

  test("opens a DER file without throwing", async () => {
    await assert.doesNotReject(exec("certview.openCertificate", uri("self-signed.der")));
    await exec("workbench.action.closeAllEditors");
  });

  test("opens a PKCS7 file without throwing", async () => {
    await assert.doesNotReject(exec("certview.openCertificate", uri("bundle.p7b")));
    await exec("workbench.action.closeAllEditors");
  });

  test("opens a CRL file without throwing", async () => {
    await assert.doesNotReject(exec("certview.openCertificate", uri("test.crl")));
    await exec("workbench.action.closeAllEditors");
  });

  test("shows warning when called with no URI and no active editor", async () => {
    await exec("workbench.action.closeAllEditors");
    await assert.doesNotReject(exec("certview.openCertificate"));
  });
});

suite("CertEditorProvider — file format coverage", () => {
  const formats: Array<[string, string]> = [
    ["self-signed.pem", "PEM certificate"],
    ["chain.pem",       "PEM chain (2 certs)"],
    ["expired.pem",     "expired certificate"],
    ["ec-key.pem",      "EC key certificate"],
    ["self-signed.der", "DER certificate"],
    ["bundle.p7b",      "PKCS7 bundle"],
    ["test.crl",        "CRL file"],
  ];

  for (const [file, label] of formats) {
    test(`opens ${label} (${file}) without error`, async () => {
      await assert.doesNotReject(exec("certview.openCertificate", uri(file)));
      await new Promise(r => setTimeout(r, 200));
      await exec("workbench.action.closeAllEditors");
    });
  }
});

suite("CertView diagnostics", () => {
  test("expired certificate publishes a VS Code diagnostic", async () => {
    const target = uri("expired.pem");
    await assert.doesNotReject(exec("certview.openCertificate", target));
    await new Promise(r => setTimeout(r, 500));
    const diagnostics = vscode.languages.getDiagnostics(target);
    assert.ok(
      diagnostics.some(d => d.source === "CertView" && /expired/i.test(d.message)),
      `Expected CertView expired diagnostic, got: ${diagnostics.map(d => d.message).join(" | ")}`
    );
    await exec("workbench.action.closeAllEditors");
  });

  test("SSH, PGP, minisign and WireGuard keys opened as text publish no errors", async () => {
    const publicKeys = path.join(FIXTURES, "non-x509");
    const generated = writePrivateKeyFixtures(publicKeys);
    const files = [publicKeys, generated].flatMap(dir => fs.readdirSync(dir).map(file => path.join(dir, file)));
    assert.strictEqual(files.length, 13);
    for (const file of files) {
      const target = vscode.Uri.file(file);
      await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(target));
      await new Promise(r => setTimeout(r, 400));
      assert.deepStrictEqual(vscode.languages.getDiagnostics(target).map(d => d.message), [], file);
    }
    await exec("workbench.action.closeAllEditors");
  });

  test("DH, DSA and EC parameter files publish no errors as text or in the viewer", async () => {
    const dir = path.join(FIXTURES, "parameters");
    for (const file of fs.readdirSync(dir)) {
      const target = vscode.Uri.file(path.join(dir, file));
      await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(target));
      await new Promise(r => setTimeout(r, 400));
      assert.deepStrictEqual(vscode.languages.getDiagnostics(target).map(d => d.message), [], `${file} as text`);
      await exec("vscode.openWith", target, "certview.certEditor");
      await new Promise(r => setTimeout(r, 400));
      assert.deepStrictEqual(vscode.languages.getDiagnostics(target).map(d => d.message), [], `${file} in the viewer`);
    }
    await exec("workbench.action.closeAllEditors");
  });

  test("UTF-16 PEM and binary PKCS#7 saved as .cer open without a parse error", async () => {
    const pem = fs.readFileSync(path.join(FIXTURES, "chain.pem"), "utf8");
    fs.writeFileSync(path.join(tempRoot, "utf16.pem"), Buffer.from(`\uFEFF${pem}`, "utf16le"));
    fs.copyFileSync(path.join(FIXTURES, "bundle-der.p7b"), path.join(tempRoot, "bundle.cer"));
    for (const file of ["utf16.pem", "bundle.cer"]) {
      await exec("vscode.openWith", tempUri(file), "certview.certEditor");
      await new Promise(r => setTimeout(r, 1000));
      const messages = vscode.languages.getDiagnostics(tempUri(file)).map(d => d.message);
      assert.ok(!messages.some(m => /failed to parse|wrong tag|could not/i.test(m)), `${file}: ${messages.join(" | ")}`);
    }
    await exec("workbench.action.closeAllEditors");
  });

  test("a CRL larger than 5 MB opens without an error and one over the CRL limit is refused", async () => {
    fs.writeFileSync(path.join(tempRoot, "large.crl"), largeCrl(180_000));
    fs.writeFileSync(path.join(tempRoot, "too-large.crl"), Buffer.alloc(MAX_CRL_INPUT_BYTES + 1, 0x30));
    await exec("vscode.openWith", tempUri("large.crl"), "certview.certEditor");
    await exec("vscode.openWith", tempUri("too-large.crl"), "certview.certEditor");
    await new Promise(r => setTimeout(r, 3000));
    assert.deepStrictEqual(vscode.languages.getDiagnostics(tempUri("large.crl")).map(d => d.message), []);
    assert.ok(vscode.languages.getDiagnostics(tempUri("too-large.crl")).some(d => /limit is 20971520 bytes/.test(d.message)));
    await exec("workbench.action.closeAllEditors");
  });
});
