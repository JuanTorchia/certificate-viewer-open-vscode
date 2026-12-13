import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { keyFixtures } from "../bundleKeyFixtures";

const BUNDLES = path.resolve(__dirname, "../fixtures/certs/bundles");
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "certview-bundle-review-"));

function writeTemp(file: string, text: string): vscode.Uri {
  fs.writeFileSync(path.join(tempRoot, file), text);
  return vscode.Uri.file(path.join(tempRoot, file));
}

function copyToTemp(...files: string[]): vscode.Uri[] {
  return files.map(file => {
    fs.copyFileSync(path.join(BUNDLES, file), path.join(tempRoot, file));
    return vscode.Uri.file(path.join(tempRoot, file));
  });
}

async function waitForDiagnostics(uri: vscode.Uri, predicate: (d: vscode.Diagnostic[]) => boolean): Promise<vscode.Diagnostic[]> {
  for (let attempt = 0; attempt < 40; attempt++) {
    const diagnostics = vscode.languages.getDiagnostics(uri).filter(d => d.source === "CertView");
    if (predicate(diagnostics)) return diagnostics;
    await new Promise(r => setTimeout(r, 100));
  }
  return vscode.languages.getDiagnostics(uri);
}

suite("PEM bundle review — VS Code integration", function () {
  this.timeout(15000);

  suiteSetup(async () => {
    await vscode.extensions.getExtension("gmm.certview")!.activate();
  });

  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
  });

  // VS Code 1.85's Node 18 aborted the extension host reading X509Certificate.publicKey for these keys.
  test("reviews a bundle of keys BoringSSL cannot decode without failing", async () => {
    const file = path.join(tempRoot, "mixed-algorithms.pem");
    fs.copyFileSync(path.resolve(__dirname, "../fixtures/certs/interop/mixed-algorithms.pem"), file);
    const target = vscode.Uri.file(file);
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(target));
    const diagnostics = await waitForDiagnostics(target, d => d.length > 0);
    assert.ok(!diagnostics.some(d => /parse|could not be read/i.test(d.message)), diagnostics.map(d => d.message).join(" | "));
    assert.ok(vscode.extensions.getExtension("gmm.certview")!.isActive);
  });

  test("reports an out-of-order chain and the quick fix reorders it", async () => {
    const [target] = copyToTemp("unordered-chain.pem");
    const document = await vscode.workspace.openTextDocument(target);
    await vscode.window.showTextDocument(document);
    const diagnostics = await waitForDiagnostics(target, d => d.some(x => x.code === "chain-order"));
    const chainOrder = diagnostics.find(d => d.code === "chain-order");
    assert.ok(chainOrder, `Expected chain-order diagnostic, got: ${diagnostics.map(d => d.message).join(" | ")}`);
    assert.strictEqual(chainOrder.severity, vscode.DiagnosticSeverity.Warning);

    const actions = await vscode.commands.executeCommand<vscode.CodeAction[]>("vscode.executeCodeActionProvider", target, chainOrder.range);
    const reorder = actions.find(action => action.title.startsWith("Reorder certificate chain"));
    assert.ok(reorder?.edit, `Expected reorder quick fix, got: ${actions.map(a => a.title).join(" | ")}`);
    assert.ok(await vscode.workspace.applyEdit(reorder.edit));

    const ordered = fs.readFileSync(path.join(BUNDLES, "ordered-chain.pem"), "utf8");
    const bodies = (text: string): string[] => text.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? [];
    assert.deepStrictEqual(bodies(document.getText()), bodies(ordered));
    await document.save();
    await waitForDiagnostics(target, d => !d.some(x => x.code === "chain-order"));
    assert.ok(!vscode.languages.getDiagnostics(target).some(d => d.code === "chain-order"));
  });

  test("reports a certificate whose same-named .key does not match", async () => {
    const keys = keyFixtures();
    const certificate = writeTemp("pair-mismatch.crt", keys.leaf);
    writeTemp("pair-mismatch.key", keys.otherKey);
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(certificate));
    const diagnostics = await waitForDiagnostics(certificate, d => d.some(x => x.code === "key-mismatch"));
    const mismatch = diagnostics.find(d => d.code === "key-mismatch");
    assert.ok(mismatch, `Expected key-mismatch diagnostic, got: ${diagnostics.map(d => d.message).join(" | ")}`);
    assert.strictEqual(mismatch.severity, vscode.DiagnosticSeverity.Error);
    assert.match(mismatch.message, /key values mismatch/);
  });

  test("certview.bundleReview.enabled=false removes bundle review diagnostics", async () => {
    const keys = keyFixtures();
    const target = writeTemp("key-mismatch.pem", keys.leaf + keys.otherKey);
    await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(target));
    await waitForDiagnostics(target, d => d.some(x => x.code === "key-mismatch"));
    const config = vscode.workspace.getConfiguration("certview");
    try {
      await config.update("bundleReview.enabled", false, vscode.ConfigurationTarget.Global);
      const diagnostics = await waitForDiagnostics(target, d => !d.some(x => x.code === "key-mismatch"));
      assert.ok(!diagnostics.some(d => d.code === "key-mismatch"));
    } finally {
      await config.update("bundleReview.enabled", undefined, vscode.ConfigurationTarget.Global);
    }
  });

  test("opens the viewer for a bundle with review findings", async () => {
    const [target] = copyToTemp("missing-intermediate.pem");
    await assert.doesNotReject(Promise.resolve(vscode.commands.executeCommand("certview.openCertificate", target)));
    const diagnostics = await waitForDiagnostics(target, d => d.some(x => x.code === "missing-issuer"));
    assert.ok(diagnostics.some(d => d.code === "missing-issuer" && d.severity === vscode.DiagnosticSeverity.Information));
  });
});
