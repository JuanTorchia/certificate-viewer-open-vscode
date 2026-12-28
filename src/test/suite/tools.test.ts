import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { keyFixtures } from "../bundleKeyFixtures";
import { buildJavaKeystore } from "../javaKeystoreFixtures";

const der = (pem: string): Buffer => Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");

suite("CertView tools", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-tools-"));
  const file = (name: string): vscode.Uri => vscode.Uri.file(path.join(dir, name));

  suiteTeardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test("Convert to PEM writes a DER certificate next to it without overwriting", async () => {
    const { leaf } = keyFixtures();
    fs.writeFileSync(path.join(dir, "server.der"), der(leaf));
    fs.writeFileSync(path.join(dir, "server.pem"), "existing");
    const target = await vscode.commands.executeCommand<vscode.Uri>("certview.convertToPem", file("server.der"));
    assert.strictEqual(path.basename(target.fsPath), "server-2.pem");
    assert.strictEqual(fs.readFileSync(path.join(dir, "server.pem"), "utf8"), "existing");
    assert.match(fs.readFileSync(target.fsPath, "utf8"), /^-----BEGIN CERTIFICATE-----\n/);
  });

  test("Convert to PEM exports a keystore's certificates and no keys", async () => {
    const { leaf, intermediate, root } = keyFixtures();
    fs.writeFileSync(path.join(dir, "store.jks"), buildJavaKeystore("JKS", "", [
      { kind: "private-key", alias: "server", chain: [leaf, intermediate] },
      { kind: "trusted-certificate", alias: "root", cert: root },
    ]));
    const target = await vscode.commands.executeCommand<vscode.Uri>("certview.convertToPem", file("store.jks"));
    const pem = fs.readFileSync(target.fsPath, "utf8");
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 3);
    assert.ok(!pem.includes("PRIVATE KEY"));
  });

  test("Generate Self-Signed Certificate creates an owner-only .p12", async function () {
    if (process.platform === "win32") return this.skip();
    const window = vscode.window as unknown as Record<"showInputBox" | "showQuickPick", unknown>;
    const { showInputBox, showQuickPick } = window;
    const answers = ["localhost", "localhost", "30", "generated", "changeit", "changeit"];
    window.showInputBox = async () => answers.shift();
    window.showQuickPick = async (items: unknown[]) => items[2];
    try {
      const [p12] = await vscode.commands.executeCommand<vscode.Uri[]>("certview.generateSelfSigned", vscode.Uri.file(dir));
      assert.strictEqual(path.basename(p12.fsPath), "generated.p12");
      assert.strictEqual(fs.statSync(p12.fsPath).mode & 0o777, 0o600);
    } finally { Object.assign(window, { showInputBox, showQuickPick }); }
  });

  test("Compare Certificates opens a diff and returns the number of differing fields", async () => {
    const { leaf, root } = keyFixtures();
    fs.writeFileSync(path.join(dir, "a.pem"), leaf);
    fs.writeFileSync(path.join(dir, "b.pem"), root);
    const differing = await vscode.commands.executeCommand<number>("certview.compareCertificates", file("a.pem"), [file("a.pem"), file("b.pem")]);
    assert.ok(differing > 0);
    const tab = vscode.window.tabGroups.activeTabGroup.activeTab;
    assert.ok(tab?.input instanceof vscode.TabInputTextDiff, "diff editor");
    assert.match(tab.label, /a\.pem ↔ b\.pem \(\d+ fields differ\)/);
  });
});
