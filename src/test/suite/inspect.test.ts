import * as assert from "assert";
import * as vscode from "vscode";
import { keyFixtures } from "../bundleKeyFixtures";

const b64 = (text: string): string => Buffer.from(text).toString("base64");

async function inspectedPem(): Promise<string> {
  const tab = vscode.window.tabGroups.activeTabGroup.activeTab;
  assert.ok(tab?.input instanceof vscode.TabInputCustom && tab.input.viewType === "certview.certEditor", "opens in the CertView viewer");
  assert.strictEqual(tab.input.uri.scheme, "certview-inspect");
  return Buffer.from(await vscode.workspace.fs.readFile(tab.input.uri)).toString("utf8");
}

suite("CertView: Inspect Selection", () => {
  teardown(() => vscode.commands.executeCommand("workbench.action.closeAllEditors"));

  test("Opens the certificates of a selected Secret, never the key", async () => {
    const { leaf, intermediate, leafKey } = keyFixtures();
    const content = `data:\n  tls.crt: ${b64(leaf + intermediate)}\n  tls.key: ${b64(leafKey)}\n`;
    const document = await vscode.workspace.openTextDocument({ language: "yaml", content });
    const editor = await vscode.window.showTextDocument(document);
    editor.selection = new vscode.Selection(0, 0, document.lineCount, 0);
    const uri = await vscode.commands.executeCommand<vscode.Uri>("certview.inspectSelection");
    assert.ok(uri);
    const pem = await inspectedPem();
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 2);
    assert.ok(!pem.includes("PRIVATE KEY"));
    await assert.rejects(Promise.resolve(vscode.workspace.fs.writeFile(uri, Buffer.from("x"))));
  });

  test("Falls back to the clipboard when nothing is selected", async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    const { root } = keyFixtures();
    await vscode.env.clipboard.writeText(root.split("\n").filter(line => !line.startsWith("-----")).join("\n"));
    assert.ok(await vscode.commands.executeCommand<vscode.Uri>("certview.inspectSelection"));
    assert.strictEqual(((await inspectedPem()).match(/BEGIN CERTIFICATE/g) ?? []).length, 1);
  });

  test("Text without a certificate opens nothing", async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await vscode.env.clipboard.writeText(b64(keyFixtures().leafKey));
    assert.strictEqual(await vscode.commands.executeCommand("certview.inspectSelection"), undefined);
  });
});
