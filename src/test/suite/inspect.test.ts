import * as assert from "assert";
import * as fs from "fs";
import * as net from "net";
import * as os from "os";
import * as path from "path";
import * as tls from "tls";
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

suite("CertView: embedded certificates", () => {
  teardown(() => vscode.commands.executeCommand("workbench.action.closeAllEditors"));

  async function secretDocument(): Promise<{ document: vscode.TextDocument }> {
    const { leaf, intermediate, root, leafKey } = keyFixtures();
    const content = `apiVersion: v1\nkind: Secret\ndata:\n  tls.crt: ${b64(leaf + intermediate)}\n  tls.key: ${b64(leafKey)}\n  ca.crt: ${b64(root)}\n`;
    const document = await vscode.workspace.openTextDocument({ language: "yaml", content });
    await vscode.window.showTextDocument(document);
    return { document };
  }

  test("Code lens on tls.crt and ca.crt, none on tls.key, and it opens the viewer", async () => {
    const { document } = await secretDocument();
    const lenses = (await vscode.commands.executeCommand<vscode.CodeLens[]>("vscode.executeCodeLensProvider", document.uri))
      .filter(lens => lens.command?.command === "certview.inspectCertificates");
    assert.deepStrictEqual(lenses.map(lens => lens.range.start.line), [3, 5]);
    assert.match(lenses[0].command!.title, /Inspect 2 certificates: keys\.example\.test/);
    assert.match(lenses[1].command!.title, /Inspect certificate: CertView Key Test Root CA/);
    await vscode.commands.executeCommand(lenses[0].command!.command, ...lenses[0].command!.arguments!);
    const pem = await inspectedPem();
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 2);
  });

  test("Hover shows subject, expiry and fingerprint; nothing on tls.key", async () => {
    const { document } = await secretDocument();
    const hovers = await vscode.commands.executeCommand<vscode.Hover[]>("vscode.executeHoverProvider", document.uri, new vscode.Position(3, 30));
    const text = hovers.flatMap(hover => hover.contents.map(content => (typeof content === "string" ? content : content.value))).join("\n");
    assert.match(text, /keys\.example\.test/);
    assert.match(text, /SHA-256/);
    assert.match(text, /command:certview\.inspectCertificates/);
    const onKey = await vscode.commands.executeCommand<vscode.Hover[]>("vscode.executeHoverProvider", document.uri, new vscode.Position(4, 30));
    assert.ok(!onKey.some(hover => hover.contents.some(content => (typeof content === "string" ? content : content.value).includes("SHA-256"))));
  });

  test("The inspect command ignores anything that is not a certificate", async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    const result = await vscode.commands.executeCommand("certview.inspectCertificates", [b64(keyFixtures().leafKey), 42], "x");
    assert.strictEqual(result, undefined);
  });
});

suite("CertView: Fetch Certificate Chain from Host", () => {
  let server: tls.Server;
  let port: number;

  suiteSetup(async () => {
    const { leaf, intermediate, leafKey } = keyFixtures();
    server = tls.createServer({ key: leafKey, cert: leaf + intermediate }, socket => socket.end());
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as net.AddressInfo).port;
  });

  suiteTeardown(() => server.close());
  teardown(() => vscode.commands.executeCommand("workbench.action.closeAllEditors"));

  test("Opens the served chain read-only and saves it as a PEM bundle", async () => {
    const uri = await vscode.commands.executeCommand<vscode.Uri>("certview.fetchChain", `127.0.0.1:${port}`, "keys.example.test");
    assert.ok(uri);
    assert.match(uri.path, /127\.0\.0\.1-\d+\.pem$/);
    const pem = await inspectedPem();
    assert.strictEqual((pem.match(/BEGIN CERTIFICATE/g) ?? []).length, 2);
    await assert.rejects(Promise.resolve(vscode.workspace.fs.writeFile(uri, Buffer.from("x"))));

    const target = vscode.Uri.file(path.join(fs.mkdtempSync(path.join(os.tmpdir(), "certview-fetch-")), "chain.pem"));
    const saved = await vscode.commands.executeCommand<vscode.Uri>("certview.saveAsPemBundle", uri, target);
    assert.strictEqual(saved?.fsPath, target.fsPath);
    assert.strictEqual(fs.readFileSync(target.fsPath, "utf8"), pem);
  });

  test("A refused connection opens nothing", async () => {
    const closed = net.createServer();
    await new Promise<void>(resolve => closed.listen(0, "127.0.0.1", resolve));
    const closedPort = (closed.address() as net.AddressInfo).port;
    await new Promise(resolve => closed.close(resolve));
    assert.strictEqual(await vscode.commands.executeCommand("certview.fetchChain", `127.0.0.1:${closedPort}`), undefined);
  });
});
