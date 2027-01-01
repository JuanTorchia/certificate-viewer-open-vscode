/**
 * "Open behavior" tests — simulate exactly what a user does:
 * double-click a cert file and verify it opens in the certificate viewer,
 * NOT as plain text.
 *
 * These tests would have caught the priority:"option" bug automatically.
 */
import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { parseCertificateFile } from "../../parsers/certParser";
import { buildWebviewHtml } from "../../views/certWebview";
import { keyFixtures } from "../bundleKeyFixtures";
import { buildJavaKeystore } from "../javaKeystoreFixtures";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const EXAMPLES = path.resolve(__dirname, "../../../examples");
const uri = (f: string): vscode.Uri => vscode.Uri.file(path.join(FIXTURES, f));
const wait = (ms: number): Promise<void> => new Promise<void>(r => setTimeout(r, ms));
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "certview-open-behavior-"));
const tempUri = (f: string): vscode.Uri => vscode.Uri.file(path.join(tempRoot, f));

async function openAsUser(file: string): Promise<void> {
  await vscode.commands.executeCommand("vscode.open", uri(file));
  await wait(600);
}

function isOpenAsText(file: string): boolean {
  return vscode.window.visibleTextEditors.some(e =>
    e.document.uri.fsPath === uri(file).fsPath
  );
}

function isTempOpenAsText(file: string): boolean {
  return vscode.window.visibleTextEditors.some(e =>
    e.document.uri.fsPath === tempUri(file).fsPath
  );
}

async function openTempAsUser(file: string): Promise<void> {
  await vscode.commands.executeCommand("vscode.open", tempUri(file));
  await wait(600);
}

async function openTempWithCertViewCommand(file: string): Promise<void> {
  await vscode.commands.executeCommand("certview.openCertificate", tempUri(file));
  await wait(600);
}

function ensureTempOpenFixtures(): void {
  if (!fs.existsSync(path.join(tempRoot, "private.key"))) {
    fs.writeFileSync(path.join(tempRoot, "private.key"), [
      "-----BEGIN PRIVATE KEY-----",
      "MC4CAQAwBQYDK2VwBCIEICsrKysrKysrKysrKysrKysrKysrKysrKysrKysrKysr",
      "-----END PRIVATE KEY-----",
      "",
    ].join("\n"));
  }
  if (!fs.existsSync(path.join(tempRoot, "public.pub"))) {
    fs.writeFileSync(path.join(tempRoot, "public.pub"), [
      "-----BEGIN PUBLIC KEY-----",
      "MCowBQYDK2VwAyEAKysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKys=",
      "-----END PUBLIC KEY-----",
      "",
    ].join("\n"));
  }
  if (!fs.existsSync(path.join(tempRoot, "truststore.jks"))) {
    fs.writeFileSync(path.join(tempRoot, "truststore.jks"), buildJavaKeystore("JKS", "", [{ kind: "trusted-certificate", alias: "root", cert: keyFixtures().root }]));
  }
  if (!fs.existsSync(path.join(tempRoot, "certificate.txt"))) {
    fs.writeFileSync(path.join(tempRoot, "certificate.txt"), `Server certificate:\n${fs.readFileSync(path.join(FIXTURES, "self-signed.pem"), "utf8")}`);
  }
  if (!fs.existsSync(path.join(tempRoot, "key.jwk"))) {
    fs.writeFileSync(path.join(tempRoot, "key.jwk"), JSON.stringify({ kty: "RSA", n: "abc", e: "AQAB" }, null, 2));
  }
}

suite("Open behavior — user double-click simulation", () => {
  suiteSetup(() => {
    ensureTempOpenFixtures();
  });

  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await wait(200);
  });

  test(".pem opens as certificate viewer, NOT as text", async () => {
    await openAsUser("self-signed.pem");
    assert.ok(
      !isOpenAsText("self-signed.pem"),
      ".pem opened in a text editor — priority should be 'default', not 'option'"
    );
  });

  test(".der opens as certificate viewer, NOT as text", async () => {
    await openAsUser("self-signed.der");
    assert.ok(
      !isOpenAsText("self-signed.der"),
      ".der opened in a text editor — check customEditors selector"
    );
  });

  test(".p7b opens as certificate viewer, NOT as text", async () => {
    await openAsUser("bundle.p7b");
    assert.ok(
      !isOpenAsText("bundle.p7b"),
      ".p7b opened in a text editor — check customEditors selector includes p7b"
    );
  });

  test(".crl opens as certificate viewer, NOT as text", async () => {
    await openAsUser("test.crl");
    assert.ok(
      !isOpenAsText("test.crl"),
      ".crl opened in a text editor"
    );
  });

  test(".jks opens as certificate viewer, NOT as text", async () => {
    await openTempAsUser("truststore.jks");
    assert.ok(!isTempOpenAsText("truststore.jks"), ".jks opened in a text editor — check customEditors selector includes jks");
  });

  test(".key opens as text by default", async () => {
    await openTempAsUser("private.key");
    assert.ok(isTempOpenAsText("private.key"), ".key should stay text-first unless the user chooses CertView");
  });

  test(".pub opens as text by default", async () => {
    await openTempAsUser("public.pub");
    assert.ok(isTempOpenAsText("public.pub"), ".pub should stay text-first unless the user chooses CertView");
  });

  test(".jwk opens as text by default", async () => {
    await openTempAsUser("key.jwk");
    assert.ok(isTempOpenAsText("key.jwk"), ".jwk should stay JSON/text-first unless the user chooses CertView");
  });
});

suite("Open behavior — public examples", () => {
  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await wait(200);
  });

  test("certificate examples open in the CertView custom editor", async () => {
    for (const relativePath of ["certificates/expired.pem", "certificates/unordered-chain.pem"]) {
      const exampleUri = vscode.Uri.file(path.join(EXAMPLES, relativePath));
      await vscode.commands.executeCommand("vscode.open", exampleUri);
      await wait(600);
      const tab = vscode.window.tabGroups.activeTabGroup.activeTab;
      assert.ok(tab?.input instanceof vscode.TabInputCustom && tab.input.viewType === "certview.certEditor", relativePath);
      await vscode.commands.executeCommand("workbench.action.closeActiveEditor");
    }
  });

  test("manifest examples open as ordinary editable documents", async () => {
    for (const relativePath of ["cert-manager/certificate-with-findings.yaml", "remote-hosts/certview-hosts.yaml"]) {
      const document = await vscode.workspace.openTextDocument(vscode.Uri.file(path.join(EXAMPLES, relativePath)));
      await vscode.window.showTextDocument(document);
      assert.strictEqual(vscode.window.activeTextEditor?.document.uri.fsPath, document.uri.fsPath);
      await vscode.commands.executeCommand("workbench.action.closeActiveEditor");
    }
  });
});

suite("Open behavior — explicit CertView command for key files", () => {
  suiteSetup(() => {
    ensureTempOpenFixtures();
  });

  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await wait(200);
  });

  test(".key opens in CertView when requested explicitly", async () => {
    await openTempWithCertViewCommand("private.key");
    assert.ok(!isTempOpenAsText("private.key"), ".key should open in CertView through the CertView command");
  });

  test(".pub opens in CertView when requested explicitly", async () => {
    await openTempWithCertViewCommand("public.pub");
    assert.ok(!isTempOpenAsText("public.pub"), ".pub should open in CertView through the CertView command");
  });

  test(".jwk opens in CertView when requested explicitly", async () => {
    await openTempWithCertViewCommand("key.jwk");
    assert.ok(!isTempOpenAsText("key.jwk"), ".jwk should open in CertView through the CertView command");
  });
});

suite("Open behavior — opened by content", () => {
  suiteSetup(() => {
    ensureTempOpenFixtures();
  });

  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await wait(200);
  });

  test("a certificate saved as .txt offers Open in CertView above its BEGIN line", async () => {
    const document = await vscode.workspace.openTextDocument(tempUri("certificate.txt"));
    const lenses = await vscode.commands.executeCommand<vscode.CodeLens[]>("vscode.executeCodeLensProvider", document.uri);
    const lens = lenses.find(item => item.command?.command === "certview.openCertificate");
    assert.ok(lens, "missing Open in CertView code lens");
    assert.strictEqual(lens.range.start.line, 1);
  });

  test("private keys get no Open in CertView code lens", async () => {
    const document = await vscode.workspace.openTextDocument(tempUri("private.key"));
    const lenses = await vscode.commands.executeCommand<vscode.CodeLens[]>("vscode.executeCodeLensProvider", document.uri);
    assert.ok(!lenses.some(item => item.command?.command === "certview.openCertificate"));
  });

  test("the code lens command opens the .txt in the viewer", async () => {
    await openTempWithCertViewCommand("certificate.txt");
    assert.ok(!isTempOpenAsText("certificate.txt"), ".txt certificate should open in CertView");
    const tab = vscode.window.tabGroups.activeTabGroup.activeTab;
    assert.ok(tab?.input instanceof vscode.TabInputCustom && tab.input.viewType === "certview.certEditor");
  });
});

suite("Open behavior — webview payload is not an error", () => {
  teardown(async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await wait(200);
  });

  async function assertOpensAsCertView(file: string, label: string): Promise<void> {
    await openAsUser(file);
    const openedAsText = isOpenAsText(file);
    assert.ok(
      !openedAsText,
      `${label} (${file}) opened as plain text instead of the certificate viewer`
    );
  }

  test("PEM certificate renders as viewer (not code)", async () => {
    await assertOpensAsCertView("self-signed.pem", "PEM");
  });

  test("Expired certificate renders as viewer (not code)", async () => {
    await assertOpensAsCertView("expired.pem", "Expired PEM");
  });

  test("Chain PEM renders as viewer (not code)", async () => {
    await assertOpensAsCertView("chain.pem", "Chain PEM");
  });

  test("DER certificate renders as viewer (not code)", async () => {
    await assertOpensAsCertView("self-signed.der", "DER");
  });

  test("PKCS7 bundle renders as viewer (not code)", async () => {
    await assertOpensAsCertView("bundle.p7b", "PKCS7");
  });

  test("CRL renders as viewer (not code)", async () => {
    await assertOpensAsCertView("test.crl", "CRL");
  });
});

suite("Open behavior — webview HTML payload content", () => {
  const fixturesDir = FIXTURES;

  function parsePayload(html: string): Record<string, unknown> {
    const match = html.match(/data-payload="([^"]+)"/);
    assert.ok(match, "data-payload attribute not found in HTML");
    return JSON.parse(match[1].replace(/&quot;/g, '"').replace(/&amp;/g, "&"));
  }

  function fakeWebview(): vscode.Webview {
    return {
      options: {},
      asWebviewUri: (u: vscode.Uri) => u,
      cspSource: "",
    } as unknown as vscode.Webview;
  }

  test("self-signed.pem payload contains CN", () => {
    const pem = fs.readFileSync(path.join(fixturesDir, "self-signed.pem"), "utf-8");
    const doc = { type: "certificates" as const, items: parseCertificateFile(pem) };
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), doc, 30);
    const payload = parsePayload(html) as { type: string; certs: Array<{ subject: { commonName: string } }> };

    assert.strictEqual(payload.type, "certificates");
    assert.ok(Array.isArray(payload.certs));
    assert.ok(payload.certs.length >= 1);
    assert.strictEqual(payload.certs[0].subject.commonName, "self-signed.example.com");
  });

  test("expired.pem payload has status 'expired'", () => {
    const pem = fs.readFileSync(path.join(fixturesDir, "expired.pem"), "utf-8");
    const doc = { type: "certificates" as const, items: parseCertificateFile(pem) };
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), doc, 30);
    const payload = parsePayload(html) as { certs: Array<{ status: string }> };

    assert.strictEqual(payload.certs[0].status, "expired");
  });

  test("chain.pem payload contains 2 certs", () => {
    const pem = fs.readFileSync(path.join(fixturesDir, "chain.pem"), "utf-8");
    const doc = { type: "certificates" as const, items: parseCertificateFile(pem) };
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), doc, 30);
    const payload = parsePayload(html) as { certs: unknown[] };

    assert.strictEqual(payload.certs.length, 2);
  });

  test("corrupt file payload is type 'error', not a crash", () => {
    const doc = { type: "error" as const, message: "Failed to parse", detail: "bad bytes" };
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), doc, 30);
    const payload = parsePayload(html) as { type: string; message: string };

    assert.strictEqual(payload.type, "error");
    assert.ok(payload.message.length > 0);
  });

  test("footer links to the issue chooser and the repository as plain anchors", () => {
    const { repository } = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../../package.json"), "utf-8")) as { repository: { url: string } };
    const repositoryUrl = repository.url.replace(/\.git$/, "");
    const documents = [
      { type: "certificates" as const, items: parseCertificateFile(fs.readFileSync(path.join(fixturesDir, "self-signed.pem"), "utf-8")) },
      { type: "error" as const, message: "Failed to parse", detail: "bad bytes" },
    ];

    for (const doc of documents) {
      const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), doc, 30);
      const footer = /<div id="app"><\/div>\s*<footer class="project-links">(.*?)<\/footer>/s.exec(html)?.[1];
      assert.ok(footer, "the footer follows the certificate details");
      const links = [...footer.matchAll(/<a ([^>]*)>([^<]*)<\/a>/g)].map(([, attributes, label]) => ({ attributes, label }));
      assert.deepStrictEqual(links, [
        { attributes: `href="${repositoryUrl}/issues/new/choose"`, label: "Report a problem" },
        { attributes: `href="${repositoryUrl}"`, label: "Star on GitHub" },
      ]);
    }
  });

  test("footer keeps the CSP closed to remote resources and inline handlers", () => {
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), { type: "error", message: "Failed to parse" }, 30);
    const nonce = /script-src 'nonce-([^']+)'/.exec(html)?.[1];

    assert.ok(html.includes(`content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';"`));
    assert.doesNotMatch(html, /<(?:img|iframe|link|object|embed)\b|src="https?:|url\(|@import/i);
    assert.doesNotMatch(html, /<footer[^>]*>.*?(?:style=|\son\w+=|<script).*?<\/footer>/is);
  });

  test("footer uses theme colors and a visible keyboard focus", () => {
    const html = buildWebviewHtml(fakeWebview(), vscode.Uri.file("/"), { type: "error", message: "Failed to parse" }, 30);

    assert.match(html, /\.project-links a\{color:var\(--vscode-textLink-foreground/);
    assert.match(html, /\.project-links a:focus-visible\{outline:1px solid var\(--vscode-focusBorder/);
  });
});
