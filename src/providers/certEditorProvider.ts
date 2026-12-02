import * as path from "path";
import * as vscode from "vscode";
import { ParsedDocument } from "../models/parsedDocument";
import { isKeystoreFile, isKeystorePasswordError, openKeystore } from "../parsers/keystoreDocument";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { keystoreVaultKey, unlockKeystore } from "../utils/keystoreUnlock";
import { buildWebviewHtml } from "../views/certWebview";
import { MAX_INPUT_BYTES } from "../parsers/limits";
import { CertDiagnosticsProvider } from "./certDiagnostics";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { SuccessfulViewListener } from "./ratingPromptController";
import { reviewPemBundle } from "../parsers/bundleReview";
import { reviewBundleFile } from "./bundleReview";
import { buildAsn1Tree, derForAsn1View } from "../parsers/asn1Tree";

export class CertEditorProvider implements vscode.CustomReadonlyEditorProvider {
  public static readonly viewType = "certview.certEditor";
  public static readonly keyViewType = "certview.keyEditor";

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly lintWorker: LintWorkerClient,
    private readonly diagnosticsProvider?: CertDiagnosticsProvider,
    private readonly parsedDocumentCache?: ParsedDocumentCache,
    private readonly onSuccessfulView?: SuccessfulViewListener
  ) {}

  public static register(
    context: vscode.ExtensionContext,
    lintWorker: LintWorkerClient,
    diagnosticsProvider?: CertDiagnosticsProvider,
    parsedDocumentCache?: ParsedDocumentCache,
    onSuccessfulView?: SuccessfulViewListener
  ): vscode.Disposable {
    const options = {
      supportsMultipleEditorsPerDocument: false,
    };
    return vscode.Disposable.from(
      vscode.window.registerCustomEditorProvider(
        CertEditorProvider.viewType,
        new CertEditorProvider(context, lintWorker, diagnosticsProvider, parsedDocumentCache, onSuccessfulView),
        options
      ),
      vscode.window.registerCustomEditorProvider(
        CertEditorProvider.keyViewType,
        new CertEditorProvider(context, lintWorker, diagnosticsProvider, parsedDocumentCache, onSuccessfulView),
        options
      )
    );
  }

  public static viewTypeForUri(uri: vscode.Uri): string {
    const ext = path.extname(uri.fsPath).toLowerCase();
    return [".key", ".pub", ".jwk"].includes(ext)
      ? CertEditorProvider.keyViewType
      : CertEditorProvider.viewType;
  }

  async openCustomDocument(
    uri: vscode.Uri,
    _openContext: vscode.CustomDocumentOpenContext,
    _token: vscode.CancellationToken
  ): Promise<vscode.CustomDocument> {
    return { uri, dispose: (): void => {} };
  }

  async resolveCustomEditor(
    document: vscode.CustomDocument,
    webviewPanel: vscode.WebviewPanel,
    _token: vscode.CancellationToken
  ): Promise<void> {
    webviewPanel.webview.options = {
      enableScripts: true,
      localResourceRoots: [vscode.Uri.joinPath(this.context.extensionUri, "media")],
    };

    const config = vscode.workspace.getConfiguration("certview");
    const warningDays: number = config.get("warningDaysBeforeExpiry", 30);

    let parsed: ParsedDocument;
    let review: Awaited<ReturnType<typeof reviewBundleFile>> | undefined;
    const show = (): void => {
      webviewPanel.webview.html = buildWebviewHtml(webviewPanel.webview, this.context.extensionUri, parsed, warningDays, review);
    };
    const render = async (): Promise<ParsedDocument> => {
      try {
        parsed = await this.parseFile(document.uri);
      } catch (error) {
        parsed = {
          type: "error",
          message: `Failed to parse ${path.basename(document.uri.fsPath)}`,
          detail: error instanceof Error ? error.message : String(error),
        };
      }
      review = parsed.type === "error" ? undefined : await reviewBundleFile(document.uri);
      this.diagnosticsProvider?.setParsedDiagnostics(document.uri, parsed, review);
      show();
      return parsed;
    };

    if ((await render()).type !== "error") {
      this.onSuccessfulView?.();
    }

    webviewPanel.webview.onDidReceiveMessage(async (msg: { command: string; data?: string; kind?: string; index?: number }) => {
      switch (msg.command) {
        case "copyText":
          if (msg.data) {
            await vscode.env.clipboard.writeText(msg.data);
            vscode.window.showInformationMessage("Copied to clipboard.");
          }
          break;
        case "openRaw":
          await vscode.commands.executeCommand("vscode.openWith", document.uri, "default");
          break;
        case "reorderChain":
          if (await this.reorderChain(document.uri)) await render();
          break;
        case "forgetPassword":
          await this.context.secrets.delete(keystoreVaultKey(document.uri.toString()));
          if (parsed.type === "certificates" && parsed.keystore) {
            parsed.keystore.passwordRemembered = false;
            show();
          }
          vscode.window.showInformationMessage(`CertView: Forgot the saved password for ${path.basename(document.uri.fsPath)}.`);
          break;
        case "asn1":
          await webviewPanel.webview.postMessage({ command: "asn1", kind: msg.kind, index: msg.index, ...asn1View(parsed, msg.kind, msg.index) });
          break;
      }
    });
  }

  private async reorderChain(uri: vscode.Uri): Promise<boolean> {
    const textDocument = await vscode.workspace.openTextDocument(uri);
    const text = textDocument.getText();
    const reorderedText = reviewPemBundle(text).reorderedText;
    if (!reorderedText) return false;
    const edit = new vscode.WorkspaceEdit();
    edit.replace(uri, new vscode.Range(textDocument.positionAt(0), textDocument.positionAt(text.length)), reorderedText);
    if (!await vscode.workspace.applyEdit(edit)) return false;
    return textDocument.save();
  }

  private async parseFile(uri: vscode.Uri): Promise<ParsedDocument> {
    const stat = await vscode.workspace.fs.stat(uri);
    if (stat.size > MAX_INPUT_BYTES) {
      return {
        type: "error",
        message: `Refusing to parse ${path.basename(uri.fsPath)}`,
        detail: `File is ${stat.size} bytes; CertView limit is ${MAX_INPUT_BYTES} bytes to protect the VS Code extension host from unbounded parsing.`,
      };
    }
    if (isKeystoreFile(uri.fsPath)) {
      return this.parseKeystoreFile(uri, await vscode.workspace.fs.readFile(uri));
    }

    if (this.parsedDocumentCache) {
      return await this.parsedDocumentCache.get(uri.toString(), uri.fsPath);
    }

    return this.lintWorker.parse(await vscode.workspace.fs.readFile(uri), uri.fsPath);
  }

  private async parseKeystoreFile(uri: vscode.Uri, raw: Uint8Array): Promise<ParsedDocument> {
    const name = path.basename(uri.fsPath);
    const vaultKey = keystoreVaultKey(uri.toString());
    try {
      const unlocked = await unlockKeystore({
        open: password => openKeystore(raw, password),
        isPasswordError: isKeystorePasswordError,
        vault: this.context.secrets,
        vaultKey,
        prompt: () => vscode.window.showInputBox({
          prompt: `Password for ${name}`,
          placeHolder: "Enter keystore password",
          password: true,
          ignoreFocusOut: true,
        }),
      });
      if (!unlocked) {
        return { type: "error", message: "Keystore password required", detail: "No password was provided." };
      }
      if (unlocked.source === "prompt" && unlocked.password !== "") this.offerToRememberPassword(name, vaultKey, unlocked.password);
      // Only public certificates go to the lint worker; the password and key entries stay here.
      const parsed = await this.lintWorker.parseCertificates(unlocked.value.pems, uri.fsPath);
      if (parsed.type !== "certificates") return parsed;
      return { ...parsed, keystore: { ...unlocked.value.keystore, passwordRemembered: unlocked.source === "stored" } };
    } catch (e) {
      if (isKeystorePasswordError(e)) {
        return { type: "error", message: "Invalid keystore password", detail: "The password is incorrect or the file is corrupt." };
      }
      return this.keystoreErrorDoc(uri.fsPath, e);
    }
  }

  private offerToRememberPassword(name: string, vaultKey: string, password: string): void {
    void vscode.window
      .showInformationMessage(`Remember the password for ${name} in VS Code's secret storage?`, "Remember", "Not now")
      .then(choice => choice === "Remember" ? this.context.secrets.store(vaultKey, password) : undefined);
  }

  private keystoreErrorDoc(fsPath: string, e: unknown): ParsedDocument {
    const message = e instanceof Error ? e.message : String(e);
    return {
      type: "error",
      message: `Failed to parse ${path.basename(fsPath)}`,
      detail: message,
    };
  }

}

function asn1View(doc: ParsedDocument | undefined, kind: unknown, index: unknown): Record<string, unknown> {
  const der = doc && typeof kind === "string" && typeof index === "number" ? derForAsn1View(doc, kind, index) : undefined;
  if (!der) return { error: "No DER data for this item." };
  try {
    return { ...buildAsn1Tree(der) };
  } catch (error) {
    return { error: `Could not decode the ASN.1 structure: ${error instanceof Error ? error.message : String(error)}` };
  }
}
