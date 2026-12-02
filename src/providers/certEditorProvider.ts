import * as path from "path";
import * as vscode from "vscode";
import { ParsedDocument } from "../models/parsedDocument";
import { extractPkcs12CertPems, Pkcs12PasswordError } from "../parsers/pkcs12Parser";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { buildWebviewHtml } from "../views/certWebview";
import { MAX_INPUT_BYTES } from "../parsers/limits";
import { CertDiagnosticsProvider } from "./certDiagnostics";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { SuccessfulViewListener } from "./ratingPromptController";
import { reviewPemBundle } from "../parsers/bundleReview";
import { reviewBundleFile } from "./bundleReview";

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

    const render = async (): Promise<ParsedDocument> => {
      let parsed: ParsedDocument;
      try {
        parsed = await this.parseFile(document.uri);
      } catch (error) {
        parsed = {
          type: "error",
          message: `Failed to parse ${path.basename(document.uri.fsPath)}`,
          detail: error instanceof Error ? error.message : String(error),
        };
      }
      const review = parsed.type === "error" ? undefined : await reviewBundleFile(document.uri);
      this.diagnosticsProvider?.setParsedDiagnostics(document.uri, parsed, review);
      webviewPanel.webview.html = buildWebviewHtml(
        webviewPanel.webview,
        this.context.extensionUri,
        parsed,
        warningDays,
        review
      );
      return parsed;
    };

    const parsed = await render();
    if (parsed.type !== "error") {
      this.onSuccessfulView?.();
    }

    webviewPanel.webview.onDidReceiveMessage(async (msg: { command: string; data?: string }) => {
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
    const ext = path.extname(uri.fsPath).toLowerCase();

    if (ext === ".p12" || ext === ".pfx") {
      const raw = await vscode.workspace.fs.readFile(uri);
      return this.parsePkcs12File(raw, uri.fsPath);
    }

    if (this.parsedDocumentCache) {
      return await this.parsedDocumentCache.get(uri.toString(), uri.fsPath);
    }

    return this.lintWorker.parse(await vscode.workspace.fs.readFile(uri), uri.fsPath);
  }

  private async parsePkcs12File(raw: Uint8Array, fsPath: string): Promise<ParsedDocument> {
    let pems: string[];
    try {
      pems = extractPkcs12CertPems(raw, "");
    } catch (e) {
      if (!(e instanceof Pkcs12PasswordError)) {
        return this.pkcs12ErrorDoc(fsPath, e);
      }

      const password = await vscode.window.showInputBox({
        prompt: `Password for ${path.basename(fsPath)}`,
        placeHolder: "Enter P12/PFX password",
        password: true,
        ignoreFocusOut: true,
      });

      if (password === undefined) {
        return { type: "error", message: "P12/PFX password required", detail: "No password was provided." };
      }

      try {
        pems = extractPkcs12CertPems(raw, password);
      } catch (passwordError) {
        if (passwordError instanceof Pkcs12PasswordError) {
          return { type: "error", message: "Invalid P12/PFX password", detail: "The password is incorrect or the file is corrupt." };
        }
        return this.pkcs12ErrorDoc(fsPath, passwordError);
      }
    }

    return this.lintWorker.parseCertificates(pems, fsPath);
  }

  private pkcs12ErrorDoc(fsPath: string, e: unknown): ParsedDocument {
    const message = e instanceof Error ? e.message : String(e);
    return {
      type: "error",
      message: `Failed to parse ${path.basename(fsPath)}`,
      detail: message,
    };
  }

}
