import * as path from "path";
import * as vscode from "vscode";
import { ParsedDocument } from "../models/parsedDocument";
import { CertificateInfo } from "../models/certificate";
import { checkChainRevocation, RevocationResult } from "../revocation/revocationChecker";
import { isKeystoreContent, isKeystoreFile } from "../parsers/keystoreDocument";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { keystoreVaultKey } from "../utils/keystoreUnlock";
import { openKeystoreFile } from "./keystoreOpener";
import { buildWebviewHtml } from "../views/certWebview";
import { maxInputBytesFor } from "../parsers/limits";
import { CertDiagnosticsProvider } from "./certDiagnostics";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { SuccessfulViewListener } from "./ratingPromptController";
import { reviewPemBundle } from "../parsers/bundleReview";
import { reviewBundleFile } from "./bundleReview";
import { buildAsn1Tree, derForAsn1View } from "../parsers/asn1Tree";
import { INSPECT_SCHEME, inspectedCertificates, saveInspectedAsPem } from "./inspectedDocuments";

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
    let revocation: RevocationResult[] | undefined;
    const connection = inspectedCertificates.connection(document.uri);
    const show = (): void => {
      webviewPanel.webview.html = buildWebviewHtml(webviewPanel.webview, this.context.extensionUri, parsed, warningDays, review, connection, revocation);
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
      // Inspected documents are read-only, so there is nothing to reorder in place.
      if (review && document.uri.scheme === INSPECT_SCHEME) review = { findings: review.findings };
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
        case "saveBundle":
          if (document.uri.scheme === INSPECT_SCHEME) await saveInspectedAsPem(document.uri);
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
        case "checkRevocation": {
          const certificates = certificatesOf(parsed);
          if (!certificates.length) break;
          revocation = await vscode.window.withProgress(
            { location: vscode.ProgressLocation.Notification, title: "CertView: checking revocation status", cancellable: false },
            () => checkChainRevocation(certificates)
          );
          show();
          break;
        }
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
    const maximum = maxInputBytesFor(uri.fsPath);
    if (stat.size > maximum) {
      return {
        type: "error",
        message: `Refusing to parse ${path.basename(uri.fsPath)}`,
        detail: `File is ${stat.size} bytes; CertView limit is ${maximum} bytes to protect the VS Code extension host from unbounded parsing.`,
      };
    }
    if (isKeystoreFile(uri.fsPath)) {
      const raw = await vscode.workspace.fs.readFile(uri);
      if (isKeystoreContent(uri.fsPath, raw)) return openKeystoreFile(this.context, this.lintWorker, uri, raw);
    }

    if (this.parsedDocumentCache) {
      return await this.parsedDocumentCache.get(uri.toString(), uri.fsPath);
    }

    return this.lintWorker.parse(await vscode.workspace.fs.readFile(uri), uri.fsPath);
  }
}

function certificatesOf(document: ParsedDocument): CertificateInfo[] {
  if (document.type === "certificates") return document.items;
  if (document.type === "bundle") return document.certificates;
  return [];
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
