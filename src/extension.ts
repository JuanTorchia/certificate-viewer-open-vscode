import * as vscode from "vscode";
import { CertEditorProvider } from "./providers/certEditorProvider";
import { CertTreeProvider } from "./providers/certTreeProvider";
import { CertDiagnosticsProvider } from "./providers/certDiagnostics";
import { ParsedDocumentCache, ParsedDocumentStat } from "./parsers/parsedDocumentCache";
import { LintWorkerClient } from "./parsers/lintWorkerClient";
import { createRatingPrompt, registerProjectLinksCommand } from "./providers/ratingPromptController";
import { registerChainReorderCodeActions } from "./providers/bundleReview";
import { OpenByContentCodeLensProvider } from "./providers/openByContent";
import { CertificateRadar } from "./radar/certificateRadar";
import { registerToolCommands } from "./tools/toolCommands";
import { registerInspectCommands } from "./providers/inspectCertificates";
import { EmbeddedCertificatesProvider } from "./providers/embeddedCertificates";
import { registerKeystoreCommands } from "./tools/keystoreCommands";
import { registerLocalDevCaCommands } from "./tools/localDevCaCommands";
import { CertManagerProvider } from "./providers/certManager";
import { RemoteHostsController } from "./radar/remoteHosts";

export function activate(context: vscode.ExtensionContext): void {
  const lintWorker = new LintWorkerClient(vscode.Uri.joinPath(context.extensionUri, "out", "workers", "lintWorker.js").fsPath);
  context.subscriptions.push(lintWorker);

  const parsedDocumentCache = new ParsedDocumentCache({
    stat: async (uriString: string): Promise<ParsedDocumentStat> => {
      const stat = await vscode.workspace.fs.stat(vscode.Uri.parse(uriString));
      return { size: stat.size, mtime: stat.mtime };
    },
    readFile: async (uriString: string): Promise<Uint8Array> => vscode.workspace.fs.readFile(vscode.Uri.parse(uriString)),
    parse: (raw: Uint8Array, filename: string): ReturnType<LintWorkerClient["parse"]> => lintWorker.parse(raw, filename),
  });
  context.subscriptions.push({ dispose: () => parsedDocumentCache.clear() });

  const diagnosticsProvider = new CertDiagnosticsProvider(lintWorker, parsedDocumentCache);
  context.subscriptions.push(diagnosticsProvider, registerChainReorderCodeActions(), OpenByContentCodeLensProvider.register());

  // Register the custom editor for certificate files
  context.subscriptions.push(CertEditorProvider.register(context, lintWorker, diagnosticsProvider, parsedDocumentCache, createRatingPrompt(context)));

  // Register the sidebar tree view
  const treeProvider = new CertTreeProvider(lintWorker, parsedDocumentCache);
  const treeView = vscode.window.createTreeView("certview.certExplorer", {
    treeDataProvider: treeProvider,
    showCollapseAll: true,
  });
  context.subscriptions.push(treeView, treeProvider);

  CertificateRadar.register(context, parsedDocumentCache, lintWorker);
  RemoteHostsController.register(context, vscode);
  registerToolCommands(context, parsedDocumentCache, lintWorker);
  registerKeystoreCommands(context);
  registerLocalDevCaCommands(context);
  context.subscriptions.push(registerInspectCommands(), registerProjectLinksCommand(), EmbeddedCertificatesProvider.register(), CertManagerProvider.register());

  // Command: Refresh tree
  context.subscriptions.push(
    vscode.commands.registerCommand("certview.refreshTree", () => {
      treeProvider.refresh();
    })
  );

  // Command: Open certificate with custom editor
  context.subscriptions.push(
    vscode.commands.registerCommand("certview.openCertificate", (uri?: vscode.Uri) => {
      const target = uri ?? vscode.window.activeTextEditor?.document.uri;
      if (!target) {
        vscode.window.showWarningMessage("CertView: No certificate file selected.");
        return;
      }
      return vscode.commands.executeCommand("vscode.openWith", target, CertEditorProvider.viewTypeForUri(target));
    })
  );
}

export function deactivate(): void {
  // Nothing to clean up — subscriptions handle disposal
}
