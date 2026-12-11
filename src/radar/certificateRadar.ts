import * as vscode from "vscode";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { CertEditorProvider } from "../providers/certEditorProvider";
import { buildWorkspaceExcludeGlob, normalizeWorkspaceScanSettings, SUPPORTED_WORKSPACE_FILE_GLOB } from "../providers/workspaceScan";
import { RadarFinding } from "./radarRules";
import { describeRadarScan, RadarFileFindings, RadarScanResult, scanForRadar, summarizeRadar } from "./radarScanner";
import { checkChainRevocation } from "../revocation/revocationChecker";

export const RADAR_VIEW_ID = "certview.radar";
export const RADAR_MAX_FILES = 2_000;

const SEVERITY_ORDER: Record<RadarFinding["severity"], number> = { error: 0, warning: 1, info: 2 };

export class RadarItem extends vscode.TreeItem {
  constructor(readonly entry: RadarFileFindings, readonly finding: RadarFinding) {
    super(finding.message, vscode.TreeItemCollapsibleState.None);
    const uri = vscode.Uri.parse(entry.file.uri);
    const relativePath = vscode.workspace.asRelativePath(uri, true);
    this.description = finding.certificate ? `${finding.certificate} · ${relativePath}` : relativePath;
    this.tooltip = `${finding.severity.toUpperCase()} (${finding.kind}): ${finding.message}${finding.certificate ? `\n${finding.certificate}` : ""}\n${relativePath}`;
    this.iconPath = new vscode.ThemeIcon(
      finding.severity === "error" ? "error" : finding.severity === "warning" ? "warning" : "info",
      new vscode.ThemeColor(finding.severity === "error" ? "list.errorForeground" : finding.severity === "warning" ? "list.warningForeground" : "foreground")
    );
    this.resourceUri = uri;
    this.contextValue = `radar.${finding.kind}`;
    this.command = { command: "vscode.openWith", title: "Open", arguments: [uri, CertEditorProvider.viewTypeForUri(uri)] };
  }
}

/**
 * Certificate Radar: scans the workspace for expired and expiring certificates, weak keys,
 * self-signed end-entity certificates and chains out of order, and lists them in one view.
 */
export class CertificateRadar implements vscode.TreeDataProvider<RadarItem>, vscode.Disposable {
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;
  private result: RadarScanResult | undefined;
  private scanning: Promise<RadarScanResult> | undefined;
  private treeView: vscode.TreeView<RadarItem> | undefined;

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly parsedDocumentCache: ParsedDocumentCache,
    private readonly lintWorker: LintWorkerClient
  ) {}

  static register(context: vscode.ExtensionContext, parsedDocumentCache: ParsedDocumentCache, lintWorker: LintWorkerClient): CertificateRadar {
    const radar = new CertificateRadar(context, parsedDocumentCache, lintWorker);
    radar.treeView = vscode.window.createTreeView(RADAR_VIEW_ID, { treeDataProvider: radar });
    radar.treeView.message = "Not scanned yet. Use Rescan to scan the workspace.";
    context.subscriptions.push(
      radar,
      radar.treeView,
      vscode.commands.registerCommand("certview.radar.rescan", () => radar.scan()),
      vscode.commands.registerCommand("certview.radar.checkRevocation", () => radar.scan(true))
    );
    if (vscode.workspace.getConfiguration("certview.radar").get<boolean>("scanOnStartup", true) && vscode.workspace.workspaceFolders?.length) {
      void radar.scan().then(result => radar.notify(result));
    }
    return radar;
  }

  getTreeItem(element: RadarItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: RadarItem): RadarItem[] {
    if (element || !this.result) return [];
    return this.result.files
      .flatMap(entry => entry.findings.map(finding => new RadarItem(entry, finding)))
      .sort((a, b) => SEVERITY_ORDER[a.finding.severity] - SEVERITY_ORDER[b.finding.severity] || a.entry.file.fsPath.localeCompare(b.entry.file.fsPath));
  }

  scan(checkRevocation = false): Promise<RadarScanResult> {
    if (!this.scanning) {
      const scanning = Promise.resolve(vscode.window.withProgress(
        { location: { viewId: RADAR_VIEW_ID }, title: "CertView Radar: scanning certificates" },
        (_progress, token) => this.runScan(token, checkRevocation)
      ));
      this.scanning = scanning;
      const clear = (): void => { this.scanning = undefined; };
      scanning.then(clear, clear);
    }
    return this.scanning;
  }

  private async runScan(token: vscode.CancellationToken, checkRevocation: boolean): Promise<RadarScanResult> {
    const workspaceConfig = vscode.workspace.getConfiguration("certview.workspace");
    const settings = normalizeWorkspaceScanSettings({ excludeGlobs: workspaceConfig.get("excludeGlobs") });
    const uris = await vscode.workspace.findFiles(SUPPORTED_WORKSPACE_FILE_GLOB, buildWorkspaceExcludeGlob(settings.excludeGlobs), RADAR_MAX_FILES + 1, token);
    const limitReached = uris.length > RADAR_MAX_FILES;
    const result = await scanForRadar(uris.slice(0, RADAR_MAX_FILES).map(uri => ({ uri: uri.toString(), fsPath: uri.fsPath })), {
      stat: uri => vscode.workspace.fs.stat(vscode.Uri.parse(uri)),
      readFile: uri => vscode.workspace.fs.readFile(vscode.Uri.parse(uri)),
      parse: (uri, fsPath) => this.parsedDocumentCache.get(uri, fsPath),
      parseCertificates: (pems, fsPath) => this.lintWorker.parseCertificates(pems, fsPath),
      vault: this.context.secrets,
      warningDays: vscode.workspace.getConfiguration("certview").get<number>("warningDaysBeforeExpiry", 30),
      clientAuthNotice: vscode.workspace.getConfiguration("certview.radar").get<boolean>("clientAuthNotice", true),
      isCancelled: () => token.isCancellationRequested,
      checkRevocation: checkRevocation ? checkChainRevocation : undefined,
    });
    this.result = result;
    if (this.treeView) this.treeView.message = describeRadarScan(result, limitReached ? RADAR_MAX_FILES : undefined);
    this.changed.fire();
    return result;
  }

  private async notify(result: RadarScanResult): Promise<void> {
    const { expired, expiring } = summarizeRadar(result);
    if (expired === 0 && expiring === 0) return;
    const warningDays = vscode.workspace.getConfiguration("certview").get<number>("warningDaysBeforeExpiry", 30);
    const parts = [
      expired ? `${expired} expired certificate${expired === 1 ? "" : "s"}` : "",
      expiring ? `${expiring} expiring within ${warningDays} days` : "",
    ].filter(Boolean);
    const choice = await vscode.window.showWarningMessage(`CertView Radar: ${parts.join(", ")} in this workspace.`, "Show findings");
    if (choice === "Show findings") await vscode.commands.executeCommand(`${RADAR_VIEW_ID}.focus`);
  }

  dispose(): void {
    this.changed.dispose();
  }
}
