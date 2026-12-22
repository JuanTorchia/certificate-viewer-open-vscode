import * as vscode from "vscode";
import * as path from "path";
import { CertificateInfo, getCertificateStatus, getExpiryDescription } from "../models/certificate";
import { getCertDisplayName } from "../utils/formatters";
import { KeyInfo } from "../parsers/keyParser";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { maxInputBytesFor } from "../parsers/limits";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { isKeystoreFile } from "../parsers/keystoreDocument";
import { CertEditorProvider } from "./certEditorProvider";
import { buildWorkspaceExcludeGlob, limitWorkspaceScanResults, normalizeWorkspaceScanSettings, shouldRefreshWorkspaceUri, SUPPORTED_WORKSPACE_FILE_GLOB } from "./workspaceScan";

type TreeItemType = "file" | "cert" | "key" | "field";

export class CertTreeItem extends vscode.TreeItem {
  constructor(
    public readonly label: string,
    public readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly itemType: TreeItemType,
    public readonly resourceUri?: vscode.Uri,
    public readonly certInfo?: CertificateInfo,
    public readonly keyInfo?: KeyInfo,
    public readonly command?: vscode.Command
  ) {
    super(label, collapsibleState);
    this.contextValue = itemType;
  }
}

/**
 * Provides the "Certificates" tree view in the Explorer sidebar.
 * Shows supported certificate and key files in the workspace with parsed details.
 */
export class CertTreeProvider implements vscode.TreeDataProvider<CertTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<CertTreeItem | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private fileWatcher: vscode.FileSystemWatcher | undefined;
  private readonly configWatcher: vscode.Disposable;

  constructor(private readonly lintWorker: LintWorkerClient, private readonly parsedDocumentCache?: ParsedDocumentCache) {
    this.registerFileWatcher();
    this.configWatcher = vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration("certview.workspace")) {
        this.registerFileWatcher();
        this.refresh();
      } else if (event.affectsConfiguration("certview.warningDaysBeforeExpiry")) {
        this.refresh();
      }
    });
  }

  private registerFileWatcher(): void {
    this.fileWatcher?.dispose();
    this.fileWatcher = undefined;

    const scanSettings = this.getWorkspaceScanSettings();
    if (!scanSettings.autoRefresh) return;

    this.fileWatcher = vscode.workspace.createFileSystemWatcher(SUPPORTED_WORKSPACE_FILE_GLOB);
    this.fileWatcher.onDidCreate(uri => this.refreshUri(uri));
    this.fileWatcher.onDidDelete(uri => this.refreshUri(uri));
    this.fileWatcher.onDidChange(uri => this.refreshUri(uri));
  }

  refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  private refreshUri(uri: vscode.Uri): void {
    const scanSettings = this.getWorkspaceScanSettings();
    if (!shouldRefreshWorkspaceUri(vscode.workspace.asRelativePath(uri, false), scanSettings.excludeGlobs)) return;
    this.parsedDocumentCache?.invalidate(uri.toString());
    this.refresh();
  }

  dispose(): void {
    this.fileWatcher?.dispose();
    this.configWatcher.dispose();
    this._onDidChangeTreeData.dispose();
  }

  getTreeItem(element: CertTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: CertTreeItem): Promise<CertTreeItem[]> {
    if (!element) {
      return this.getCertFiles();
    }

    if (element.itemType === "file" && element.resourceUri) {
      return this.getCertsFromFile(element.resourceUri);
    }

    if (element.itemType === "cert" && element.certInfo) {
      return this.getCertFields(element.certInfo);
    }

    if (element.itemType === "key" && element.keyInfo) {
      return this.getKeyFields(element.keyInfo);
    }

    return [];
  }

  private async getCertFiles(): Promise<CertTreeItem[]> {
    const scanSettings = this.getWorkspaceScanSettings();
    const foundUris = await vscode.workspace.findFiles(
      SUPPORTED_WORKSPACE_FILE_GLOB,
      buildWorkspaceExcludeGlob(scanSettings.excludeGlobs),
      scanSettings.maxFiles + 1
    );
    const { files: uris, limitReached } = limitWorkspaceScanResults(foundUris, scanSettings.maxFiles);

    const items = uris
      .sort((a, b) => a.fsPath.localeCompare(b.fsPath))
      .map(uri => {
        const item = new CertTreeItem(
          path.basename(uri.fsPath),
          vscode.TreeItemCollapsibleState.Collapsed,
          "file",
          uri,
          undefined,
          undefined,
          {
            command: "vscode.openWith",
            title: "Open Certificate",
            arguments: [uri, CertEditorProvider.viewTypeForUri(uri)],
          }
        );
        item.tooltip = uri.fsPath;
        item.iconPath = new vscode.ThemeIcon("file");
        return item;
      });

    if (limitReached) {
      const item = new CertTreeItem(
        `Workspace scan limited to ${scanSettings.maxFiles} files`,
        vscode.TreeItemCollapsibleState.None,
        "field"
      );
      item.iconPath = new vscode.ThemeIcon("warning");
      item.tooltip = "Adjust certview.workspace.maxFiles or certview.workspace.excludeGlobs to control the Certificates explorer scan.";
      items.push(item);
    }

    return items;
  }

  private getWorkspaceScanSettings(): ReturnType<typeof normalizeWorkspaceScanSettings> {
    const workspaceConfig = vscode.workspace.getConfiguration("certview.workspace");
    return normalizeWorkspaceScanSettings({
      maxFiles: workspaceConfig.get("maxFiles"),
      excludeGlobs: workspaceConfig.get("excludeGlobs"),
      autoRefresh: workspaceConfig.get("autoRefresh"),
    });
  }

  private async getCertsFromFile(uri: vscode.Uri): Promise<CertTreeItem[]> {
    try {
      if (isKeystoreFile(uri.fsPath)) {
        const item = new CertTreeItem("Keystore - open file to inspect", vscode.TreeItemCollapsibleState.None, "field");
        item.iconPath = new vscode.ThemeIcon("key");
        item.tooltip = "Keystores may require a password prompt, so CertView parses them in the editor view.";
        return [item];
      }

      const stat = await vscode.workspace.fs.stat(uri);
      const maximum = maxInputBytesFor(uri.fsPath);
      if (stat.size > maximum) {
        const item = new CertTreeItem("File too large to parse", vscode.TreeItemCollapsibleState.None, "field");
        item.iconPath = new vscode.ThemeIcon("warning");
        item.tooltip = `CertView limit is ${maximum} bytes.`;
        return [item];
      }
      const parsed = this.parsedDocumentCache
        ? await this.parsedDocumentCache.get(uri.toString(), uri.fsPath)
        : await this.lintWorker.parse(await vscode.workspace.fs.readFile(uri), uri.fsPath);

      if (parsed.type === "crl") {
        const item = new CertTreeItem("Revocation List", vscode.TreeItemCollapsibleState.None, "field");
        item.iconPath = new vscode.ThemeIcon("info");
        return [item];
      }

      if (parsed.type === "csr") {
        const item = new CertTreeItem("Certificate Signing Request", vscode.TreeItemCollapsibleState.None, "field");
        item.iconPath = new vscode.ThemeIcon("info");
        return [item];
      }

      if (parsed.type === "keys") {
        return this.keyItems(parsed.items);
      }

      if (parsed.type === "parameters") {
        return parsed.items.map(({ display }) => {
          const item = new CertTreeItem(display, vscode.TreeItemCollapsibleState.None, "field");
          item.iconPath = new vscode.ThemeIcon("info");
          return item;
        });
      }

      if (parsed.type === "bundle") {
        return [
          ...parsed.certificates.map((cert, idx) => this.certItem(cert, parsed.certificates.length, idx)),
          ...this.keyItems(parsed.keys),
        ];
      }

      if (parsed.type === "error") {
        throw new Error(parsed.detail ?? parsed.message);
      }

      return parsed.items.map((cert, idx) => this.certItem(cert, parsed.items.length, idx));
    } catch {
      const errItem = new CertTreeItem(
        "Failed to parse file",
        vscode.TreeItemCollapsibleState.None,
        "field"
      );
      errItem.iconPath = new vscode.ThemeIcon("error");
      return [errItem];
    }
  }

  private keyItems(keys: KeyInfo[]): CertTreeItem[] {
    return keys.map((key, idx) => {
          const item = new CertTreeItem(
            keys.length > 1 ? `[${idx + 1}] ${key.algorithm} ${key.kind} key` : `${key.algorithm} ${key.kind} key`,
            vscode.TreeItemCollapsibleState.Collapsed,
            "key",
            undefined,
            undefined,
            key
          );
          item.description = key.format;
          item.iconPath = new vscode.ThemeIcon(key.kind === "private" ? "key" : "symbol-key");
          item.tooltip = `${key.algorithm} ${key.kind} key (${key.format})`;
          return item;
        });
  }

  private certItem(cert: CertificateInfo, total: number, idx: number): CertTreeItem {
    const displayName = getCertDisplayName(cert.subject, cert.serialNumber);
    const warningDays = vscode.workspace.getConfiguration("certview").get<number>("warningDaysBeforeExpiry", 30);
    const status = getCertificateStatus(cert, warningDays);
    const item = new CertTreeItem(
      total > 1 ? `[${idx + 1}] ${displayName}` : displayName,
      vscode.TreeItemCollapsibleState.Collapsed,
      "cert",
      undefined,
      cert,
      undefined
    );
    item.description = getExpiryDescription(cert, warningDays);
    item.iconPath = this.getStatusIcon(status);
    item.tooltip = this.buildCertTooltip(cert);
    return item;
  }

  private getCertFields(cert: CertificateInfo): CertTreeItem[] {
    const fields: Array<[string, string]> = [
      ["Subject", cert.subject.commonName ?? "-"],
      ["Issuer", cert.issuer.commonName ?? "-"],
      ["Valid From", cert.validity.notBefore.toLocaleDateString()],
      ["Valid To", cert.validity.notAfter.toLocaleDateString()],
      ["Serial", cert.serialNumber.slice(0, 20) + "..."],
      ["SHA-256", cert.fingerprints.sha256.slice(0, 24) + "..."],
      ["Curve", cert.publicKeyCurve ?? "-"],
      ["Public Exponent", cert.publicKeyExponent ?? "-"],
    ];

    return fields.map(([key, value]) => {
      const item = new CertTreeItem(
        `${key}: ${value}`,
        vscode.TreeItemCollapsibleState.None,
        "field"
      );
      item.iconPath = new vscode.ThemeIcon("symbol-field");
      return item;
    });
  }

  private getKeyFields(key: KeyInfo): CertTreeItem[] {
    const fields: Array<[string, string | undefined]> = [
      ["Kind", key.kind],
      ["Algorithm", key.algorithm],
      ["Format", key.format],
      ["Encoding", key.encoding],
      ["Size", key.keySize ? `${key.keySize} bit` : undefined],
      ["Curve", key.curve],
      ["Public Exponent", key.publicExponent],
      ["Encrypted", key.encrypted ? "Yes" : undefined],
      ["Fingerprint", key.fingerprint],
      ["SPKI SHA-256", key.spkiFingerprints ? `${key.spkiFingerprints.sha256.slice(0, 24)}...` : undefined],
    ];

    return fields.filter(([, value]) => value).map(([name, value]) => {
      const item = new CertTreeItem(`${name}: ${value}`, vscode.TreeItemCollapsibleState.None, "field");
      item.iconPath = new vscode.ThemeIcon("symbol-field");
      return item;
    });
  }

  private getStatusIcon(status: ReturnType<typeof getCertificateStatus>): vscode.ThemeIcon {
    switch (status) {
      case "valid": return new vscode.ThemeIcon("pass", new vscode.ThemeColor("testing.iconPassed"));
      case "expiring-soon": return new vscode.ThemeIcon("warning", new vscode.ThemeColor("list.warningForeground"));
      case "expired": return new vscode.ThemeIcon("error", new vscode.ThemeColor("testing.iconFailed"));
      case "not-yet-valid": return new vscode.ThemeIcon("clock");
    }
  }

  private buildCertTooltip(cert: CertificateInfo): vscode.MarkdownString {
    const md = new vscode.MarkdownString();
    md.appendMarkdown(`**${cert.subject.commonName ?? "Unknown"}**\n\n`);
    md.appendMarkdown(`- Issuer: ${cert.issuer.commonName ?? "-"}\n`);
    md.appendMarkdown(`- Valid: ${cert.validity.notBefore.toLocaleDateString()} → ${cert.validity.notAfter.toLocaleDateString()}\n`);
    md.appendMarkdown(`- SHA-256: \`${cert.fingerprints.sha256}\`\n`);
    return md;
  }
}
