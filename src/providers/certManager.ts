import * as vscode from "vscode";
import { certManagerHover, CertManagerWorkspace, ManifestResource, parseCertManagerResources, parseManifestResources, validateCertManagerResources } from "../parsers/certManager";

const YAML_SELECTOR: vscode.DocumentSelector = [
  { language: "yaml", scheme: "file" },
  { language: "yaml", scheme: "untitled" },
  { language: "yaml", scheme: "vscode-remote" },
  { language: "helm", scheme: "file" },
  { language: "helm", scheme: "vscode-remote" },
];
const MAX_WORKSPACE_FILES = 1000;

export class CertManagerProvider implements vscode.HoverProvider, vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("certview-cert-manager");
  private readonly subscriptions: vscode.Disposable[] = [this.diagnostics];
  private workspace: CertManagerWorkspace = { resources: [], complete: true };
  private resourcesByUri = new Map<string, ManifestResource[]>();
  private timer: NodeJS.Timeout | undefined;

  static register(): vscode.Disposable {
    const provider = new CertManagerProvider();
    provider.subscriptions.push(
      vscode.languages.registerHoverProvider(YAML_SELECTOR, provider),
      vscode.workspace.onDidOpenTextDocument(document => provider.changed(document)),
      vscode.workspace.onDidChangeTextDocument(event => provider.changed(event.document)),
      vscode.workspace.onDidSaveTextDocument(() => provider.scheduleRefresh(0)),
      vscode.workspace.onDidCreateFiles(() => provider.scheduleRefresh(0)),
      vscode.workspace.onDidDeleteFiles(() => provider.scheduleRefresh(0)),
      vscode.workspace.onDidRenameFiles(() => provider.scheduleRefresh(0)),
    );
    provider.scheduleRefresh(0);
    return provider;
  }

  provideHover(document: vscode.TextDocument, position: vscode.Position): vscode.Hover | undefined {
    const offset = document.offsetAt(position);
    const resource = parseCertManagerResources(document.getText()).find(item => item.start <= offset && offset <= item.end);
    if (!resource) return undefined;
    return new vscode.Hover(new vscode.MarkdownString(certManagerHover(resource)), new vscode.Range(document.positionAt(resource.start), document.positionAt(resource.end)));
  }

  dispose(): void {
    if (this.timer) clearTimeout(this.timer);
    this.subscriptions.forEach(subscription => subscription.dispose());
  }

  private changed(document: vscode.TextDocument): void {
    if (!isYaml(document)) return;
    this.publish(document.uri, document.getText(), this.workspaceFor(document));
    this.scheduleRefresh(300);
  }

  private scheduleRefresh(delay: number): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => void this.refresh(), delay);
  }

  private async refresh(): Promise<void> {
    this.timer = undefined;
    const uris = await vscode.workspace.findFiles("**/*.{yaml,yml}", "**/{.git,node_modules,vendor,dist,out,build}/**", MAX_WORKSPACE_FILES + 1);
    const selected = uris.slice(0, MAX_WORKSPACE_FILES);
    const byUri = new Map<string, { uri: vscode.Uri; text: string; resources: ManifestResource[] }>();
    await Promise.all(selected.map(async uri => {
      try {
        const open = vscode.workspace.textDocuments.find(document => document.uri.toString() === uri.toString());
        const bytes = open ? undefined : await vscode.workspace.fs.readFile(uri);
        if (bytes && bytes.byteLength > 5 * 1024 * 1024) return;
        const text = open?.getText() ?? new TextDecoder("utf-8").decode(bytes);
        if (text.length <= 5 * 1024 * 1024) byUri.set(uri.toString(), { uri, text, resources: parseManifestResources(text) });
      } catch {
        // Files can disappear or become unreadable while the workspace index is refreshed.
      }
    }));
    for (const document of vscode.workspace.textDocuments.filter(isYaml)) {
      const text = document.getText();
      byUri.set(document.uri.toString(), { uri: document.uri, text, resources: parseManifestResources(text) });
    }
    this.resourcesByUri = new Map([...byUri].map(([uri, value]) => [uri, value.resources]));
    this.workspace = { resources: [...this.resourcesByUri.values()].flat(), complete: uris.length <= MAX_WORKSPACE_FILES };
    const activeUris = new Set<string>();
    for (const [uri, value] of byUri) {
      activeUris.add(uri);
      this.publish(value.uri, value.text, this.workspace);
    }
    this.diagnostics.forEach((uri) => {
      if (!activeUris.has(uri.toString())) this.diagnostics.delete(uri);
    });
  }

  private workspaceFor(document: vscode.TextDocument): CertManagerWorkspace {
    const current = parseManifestResources(document.getText());
    const uri = document.uri.toString();
    return {
      complete: this.workspace.complete,
      resources: [...this.resourcesByUri.entries()].flatMap(([key, resources]) => key === uri ? [] : resources).concat(current),
    };
  }

  private publish(uri: vscode.Uri, text: string, workspace: CertManagerWorkspace): void {
    const findings = validateCertManagerResources(text, workspace);
    const diagnostics = findings.map(finding => {
      const diagnostic = new vscode.Diagnostic(
        new vscode.Range(positionAt(text, finding.start), positionAt(text, Math.max(finding.end, finding.start + 1))),
        finding.message,
        finding.severity === "warning" ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information,
      );
      diagnostic.source = "CertView cert-manager";
      diagnostic.code = finding.code;
      return diagnostic;
    });
    this.diagnostics.set(uri, diagnostics);
  }
}

function isYaml(document: vscode.TextDocument): boolean {
  return document.languageId === "yaml" || document.languageId === "helm" || /\.ya?ml$/i.test(document.fileName);
}

function positionAt(text: string, offset: number): vscode.Position {
  const before = text.slice(0, Math.max(0, Math.min(offset, text.length)));
  const lines = before.split(/\r?\n/);
  return new vscode.Position(lines.length - 1, lines[lines.length - 1].length);
}
