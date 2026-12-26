import * as crypto from "crypto";
import * as path from "path";
import type * as vscode from "vscode";
import { FetchedChain, fetchCertificateChain, HostTarget, parseHostTarget, toAsciiHost } from "../tools/hostChain";
import { certificatePublicKey } from "../parsers/certParser";
import { publicP256CaDependencies } from "../parsers/chromeP256";

let vscodeRuntime: typeof vscode;

export const REMOTE_HOSTS_FILE = "certview-hosts.yaml";
export const DEFAULT_REMOTE_PARALLEL_LIMIT = 4;
export const DEFAULT_REMOTE_TIMEOUT_MS = 10_000;

export interface RemoteHostEntry extends HostTarget {
  sni?: string;
  label?: string;
  line: number;
}

export interface ManifestProblem { line: number; message: string }
export interface RemoteHostsManifest { entries: RemoteHostEntry[]; problems: ManifestProblem[] }

export interface RemoteHostResult {
  entry: RemoteHostEntry;
  subject: string;
  issuer: string;
  daysToExpiry?: number;
  statuses: string[];
  error?: string;
  urgency: number;
}

/** Chrome 164 rejects publicly-trusted chains with a P-256 CA key from 2027-03-15. */
const P256_CA_STATUS = "P-256 CA (Chrome 164)";

const FIELDS = new Set(["host", "port", "sni", "label"]);

/** Parses the intentionally small documented YAML shape without accepting executable/custom YAML tags. */
export function parseRemoteHostsManifest(text: string): RemoteHostsManifest {
  const entries: RemoteHostEntry[] = [];
  const problems: ManifestProblem[] = [];
  let current: Map<string, string> | undefined;
  let currentLine = 0;
  let sawHosts = false;

  const finish = (): void => {
    if (!current) return;
    const host = current.get("host");
    if (!host) {
      problems.push({ line: currentLine, message: "Each entry needs a host." });
    } else {
      const port = current.get("port");
      const targetText = port ? `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}` : host;
      try {
        const target = parseHostTarget(targetText);
        const sni = current.get("sni")?.trim() || undefined;
        if (sni && (!isDnsName(toAsciiHost(sni)) || sni.includes(":"))) problems.push({ line: currentLine, message: "sni must be a DNS name without a port." });
        else entries.push({ ...target, sni, label: current.get("label")?.trim() || undefined, line: currentLine });
      } catch (error) {
        problems.push({ line: currentLine, message: error instanceof Error ? error.message : String(error) });
      }
    }
    current = undefined;
  };

  text.split(/\r?\n/).forEach((raw, index) => {
    const line = index + 1;
    const clean = stripComment(raw).trim();
    if (!clean || clean === "---") return;
    if (clean === "hosts:") {
      if (sawHosts) problems.push({ line, message: "hosts may only be declared once." });
      sawHosts = true;
      return;
    }
    if (clean.startsWith("-")) {
      finish();
      current = new Map();
      currentLine = line;
      const value = clean.slice(1).trim();
      if (value) {
        const key = value.slice(0, value.indexOf(":")) .trim();
        if (value.includes(":") && FIELDS.has(key)) put(current, key, value.slice(value.indexOf(":") + 1), line, problems);
        else current.set("host", unquote(value));
      }
      return;
    }
    if (current && clean.includes(":")) {
      const separator = clean.indexOf(":");
      const key = clean.slice(0, separator).trim();
      if (!FIELDS.has(key)) problems.push({ line, message: `Unknown field '${key}'.` });
      else put(current, key, clean.slice(separator + 1), line, problems);
    } else {
      problems.push({ line, message: sawHosts ? "Expected a list entry beginning with -." : "Expected a top-level hosts: list." });
    }
  });
  finish();
  if (!sawHosts && entries.length === 0 && problems.length === 0) problems.push({ line: 1, message: "Expected a top-level hosts: list." });
  return { entries, problems };
}

function put(values: Map<string, string>, key: string, raw: string, line: number, problems: ManifestProblem[]): void {
  if (values.has(key)) problems.push({ line, message: `Duplicate field '${key}'.` });
  values.set(key, unquote(raw.trim()));
}

function stripComment(value: string): string {
  let quote: string | undefined;
  for (let i = 0; i < value.length; i++) {
    const char = value[i];
    if (char === "'" || char === '"') quote = quote === char ? undefined : quote ?? char;
    if (char === "#" && !quote && (i === 0 || /\s/.test(value[i - 1]))) return value.slice(0, i);
  }
  return value;
}

function unquote(value: string): string {
  return value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) ? value.slice(1, -1) : value;
}

function isDnsName(value: string): boolean {
  return /^(?=.{1,253}\.?$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*\.?$/.test(value);
}

export function assessRemoteHost(entry: RemoteHostEntry, fetched: FetchedChain, now = Date.now(), anchors?: readonly string[]): RemoteHostResult {
  const leaf = new crypto.X509Certificate(fetched.ders[0]);
  const last = new crypto.X509Certificate(fetched.ders[fetched.ders.length - 1]);
  const daysToExpiry = Math.floor((Date.parse(leaf.validTo) - now) / 86_400_000);
  const statuses: string[] = [];
  if (daysToExpiry < 0) statuses.push("expired");
  else if (daysToExpiry < 30) statuses.push("expires <30 days");
  if (!fetched.hostnameMatch) statuses.push("hostname mismatch");
  const selfSigned = leaf.subject === leaf.issuer && selfVerifies(leaf);
  if (!fetched.trusted) {
    if (last.subject !== last.issuer) statuses.push("incomplete chain");
    // An expired or self-signed leaf already explains why validation failed.
    else if (!selfSigned && daysToExpiry >= 0) statuses.push("untrusted");
  }
  if (selfSigned) statuses.push("self-signed");
  if (publicP256CaDependencies(fetched.ders, anchors).length) statuses.push(P256_CA_STATUS);
  if (weakKey(leaf)) statuses.push("weak key");
  if (!statuses.length) statuses.push("OK");
  return {
    entry,
    subject: compactName(leaf.subject),
    issuer: compactName(leaf.issuer),
    daysToExpiry,
    statuses,
    urgency: urgency(statuses),
  };
}

function selfVerifies(cert: crypto.X509Certificate): boolean {
  try {
    return cert.verify(certificatePublicKey(cert));
  } catch {
    return false;
  }
}

function weakKey(cert: crypto.X509Certificate): boolean {
  let publicKey: crypto.KeyObject;
  try {
    publicKey = certificatePublicKey(cert);
  } catch {
    return false;
  }
  const details = publicKey.asymmetricKeyDetails;
  if (publicKey.asymmetricKeyType === "rsa" || publicKey.asymmetricKeyType === "rsa-pss") return (details?.modulusLength ?? 2048) < 2048;
  if (publicKey.asymmetricKeyType === "dsa") return (details?.modulusLength ?? 2048) < 2048;
  if (publicKey.asymmetricKeyType === "ec") return curveBits(details?.namedCurve) < 256;
  return false;
}

function curveBits(curve: string | undefined): number {
  if (!curve) return 256;
  const match = curve.match(/(?:P-|secp|prime|brainpoolP)(\d{3})/i);
  return match ? Number(match[1]) : 256;
}

function compactName(name: string): string { return name.replace(/\n/g, ", "); }

function urgency(statuses: string[]): number {
  if (statuses.includes("expired")) return 0;
  if (statuses.includes("expires <30 days")) return 1;
  if (statuses.includes("hostname mismatch")) return 2;
  if (statuses.includes("incomplete chain") || statuses.includes("untrusted")) return 3;
  if (statuses.includes(P256_CA_STATUS)) return 3;
  if (statuses.includes("self-signed")) return 4;
  if (statuses.includes("weak key")) return 5;
  return 9;
}

export async function scanRemoteHosts(
  entries: RemoteHostEntry[],
  options: { parallelLimit?: number; timeoutMs?: number; signal?: AbortSignal } = {}
): Promise<RemoteHostResult[]> {
  const parallelLimit = Math.max(1, Math.min(16, options.parallelLimit ?? DEFAULT_REMOTE_PARALLEL_LIMIT));
  const timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS;
  const results = new Array<RemoteHostResult>(entries.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < entries.length) {
      const index = next++;
      const entry = entries[index];
      try {
        const fetched = await fetchCertificateChain({ host: entry.host, port: entry.port, servername: entry.sni, timeoutMs, signal: options.signal });
        results[index] = assessRemoteHost(entry, fetched);
      } catch (error) {
        results[index] = { entry, subject: "—", issuer: "—", statuses: ["scan failed"], error: error instanceof Error ? error.message : String(error), urgency: 0 };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(parallelLimit, entries.length) }, worker));
  return results.sort((a, b) => a.urgency - b.urgency || (a.daysToExpiry ?? Number.MAX_SAFE_INTEGER) - (b.daysToExpiry ?? Number.MAX_SAFE_INTEGER) || target(a.entry).localeCompare(target(b.entry)));
}

export class RemoteHostsController implements vscode.Disposable {
  private readonly diagnostics = vscodeRuntime.languages.createDiagnosticCollection("certview-remote-hosts");
  private readonly status = vscodeRuntime.window.createStatusBarItem(vscodeRuntime.StatusBarAlignment.Left, 90);
  private readonly subscriptions: vscode.Disposable[] = [];
  private panel: vscode.WebviewPanel | undefined;

  static register(context: vscode.ExtensionContext, api: typeof vscode): RemoteHostsController {
    vscodeRuntime = api;
    const controller = new RemoteHostsController();
    context.subscriptions.push(controller);
    controller.subscriptions.push(
      vscodeRuntime.commands.registerCommand("certview.remoteHosts.scan", () => controller.scanCommand()),
      vscodeRuntime.workspace.onDidOpenTextDocument(document => controller.validateDocument(document)),
      vscodeRuntime.workspace.onDidChangeTextDocument(event => controller.validateDocument(event.document))
    );
    const watcher = vscodeRuntime.workspace.createFileSystemWatcher(`**/${REMOTE_HOSTS_FILE}`);
    controller.subscriptions.push(watcher, watcher.onDidChange(uri => controller.validateUri(uri)), watcher.onDidCreate(uri => controller.validateUri(uri)), watcher.onDidDelete(uri => controller.diagnostics.delete(uri)));
    controller.status.command = "certview.remoteHosts.scan";
    controller.status.tooltip = "CertView: Scan hosts";
    void vscodeRuntime.workspace.findFiles(`**/${REMOTE_HOSTS_FILE}`, "**/node_modules/**", 20).then(async uris => {
      await Promise.all(uris.map(uri => controller.validateUri(uri)));
      // Outbound TLS connections to hosts listed by the workspace need Workspace Trust; the explicit command stays available.
      if (uris.length && vscodeRuntime.workspace.isTrusted && vscodeRuntime.workspace.getConfiguration("certview.remoteHosts").get<boolean>("scanOnStartup", false)) void controller.scan(uris[0]);
    });
    return controller;
  }

  private async scanCommand(): Promise<void> {
    const uris = await vscodeRuntime.workspace.findFiles(`**/${REMOTE_HOSTS_FILE}`, "**/node_modules/**", 20);
    if (!uris.length) {
      void vscodeRuntime.window.showWarningMessage(`CertView: Create ${REMOTE_HOSTS_FILE} in the workspace root first.`);
      return;
    }
    let uri = uris[0];
    if (uris.length > 1) {
      const picked = await vscodeRuntime.window.showQuickPick(uris.map(candidate => ({ label: vscodeRuntime.workspace.asRelativePath(candidate), uri: candidate })), { placeHolder: `Choose a ${REMOTE_HOSTS_FILE} file` });
      if (!picked) return;
      uri = picked.uri;
    }
    await this.scan(uri);
  }

  private async scan(uri: vscode.Uri): Promise<void> {
    const text = Buffer.from(await vscodeRuntime.workspace.fs.readFile(uri)).toString("utf8");
    const manifest = parseRemoteHostsManifest(text);
    this.setDiagnostics(uri, text, manifest.problems);
    if (manifest.problems.length) {
      void vscodeRuntime.window.showWarningMessage(`CertView: Fix ${manifest.problems.length} problem${manifest.problems.length === 1 ? "" : "s"} in ${REMOTE_HOSTS_FILE} before scanning.`);
      return;
    }
    if (!manifest.entries.length) {
      void vscodeRuntime.window.showWarningMessage(`CertView: ${REMOTE_HOSTS_FILE} lists no hosts.`);
      return;
    }
    const config = vscodeRuntime.workspace.getConfiguration("certview.remoteHosts");
    const controller = new AbortController();
    const results = await vscodeRuntime.window.withProgress(
      { location: vscodeRuntime.ProgressLocation.Notification, title: `CertView: scanning ${manifest.entries.length} TLS host${manifest.entries.length === 1 ? "" : "s"}`, cancellable: true },
      (_progress, token) => {
        token.onCancellationRequested(() => controller.abort());
        return scanRemoteHosts(manifest.entries, {
          parallelLimit: config.get<number>("parallelLimit", DEFAULT_REMOTE_PARALLEL_LIMIT),
          timeoutMs: config.get<number>("timeoutSeconds", 10) * 1000,
          signal: controller.signal,
        });
      }
    );
    this.showResults(uri, results);
  }

  private showResults(uri: vscode.Uri, results: RemoteHostResult[]): void {
    if (!this.panel) {
      this.panel = vscodeRuntime.window.createWebviewPanel("certview.remoteHosts", "CertView: Remote Hosts Radar", vscodeRuntime.ViewColumn.Active, { enableScripts: false });
      this.panel.onDidDispose(() => { this.panel = undefined; });
    } else {
      this.panel.reveal(vscodeRuntime.ViewColumn.Active);
    }
    this.panel.webview.html = renderResults(this.panel.webview, uri, results);
    const attention = results.filter(result => result.urgency < 9).length;
    const healthy = results.length - attention;
    this.status.text = `$(radio-tower) TLS: ${attention} attention · ${healthy} healthy`;
    this.status.backgroundColor = attention ? new vscodeRuntime.ThemeColor("statusBarItem.warningBackground") : undefined;
    this.status.show();
  }

  private validateDocument(document: vscode.TextDocument): void {
    if (path.basename(document.uri.fsPath) !== REMOTE_HOSTS_FILE) return;
    this.setDiagnostics(document.uri, document.getText(), parseRemoteHostsManifest(document.getText()).problems);
  }

  private async validateUri(uri: vscode.Uri): Promise<void> {
    const text = Buffer.from(await vscodeRuntime.workspace.fs.readFile(uri)).toString("utf8");
    this.setDiagnostics(uri, text, parseRemoteHostsManifest(text).problems);
  }

  private setDiagnostics(uri: vscode.Uri, text: string, problems: ManifestProblem[]): void {
    const lines = text.split(/\r?\n/);
    this.diagnostics.set(uri, problems.map(problem => {
      const line = Math.max(0, Math.min(lines.length - 1, problem.line - 1));
      return new vscodeRuntime.Diagnostic(new vscodeRuntime.Range(line, 0, line, lines[line]?.length ?? 0), problem.message, vscodeRuntime.DiagnosticSeverity.Error);
    }));
  }

  dispose(): void {
    this.panel?.dispose();
    this.diagnostics.dispose();
    this.status.dispose();
    this.subscriptions.forEach(subscription => subscription.dispose());
  }
}

function renderResults(webview: vscode.Webview, uri: vscode.Uri, results: RemoteHostResult[]): string {
  const nonce = crypto.randomBytes(16).toString("base64");
  const rows = results.map(result => `<tr class="u${result.urgency}"><td>${escapeHtml(result.entry.label ? `${result.entry.label} (${target(result.entry)})` : target(result.entry))}</td><td>${escapeHtml(result.subject)}</td><td>${escapeHtml(result.issuer)}</td><td>${result.daysToExpiry ?? "—"}</td><td>${escapeHtml(result.error ? `scan failed: ${result.error}` : result.statuses.join(", "))}</td></tr>`).join("");
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'"><style nonce="${nonce}">body{font-family:var(--vscode-font-family);padding:1rem;color:var(--vscode-foreground)}h1{font-size:1.35rem}p{color:var(--vscode-descriptionForeground)}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.55rem;border-bottom:1px solid var(--vscode-panel-border);vertical-align:top}th{position:sticky;top:0;background:var(--vscode-editor-background)}.u0 td:first-child{border-left:4px solid var(--vscode-errorForeground)}.u1 td:first-child,.u2 td:first-child,.u3 td:first-child{border-left:4px solid var(--vscode-editorWarning-foreground)}.u9 td:first-child{border-left:4px solid var(--vscode-testing-iconPassed)}</style></head><body><h1>Remote Hosts Radar</h1><p>${escapeHtml(vscodeRuntime.workspace.asRelativePath(uri))} · ${results.length} host${results.length === 1 ? "" : "s"} · sorted by urgency</p><table><thead><tr><th>Host</th><th>Subject</th><th>Issuer</th><th>Days to expiry</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></body></html>`;
}

function target(entry: HostTarget): string { return `${entry.host.includes(":") ? `[${entry.host}]` : entry.host}:${entry.port}`; }
function escapeHtml(value: string): string { return value.replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]!); }
