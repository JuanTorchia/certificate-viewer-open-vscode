import * as crypto from "crypto";
import * as vscode from "vscode";
import { findEmbeddedCertificates } from "../parsers/certificateText";
import { subjectAltNamesText } from "../parsers/certParser";

const DAY_MS = 24 * 60 * 60 * 1000;

interface CertificateSummary {
  name: string;
  subject: string;
  issuer: string;
  notBefore: Date;
  notAfter: Date;
  sans?: string;
  sha256: string;
}

interface FoundCertificates {
  range: vscode.Range;
  base64Ders: string[];
  certificates: CertificateSummary[];
}

/**
 * Hover and "Inspect certificate" code lens on certificates embedded in any text file: PEM blocks, base64
 * values of Kubernetes Secrets, Helm values, kubeconfig and Traefik acme.json, SAML `X509Certificate`
 * elements and JWKS `x5c` entries. Private keys are never decoded.
 */
export class EmbeddedCertificatesProvider implements vscode.CodeLensProvider, vscode.HoverProvider {
  private readonly cache = new WeakMap<vscode.TextDocument, { version: number; found: FoundCertificates[] }>();
  private readonly changes = new vscode.EventEmitter<void>();
  readonly onDidChangeCodeLenses = this.changes.event;

  static register(): vscode.Disposable {
    const provider = new EmbeddedCertificatesProvider();
    const selector = [{ scheme: "file" }, { scheme: "untitled" }, { scheme: "vscode-remote" }];
    return vscode.Disposable.from(
      provider.changes,
      vscode.languages.registerCodeLensProvider(selector, provider),
      vscode.languages.registerHoverProvider(selector, provider),
      vscode.workspace.onDidChangeConfiguration(event => {
        if (event.affectsConfiguration("certview.embeddedCertificates") || event.affectsConfiguration("certview.warningDaysBeforeExpiry")) {
          provider.changes.fire();
        }
      })
    );
  }

  provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    return this.find(document).map(found => new vscode.CodeLens(found.range, {
      title: lensTitle(found.certificates, warningDays()),
      tooltip: "Open in the CertView viewer (read-only, nothing is written to disk)",
      command: "certview.inspectCertificates",
      arguments: [found.base64Ders, found.certificates[0].name],
    }));
  }

  provideHover(document: vscode.TextDocument, position: vscode.Position): vscode.Hover | undefined {
    const found = this.find(document).find(item => item.range.contains(position));
    return found ? new vscode.Hover(hoverMarkdown(found, warningDays()), found.range) : undefined;
  }

  private find(document: vscode.TextDocument): FoundCertificates[] {
    if (!vscode.workspace.getConfiguration("certview").get<boolean>("embeddedCertificates.enabled", true)) return [];
    const cached = this.cache.get(document);
    if (cached?.version === document.version) return cached.found;
    const found = findEmbeddedCertificates(document.getText()).flatMap(item => {
      const certificates = item.ders.map(summarize).filter((summary): summary is CertificateSummary => summary !== undefined);
      if (certificates.length === 0) return [];
      return [{
        range: new vscode.Range(document.positionAt(item.start), document.positionAt(item.end)),
        base64Ders: item.ders.map(der => Buffer.from(der).toString("base64")),
        certificates,
      }];
    });
    this.cache.set(document, { version: document.version, found });
    return found;
  }
}

function summarize(der: Uint8Array): CertificateSummary | undefined {
  let certificate: crypto.X509Certificate;
  try {
    certificate = new crypto.X509Certificate(Buffer.from(der));
  } catch {
    return undefined;
  }
  const subject = oneLine(certificate.subject);
  return {
    name: /(?:^|, )CN=([^,]+)/.exec(subject)?.[1] ?? (subject || "certificate"),
    subject,
    issuer: oneLine(certificate.issuer),
    notBefore: new Date(certificate.validFrom),
    notAfter: new Date(certificate.validTo),
    sans: subjectAltNamesText(der),
    sha256: certificate.fingerprint256,
  };
}

function oneLine(name: string): string {
  return name.split("\n").filter(Boolean).join(", ");
}

function warningDays(): number {
  return vscode.workspace.getConfiguration("certview").get<number>("warningDaysBeforeExpiry", 30);
}

export function validityLabel(certificate: Pick<CertificateSummary, "notBefore" | "notAfter">, days: number, now = Date.now()): string {
  const date = certificate.notAfter.toISOString().slice(0, 10);
  if (certificate.notAfter.getTime() < now) return `$(error) expired ${date}`;
  if (certificate.notBefore.getTime() > now) return `$(warning) not valid before ${certificate.notBefore.toISOString().slice(0, 10)}`;
  const left = Math.floor((certificate.notAfter.getTime() - now) / DAY_MS);
  return left <= days ? `$(warning) expires ${date} (${left}d)` : `expires ${date}`;
}

export function lensTitle(certificates: Pick<CertificateSummary, "name" | "notBefore" | "notAfter">[], days: number, now = Date.now()): string {
  const earliest = certificates.reduce((a, b) => (b.notAfter < a.notAfter ? b : a));
  const what = certificates.length === 1 ? `Inspect certificate: ${certificates[0].name}` : `Inspect ${certificates.length} certificates: ${certificates[0].name}, …`;
  return `$(shield) ${what} · ${validityLabel(earliest, days, now)}`;
}

function hoverMarkdown(found: FoundCertificates, days: number): vscode.MarkdownString {
  const markdown = new vscode.MarkdownString("", true);
  markdown.isTrusted = { enabledCommands: ["certview.inspectCertificates"] };
  found.certificates.forEach((certificate, index) => {
    if (index > 0) markdown.appendMarkdown("\n\n---\n\n");
    markdown.appendMarkdown("**").appendText(certificate.subject).appendMarkdown("**\n\n");
    markdown.appendMarkdown("Issuer: ").appendText(certificate.issuer).appendMarkdown("\n\n");
    markdown.appendMarkdown(`${validityLabel(certificate, days)} · valid from ${certificate.notBefore.toISOString().slice(0, 10)}\n\n`);
    if (certificate.sans) markdown.appendMarkdown("SANs: ").appendText(certificate.sans).appendMarkdown("\n\n");
    markdown.appendMarkdown("SHA-256: ").appendText(certificate.sha256);
  });
  const args = encodeURIComponent(JSON.stringify([found.base64Ders, found.certificates[0].name]));
  markdown.appendMarkdown(`\n\n[$(shield) Inspect in CertView](command:certview.inspectCertificates?${args})`);
  return markdown;
}
