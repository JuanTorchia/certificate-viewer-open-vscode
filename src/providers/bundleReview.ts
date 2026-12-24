import * as path from "path";
import * as vscode from "vscode";
import { BundleFinding, BundleReview, CompanionFile, reviewPemBundle } from "../parsers/bundleReview";
import { MAX_INPUT_BYTES } from "../parsers/limits";
import { decodePemText } from "../parsers/pemParser";
import { INSPECT_SCHEME } from "./inspectedDocuments";

const PEM_TEXT_EXTENSIONS = new Set([".pem", ".crt", ".cer", ".key"]);
const CERTIFICATE_COMPANION_EXTENSIONS = [".crt", ".pem", ".cer"];
const CHAIN_ORDER_CODE = "chain-order";

export function isBundleReviewEnabled(): boolean {
  return vscode.workspace.getConfiguration("certview").get<boolean>("bundleReview.enabled", true);
}

export function isBundleReviewCandidate(uri: vscode.Uri): boolean {
  return (uri.scheme === "file" || uri.scheme === INSPECT_SCHEME) && PEM_TEXT_EXTENSIONS.has(path.extname(uri.fsPath).toLowerCase());
}

/**
 * Reviews a PEM text file and, for a lone certificate or key, its same-named sibling
 * (server.crt ↔ server.key). Returns undefined when the review does not apply.
 */
export async function reviewBundle(uri: vscode.Uri, text: string): Promise<BundleReview | undefined> {
  if (!isBundleReviewEnabled() || !isBundleReviewCandidate(uri)) return undefined;
  try {
    return reviewPemBundle(text, uri.scheme === "file" ? await findCompanion(uri, text) : undefined);
  } catch {
    // Malformed PEM is already reported by the document parser.
    return undefined;
  }
}

export async function reviewBundleFile(uri: vscode.Uri): Promise<BundleReview | undefined> {
  if (!isBundleReviewEnabled() || !isBundleReviewCandidate(uri)) return undefined;
  return reviewBundle(uri, decodePemText(await vscode.workspace.fs.readFile(uri)));
}

async function findCompanion(uri: vscode.Uri, text: string): Promise<CompanionFile | undefined> {
  const hasCertificate = /-----BEGIN CERTIFICATE-----/.test(text);
  const hasPrivateKey = /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/.test(text);
  if (hasCertificate === hasPrivateKey) return undefined;

  const extensions = hasCertificate ? [".key"] : CERTIFICATE_COMPANION_EXTENSIONS;
  const stem = uri.fsPath.slice(0, uri.fsPath.length - path.extname(uri.fsPath).length);
  for (const ext of extensions) {
    const sibling = vscode.Uri.file(stem + ext);
    if (sibling.fsPath === uri.fsPath) continue;
    try {
      const stat = await vscode.workspace.fs.stat(sibling);
      if (stat.size > MAX_INPUT_BYTES) continue;
      return { fileName: path.basename(sibling.fsPath), text: decodePemText(await vscode.workspace.fs.readFile(sibling)) };
    } catch {
      // Sibling does not exist; try the next extension.
    }
  }
  return undefined;
}

export function diagnosticFromBundleFinding(finding: BundleFinding): vscode.Diagnostic {
  const { line, startCharacter, endCharacter } = finding.location;
  const diagnostic = new vscode.Diagnostic(
    new vscode.Range(line, startCharacter, line, endCharacter),
    finding.message,
    finding.severity === "error" ? vscode.DiagnosticSeverity.Error
      : finding.severity === "warning" ? vscode.DiagnosticSeverity.Warning
        : vscode.DiagnosticSeverity.Information
  );
  diagnostic.source = "CertView";
  diagnostic.code = finding.code;
  return diagnostic;
}

/** Quick fix for chain-order diagnostics: rewrites the certificate blocks leaf → intermediates → root. */
export class ChainReorderCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(document: vscode.TextDocument, _range: vscode.Range, context: vscode.CodeActionContext): vscode.CodeAction[] {
    const diagnostics = context.diagnostics.filter(d => d.source === "CertView" && d.code === CHAIN_ORDER_CODE);
    if (diagnostics.length === 0 || !isBundleReviewEnabled()) return [];
    const text = document.getText();
    let reorderedText: string | undefined;
    try {
      reorderedText = reviewPemBundle(text).reorderedText;
    } catch {
      return [];
    }
    if (!reorderedText) return [];

    const action = new vscode.CodeAction("Reorder certificate chain (leaf → intermediates → root)", vscode.CodeActionKind.QuickFix);
    action.diagnostics = diagnostics;
    action.isPreferred = true;
    action.edit = new vscode.WorkspaceEdit();
    action.edit.replace(document.uri, new vscode.Range(document.positionAt(0), document.positionAt(text.length)), reorderedText);
    return [action];
  }
}

export function registerChainReorderCodeActions(): vscode.Disposable {
  return vscode.languages.registerCodeActionsProvider(
    { scheme: "file", pattern: "**/*.{pem,crt,cer,key,PEM,CRT,CER,KEY}" },
    new ChainReorderCodeActionProvider(),
    { providedCodeActionKinds: ChainReorderCodeActionProvider.providedCodeActionKinds }
  );
}
