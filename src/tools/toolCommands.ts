import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";
import { CertificateInfo } from "../models/certificate";
import { ParsedDocument } from "../models/parsedDocument";
import { isKeystoreContent, isKeystoreFile } from "../parsers/keystoreDocument";
import { MAX_INPUT_BYTES } from "../parsers/limits";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { ParsedDocumentCache } from "../parsers/parsedDocumentCache";
import { hasPkcs7PemHeader, isPemContent } from "../parsers/pemParser";
import { openKeystoreFile } from "../providers/keystoreOpener";
import { getCertDisplayName } from "../utils/formatters";
import { certificatesToPem, compareCertificates, comparisonText, nextFreeBaseName } from "./certificateTools";
import { generateSelfSigned, SelfSignedKeyType } from "./selfSigned";
import { parseIdentifiers } from "./subjectAltNames";

const COMPARE_SCHEME = "certview-compare";
const MIN_PASSWORD_LENGTH = 6;

export function registerToolCommands(context: vscode.ExtensionContext, cache: ParsedDocumentCache, lintWorker: LintWorkerClient): void {
  const comparisons = new ComparisonDocuments();
  context.subscriptions.push(
    vscode.workspace.registerTextDocumentContentProvider(COMPARE_SCHEME, comparisons),
    vscode.commands.registerCommand("certview.convertToPem", (uri?: vscode.Uri) => convertToPem(context, cache, lintWorker, uri)),
    vscode.commands.registerCommand("certview.generateSelfSigned", (uri?: vscode.Uri) => generateSelfSignedCommand(uri)),
    vscode.commands.registerCommand("certview.compareCertificates", (uri?: vscode.Uri, uris?: vscode.Uri[]) => compareCommand(context, cache, lintWorker, comparisons, uri, uris))
  );
}

// ── Convert to PEM ────────────────────────────────────────────────────────────

async function convertToPem(context: vscode.ExtensionContext, cache: ParsedDocumentCache, lintWorker: LintWorkerClient, uri?: vscode.Uri): Promise<vscode.Uri | undefined> {
  const source = uri ?? activeResourceUri() ?? await pickFile("Convert to PEM");
  if (!source) return undefined;
  const raw = await vscode.workspace.fs.readFile(source);
  const text = Buffer.from(raw).toString("utf8");
  if (isPemContent(text) && !hasPkcs7PemHeader(text)) {
    vscode.window.showInformationMessage(`CertView: ${path.basename(source.fsPath)} is already PEM text.`);
    return undefined;
  }
  const certs = await loadCertificates(context, cache, lintWorker, source);
  if (!certs) return undefined;

  const dir = path.dirname(source.fsPath);
  const baseName = await nextFreeBaseName(dir, path.parse(source.fsPath).name, [".pem"], exists);
  const target = vscode.Uri.file(path.join(dir, `${baseName}.pem`));
  await vscode.workspace.fs.writeFile(target, Buffer.from(certificatesToPem(certs), "utf8"));
  await vscode.window.showTextDocument(target);
  vscode.window.showInformationMessage(`CertView: Wrote ${certs.length === 1 ? "1 certificate" : `the certificates`} to ${path.basename(target.fsPath)}. Private keys are never exported.`);
  return target;
}

// ── Generate self-signed certificate ─────────────────────────────────────────

async function generateSelfSignedCommand(uri?: vscode.Uri): Promise<vscode.Uri[] | undefined> {
  const dir = await targetFolder(uri);
  if (!dir) return undefined;

  const commonName = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (1/6)", prompt: "Common Name (CN)", value: "localhost", ignoreFocusOut: true,
    validateInput: value => value.trim() ? undefined : "The common name is required.",
  });
  if (commonName === undefined) return undefined;
  const identifiersInput = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (2/6)", prompt: "DNS names and IP addresses for the Subject Alternative Name, separated by commas or spaces. Wildcards such as *.example.test are allowed.",
    value: identifierError(commonName) ? "" : commonName.trim(), ignoreFocusOut: true,
    validateInput: identifierError,
  });
  if (identifiersInput === undefined) return undefined;
  const days = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (3/6)", prompt: "Validity in days (1–3650)", value: "365", ignoreFocusOut: true,
    validateInput: value => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 3650 ? undefined : "Enter a number of days from 1 to 3650.",
  });
  if (days === undefined) return undefined;
  const keyChoice = await vscode.window.showQuickPick(
    [
      { label: "RSA 2048", keyType: "RSA-2048" as SelfSignedKeyType },
      { label: "RSA 3072", keyType: "RSA-3072" as SelfSignedKeyType },
      { label: "EC P-256", keyType: "EC-P256" as SelfSignedKeyType },
      { label: "EC P-384", keyType: "EC-P384" as SelfSignedKeyType },
    ],
    { title: "Generate Self-Signed Certificate (4/6)", placeHolder: "Key type", ignoreFocusOut: true }
  );
  if (!keyChoice) return undefined;
  const fileName = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (5/6)", prompt: `File name for the .p12 and .pem, in ${dir}`,
    value: commonName.trim().replace(/^\*\./, "wildcard.").replace(/[^A-Za-z0-9._-]+/g, "-"), ignoreFocusOut: true,
    validateInput: value => /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(value) ? undefined : "Use letters, digits, dots, dashes and underscores.",
  });
  if (fileName === undefined) return undefined;
  const password = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (6/6)", prompt: "Password for the PKCS#12 file that holds the private key", password: true, ignoreFocusOut: true,
    validateInput: value => value.length >= MIN_PASSWORD_LENGTH ? undefined : `Use at least ${MIN_PASSWORD_LENGTH} characters.`,
  });
  if (password === undefined) return undefined;
  const confirmation = await vscode.window.showInputBox({
    title: "Generate Self-Signed Certificate (6/6)", prompt: "Enter the password again", password: true, ignoreFocusOut: true,
    validateInput: value => value === password ? undefined : "The passwords do not match.",
  });
  if (confirmation !== password) return undefined;

  const result = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "CertView: generating key and certificate" },
    async () => generateSelfSigned({ commonName: commonName.trim(), dnsNames: parseIdentifiers(identifiersInput), validityDays: Number(days), keyType: keyChoice.keyType, password })
  );
  const baseName = await nextFreeBaseName(dir, fileName, [".p12", ".pem"], exists);
  const p12 = vscode.Uri.file(path.join(dir, `${baseName}.p12`));
  const pem = vscode.Uri.file(path.join(dir, `${baseName}.pem`));
  await fs.promises.writeFile(p12.fsPath, result.pkcs12, { flag: "wx", mode: 0o600 });
  await vscode.workspace.fs.writeFile(pem, Buffer.from(result.certificatePem, "utf8"));
  void vscode.window
    .showInformationMessage(`CertView: Created ${baseName}.p12 (certificate and password-protected private key) and ${baseName}.pem (certificate only).`, "Open Certificate")
    .then(choice => choice ? vscode.commands.executeCommand("vscode.openWith", pem, "certview.certEditor") : undefined);
  return [p12, pem];
}

async function targetFolder(uri: vscode.Uri | undefined): Promise<string | undefined> {
  const base = uri ?? activeResourceUri();
  if (base?.scheme === "file") {
    const stat = await vscode.workspace.fs.stat(base);
    return stat.type & vscode.FileType.Directory ? base.fsPath : path.dirname(base.fsPath);
  }
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (folder) return folder.uri.fsPath;
  const picked = await vscode.window.showOpenDialog({ canSelectFolders: true, canSelectFiles: false, openLabel: "Generate here" });
  return picked?.[0]?.fsPath;
}

// ── Compare certificates ─────────────────────────────────────────────────────

class ComparisonDocuments implements vscode.TextDocumentContentProvider {
  private readonly documents = new Map<string, string>();
  private next = 0;

  add(name: string, text: string): vscode.Uri {
    const uri = vscode.Uri.from({ scheme: COMPARE_SCHEME, path: `/${++this.next}/${name}` });
    this.documents.set(uri.toString(), text);
    return uri;
  }

  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.documents.get(uri.toString()) ?? "";
  }
}

async function compareCommand(
  context: vscode.ExtensionContext,
  cache: ParsedDocumentCache, lintWorker: LintWorkerClient,
  comparisons: ComparisonDocuments,
  uri?: vscode.Uri,
  uris?: vscode.Uri[]
): Promise<number | undefined> {
  let files = uris && uris.length === 2 ? uris : uri ? [uri] : [];
  while (files.length < 2) {
    const picked = await vscode.window.showOpenDialog({
      canSelectMany: files.length === 0, openLabel: "Compare", title: files.length === 0 ? "Select two certificate files" : "Select the certificate to compare with",
    });
    if (!picked?.length) return undefined;
    files = [...files, ...picked].slice(0, 2);
  }

  const left = await pickCertificate(context, cache, lintWorker, files[0]);
  if (!left) return undefined;
  const right = await pickCertificate(context, cache, lintWorker, files[1]);
  if (!right) return undefined;

  const rows = compareCertificates(left, right);
  const differing = rows.filter(row => row.differs).length;
  const leftName = path.basename(files[0].fsPath);
  const rightName = path.basename(files[1].fsPath);
  await vscode.commands.executeCommand(
    "vscode.diff",
    comparisons.add(`${leftName}.txt`, comparisonText(left, rows, "left")),
    comparisons.add(`${rightName}.txt`, comparisonText(right, rows, "right")),
    `${leftName} ↔ ${rightName} (${differing === 0 ? "identical" : `${differing} field${differing === 1 ? "" : "s"} differ`})`
  );
  return differing;
}

async function pickCertificate(context: vscode.ExtensionContext, cache: ParsedDocumentCache, lintWorker: LintWorkerClient, uri: vscode.Uri): Promise<CertificateInfo | undefined> {
  const certs = await loadCertificates(context, cache, lintWorker, uri);
  if (!certs) return undefined;
  if (certs.length === 1) return certs[0];
  const choice = await vscode.window.showQuickPick(
    certs.map((cert, index) => ({ label: getCertDisplayName(cert.subject, cert.serialNumber), description: `#${index + 1} · expires ${cert.validity.notAfter.toISOString().slice(0, 10)}`, cert })),
    { placeHolder: `${path.basename(uri.fsPath)} holds ${certs.length} certificates. Pick one to compare.` }
  );
  return choice?.cert;
}

// ── Shared helpers ───────────────────────────────────────────────────────────

async function loadCertificates(context: vscode.ExtensionContext, cache: ParsedDocumentCache, lintWorker: LintWorkerClient, uri: vscode.Uri): Promise<CertificateInfo[] | undefined> {
  const name = path.basename(uri.fsPath);
  if ((await vscode.workspace.fs.stat(uri)).size > MAX_INPUT_BYTES) {
    vscode.window.showErrorMessage(`CertView: ${name} is larger than ${MAX_INPUT_BYTES} bytes.`);
    return undefined;
  }
  const keystore = isKeystoreFile(uri.fsPath) ? await vscode.workspace.fs.readFile(uri) : undefined;
  const parsed: ParsedDocument = keystore && isKeystoreContent(uri.fsPath, keystore)
    ? await openKeystoreFile(context, lintWorker, uri, keystore)
    : await cache.get(uri.toString(), uri.fsPath);
  if (parsed.type === "error") {
    vscode.window.showErrorMessage(`CertView: ${parsed.message}${parsed.detail ? ` (${parsed.detail})` : ""}`);
    return undefined;
  }
  const certs = parsed.type === "certificates" ? parsed.items : parsed.type === "bundle" ? parsed.certificates : [];
  if (certs.length === 0) {
    vscode.window.showWarningMessage(`CertView: ${name} holds no certificates.`);
    return undefined;
  }
  return certs;
}

function activeResourceUri(): vscode.Uri | undefined {
  const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
  if (input instanceof vscode.TabInputText || input instanceof vscode.TabInputCustom) return input.uri;
  return undefined;
}

function identifierError(value: string): string | undefined {
  try {
    parseIdentifiers(value);
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

async function pickFile(title: string): Promise<vscode.Uri | undefined> {
  return (await vscode.window.showOpenDialog({ canSelectMany: false, openLabel: title, title }))?.[0];
}

async function exists(fsPath: string): Promise<boolean> {
  try {
    await vscode.workspace.fs.stat(vscode.Uri.file(fsPath));
    return true;
  } catch {
    return false;
  }
}
