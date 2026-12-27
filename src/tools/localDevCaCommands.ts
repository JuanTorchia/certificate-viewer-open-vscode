import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";
import {
  createLocalCa,
  DEFAULT_LEAF_VALIDITY_DAYS,
  defaultLocalCaName,
  issueLocalCertificate,
  localCaPaths,
  MAX_LEAF_VALIDITY_DAYS,
  readLocalCaInfo,
  TrustOperation,
  TrustStoreKind,
  trustStoreCommand,
} from "./localDevCa";
import { parseIdentifiers } from "./subjectAltNames";

export function registerLocalDevCaCommands(context: vscode.ExtensionContext): void {
  context.subscriptions.push(vscode.commands.registerCommand("certview.localDevCa", () => manageLocalDevCa(context)));
}

async function manageLocalDevCa(context: vscode.ExtensionContext): Promise<void> {
  const directory = vscode.Uri.joinPath(context.globalStorageUri, "local-dev-ca").fsPath;
  const exists = fs.existsSync(localCaPaths(directory).certificate);
  const choices = exists
    ? ["Issue certificate...", "Show CA certificate", "Install CA into trust store...", "Uninstall CA from trust store..."]
    : ["Create local development CA..."];
  const operation = await vscode.window.showQuickPick(choices, { title: "CertView Local Development CA", ignoreFocusOut: true });
  if (!operation) return;
  try {
    if (operation.startsWith("Create")) await createCa(directory);
    else if (operation.startsWith("Issue")) await issueCertificate(directory);
    else if (operation.startsWith("Show")) await vscode.window.showTextDocument(vscode.Uri.file(localCaPaths(directory).certificate));
    else if (operation.startsWith("Install")) await runTrustCommand(directory, "install");
    else if (operation.startsWith("Uninstall")) await runTrustCommand(directory, "uninstall");
  } catch (error) {
    vscode.window.showErrorMessage(`CertView: ${error instanceof Error ? error.message : String(error)}`);
  }
}

async function createCa(directory: string): Promise<void> {
  const name = await vscode.window.showInputBox({
    title: "Create CertView Local Development CA (1/2)", prompt: "CA name", value: defaultLocalCaName(), ignoreFocusOut: true,
    validateInput: value => value.trim() ? undefined : "The CA name is required.",
  });
  if (name === undefined) return;
  const password = await passwordTwice("Create CertView Local Development CA (2/2)", "Password used to encrypt the CA private key");
  if (!password) return;
  const info = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "CertView: creating local development CA" },
    async () => createLocalCa(directory, password, name.trim()),
  );
  const certificate = localCaPaths(directory).certificate;
  const open = await vscode.window.showInformationMessage(`CertView: Created ${info.name}. Its encrypted private key is stored in VS Code's CertView configuration directory.`, "Open CA certificate");
  if (open) await vscode.window.showTextDocument(vscode.Uri.file(certificate));
}

async function issueCertificate(directory: string): Promise<void> {
  const info = readLocalCaInfo(directory);
  const caPassword = await vscode.window.showInputBox({ title: `Issue from ${info.name} (1/5)`, prompt: "CA private-key password", password: true, ignoreFocusOut: true });
  if (caPassword === undefined) return;
  const identifiersInput = await vscode.window.showInputBox({
    title: `Issue from ${info.name} (2/5)`,
    prompt: "DNS names, wildcards, and IP addresses, separated by commas or spaces",
    value: "localhost, 127.0.0.1, ::1",
    ignoreFocusOut: true,
    validateInput: value => { try { parseIdentifiers(value); return undefined; } catch (error) { return error instanceof Error ? error.message : String(error); } },
  });
  if (identifiersInput === undefined) return;
  const days = await vscode.window.showInputBox({
    title: `Issue from ${info.name} (3/5)`, prompt: `Validity in days (1–${MAX_LEAF_VALIDITY_DAYS})`, value: String(DEFAULT_LEAF_VALIDITY_DAYS), ignoreFocusOut: true,
    validateInput: value => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= MAX_LEAF_VALIDITY_DAYS ? undefined : `Enter a number from 1 to ${MAX_LEAF_VALIDITY_DAYS}.`,
  });
  if (days === undefined) return;
  const folder = (await vscode.window.showOpenDialog({ title: "Choose output directory", openLabel: "Export here", canSelectFolders: true, canSelectFiles: false }))?.[0];
  if (!folder) return;
  const identifiers = parseIdentifiers(identifiersInput);
  const proposed = identifiers[0].replace(/^\*\./, "wildcard.").replace(/[^a-z0-9._-]+/gi, "-");
  const baseName = await vscode.window.showInputBox({
    title: `Issue from ${info.name} (4/5)`, prompt: "Base file name", value: proposed, ignoreFocusOut: true,
    validateInput: value => /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(value) ? undefined : "Use letters, digits, dots, dashes and underscores.",
  });
  if (!baseName) return;
  const confirmed = await vscode.window.showWarningMessage(
    "The PEM key export is unencrypted, like mkcert output, and will be written with owner-only permissions where supported. PKCS#12 and JKS remain password protected.",
    { modal: true },
    "Export private key",
  );
  if (confirmed !== "Export private key") return;
  const outputPassword = await passwordTwice(`Issue from ${info.name} (5/5)`, "Password for the PKCS#12 and JKS files");
  if (!outputPassword) return;
  const freeBase = nextFreeBase(folder.fsPath, baseName);
  const issued = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "CertView: issuing local development certificate" },
    async () => issueLocalCertificate(directory, caPassword, identifiers, Number(days), outputPassword),
  );
  const outputs: Array<[string, string | Buffer, number]> = [
    [`${freeBase}-cert.pem`, issued.certificatePem, 0o644],
    [`${freeBase}-key.pem`, issued.privateKeyPem, 0o600],
    [`${freeBase}.p12`, issued.pkcs12, 0o600],
    [`${freeBase}.jks`, issued.jks, 0o600],
  ];
  for (const [name, data, mode] of outputs) fs.writeFileSync(path.join(folder.fsPath, name), data, { flag: "wx", mode });
  const open = await vscode.window.showInformationMessage(`CertView: Exported ${outputs.map(([name]) => name).join(", ")}.`, "Open certificate");
  if (open) await vscode.window.showTextDocument(vscode.Uri.file(path.join(folder.fsPath, `${freeBase}-cert.pem`)));
}

async function runTrustCommand(directory: string, operation: TrustOperation): Promise<void> {
  const kindChoice = await vscode.window.showQuickPick(
    [{ label: "Operating system trust store", storeKind: "os" as TrustStoreKind }, { label: "JDK cacerts", storeKind: "jdk" as TrustStoreKind }],
    { title: operation === "install" ? "Install CA into trust store" : "Uninstall CA from trust store", ignoreFocusOut: true },
  );
  if (!kindChoice) return;
  let javaHome = process.env.JAVA_HOME;
  if (kindChoice.storeKind === "jdk") {
    javaHome = await vscode.window.showInputBox({ title: "JDK location", prompt: "JDK home containing bin/keytool and lib/security/cacerts", value: javaHome ?? "", ignoreFocusOut: true });
    if (!javaHome) return;
  }
  const linuxTool = process.platform === "linux" && fs.existsSync("/usr/bin/update-ca-trust") ? "update-ca-trust" : "update-ca-certificates";
  const command = trustStoreCommand(kindChoice.storeKind, operation, localCaPaths(directory).certificate, process.platform, javaHome, linuxTool);
  const verb = operation === "install" ? "install" : "uninstall";
  const confirmed = await vscode.window.showWarningMessage(
    `CertView will run this exact command to ${verb} the CA:\n\n${command}`,
    { modal: true, detail: "No trust store is changed unless you choose Run command. The command opens in a visible terminal; review any elevation prompt there." },
    "Run command",
  );
  if (confirmed !== "Run command") return;
  const terminal = vscode.window.createTerminal({ name: `CertView CA ${operation}` });
  terminal.show();
  terminal.sendText(command, true);
}

async function passwordTwice(title: string, prompt: string): Promise<string | undefined> {
  const password = await vscode.window.showInputBox({ title, prompt, password: true, ignoreFocusOut: true, validateInput: value => value.length >= 8 ? undefined : "Use at least 8 characters." });
  if (password === undefined) return undefined;
  const confirmation = await vscode.window.showInputBox({ title, prompt: "Enter the password again", password: true, ignoreFocusOut: true, validateInput: value => value === password ? undefined : "The passwords do not match." });
  return confirmation === password ? password : undefined;
}

function nextFreeBase(directory: string, desired: string): string {
  const extensions = ["-cert.pem", "-key.pem", ".p12", ".jks"];
  for (let suffix = 1; ; suffix += 1) {
    const base = suffix === 1 ? desired : `${desired}-${suffix}`;
    if (extensions.every(extension => !fs.existsSync(path.join(directory, base + extension)))) return base;
  }
}
