import * as path from "path";
import * as vscode from "vscode";
import { parseCertificateFile } from "../parsers/certParser";
import { compareCertificates } from "./certificateTools";
import { ManagedEntry, ManagedKeystore, WritableKeystoreType, writeKeystoreSafely } from "./keystoreManagement";
import { generateCsrWithKeystore, generateSelfSigned, SelfSignedKeyType } from "./selfSigned";
import { parseIdentifiers } from "./subjectAltNames";

export function registerKeystoreCommands(context: vscode.ExtensionContext): void {
  context.subscriptions.push(vscode.commands.registerCommand("certview.manageKeystore", (uri?: vscode.Uri) => manageKeystore(uri)));
}

async function manageKeystore(uri?: vscode.Uri): Promise<void> {
  const source = uri ?? activeResourceUri();
  if (!source || !/\.(jks|p12|pfx)$/i.test(source.fsPath)) {
    const action = await vscode.window.showQuickPick(["Create new keystore", "Open existing keystore"], { title: "CertView Keystore Manager" });
    if (action === "Create new keystore") return createKeystore();
    if (!action) return;
    const picked = await vscode.window.showOpenDialog({ canSelectMany: false, filters: { Keystores: ["jks", "p12", "pfx"] }, openLabel: "Manage" });
    if (!picked?.[0]) return;
    return manageExisting(picked[0]);
  }
  return manageExisting(source);
}

async function createKeystore(): Promise<void> {
  const pickedType = await vscode.window.showQuickPick(["JKS", "PKCS12"], { title: "Create Keystore: Format" });
  if (!pickedType) return;
  const type = pickedType as WritableKeystoreType;
  const target = await vscode.window.showSaveDialog({ saveLabel: "Create", filters: { [type]: [type === "JKS" ? "jks" : "p12"] } });
  if (!target) return;
  const password = await promptPassword("Create Keystore: Password"); if (password === undefined) return;
  await writeTarget(target, ManagedKeystore.create(type).bytes(password));
}

async function manageExisting(source: vscode.Uri): Promise<void> {
  const storePassword = await promptPassword(`Unlock ${path.basename(source.fsPath)}`); if (storePassword === undefined) return;
  let store: ManagedKeystore;
  try { store = ManagedKeystore.open(await vscode.workspace.fs.readFile(source), storePassword); }
  catch { return void vscode.window.showErrorMessage("CertView: Could not open the keystore. Check its password and format."); }
  const operation = await vscode.window.showQuickPick([
    "Import certificate", "Import private key and chain", "Import PKCS#12 entries", "Export entry",
    "Rename alias", "Delete entry", "Change entry password", "Change keystore password",
    "Convert keystore", "Generate key pair and self-signed certificate", "Generate key pair and CSR", "Compare entries",
  ], { title: `${path.basename(source.fsPath)} · ${store.type}` });
  if (!operation) return;
  try {
    switch (operation) {
      case "Import certificate": await importCertificate(source, store, storePassword); break;
      case "Import private key and chain": await importPrivateKey(source, store, storePassword); break;
      case "Import PKCS#12 entries": await importPkcs12(source, store, storePassword); break;
      case "Export entry": await exportEntry(source, store); break;
      case "Rename alias": await renameEntry(source, store, storePassword); break;
      case "Delete entry": await deleteEntry(source, store, storePassword); break;
      case "Change entry password": await changeEntryPassword(source, store, storePassword); break;
      case "Change keystore password": await changeStorePassword(source, store); break;
      case "Convert keystore": await convertStore(source, store); break;
      case "Generate key pair and self-signed certificate": await generateEntry(source, store, storePassword, false); break;
      case "Generate key pair and CSR": await generateEntry(source, store, storePassword, true); break;
      case "Compare entries": await compareEntries(store); break;
    }
  } catch (error) {
    vscode.window.showErrorMessage(`CertView: ${safeMessage(error)}`);
  }
}

async function importCertificate(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const picked = await openOne("Choose PEM or DER certificate", ["pem", "crt", "cer", "der"]); if (!picked) return;
  const alias = await promptAlias(store, path.parse(picked.fsPath).name); if (!alias) return;
  store.importCertificate(alias, await vscode.workspace.fs.readFile(picked)); await commit(source, store, password);
}

async function importPrivateKey(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const key = await openOne("Choose unencrypted PEM or PKCS#8 private key", ["pem", "key", "pk8"]); if (!key) return;
  const chain = await openOne("Choose PEM or DER certificate chain", ["pem", "crt", "cer", "der"]); if (!chain) return;
  const alias = await promptAlias(store, path.parse(key.fsPath).name); if (!alias) return;
  const entryPassword = await promptPassword("Private-key entry password"); if (entryPassword === undefined) return;
  store.importPrivateKey(alias, await vscode.workspace.fs.readFile(key), await vscode.workspace.fs.readFile(chain), entryPassword);
  await commit(source, store, password);
}

async function importPkcs12(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const picked = await openOne("Choose PKCS#12", ["p12", "pfx"]); if (!picked) return;
  const sourcePassword = await promptPassword("Source PKCS#12 password"); if (sourcePassword === undefined) return;
  const entryPassword = store.type === "JKS" ? await promptPassword("Password for imported JKS key entries") : password;
  if (entryPassword === undefined) return;
  store.importPkcs12(await vscode.workspace.fs.readFile(picked), sourcePassword, entryPassword); await commit(source, store, password);
}

async function exportEntry(source: vscode.Uri, store: ManagedKeystore): Promise<void> {
  const entry = await pickEntry(store); if (!entry) return;
  const formats = ["PEM certificate", "PEM chain", "PKCS#12", ...(entry.kind === "private-key" ? ["PEM private key (unencrypted)"] : [])];
  const format = await vscode.window.showQuickPick(formats, { title: `Export ${entry.alias}` }); if (!format) return;
  let bytes: Buffer; let extension: string; const isPublic = format === "PEM certificate" || format === "PEM chain";
  if (format === "PEM certificate") { bytes = Buffer.from(store.exportCertificate(entry.alias)); extension = "pem"; }
  else if (format === "PEM chain") { bytes = Buffer.from(store.exportChain(entry.alias)); extension = "pem"; }
  else if (format === "PKCS#12") {
    const entryPassword = entry.kind === "private-key" ? await promptPassword("Current entry password") : ""; if (entryPassword === undefined) return;
    const outputPassword = await promptPassword("New PKCS#12 password"); if (outputPassword === undefined) return;
    bytes = store.exportPkcs12(entry.alias, entryPassword, outputPassword); extension = "p12";
  } else {
    const confirmed = await vscode.window.showWarningMessage("This exports an unencrypted private key. Anyone who reads the file can use it.", { modal: true }, "Export Unencrypted Key");
    if (!confirmed) return;
    const entryPassword = await promptPassword("Current entry password"); if (entryPassword === undefined) return;
    bytes = Buffer.from(store.exportPrivateKey(entry.alias, entryPassword)); extension = "key";
  }
  const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(path.dirname(source.fsPath), `${entry.alias}.${extension}`)), saveLabel: "Export" });
  if (target) await writeTarget(target, bytes, isPublic);
}

async function renameEntry(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const entry = await pickEntry(store); if (!entry) return;
  const alias = await promptAlias(store, entry.alias); if (!alias || alias === entry.alias) return;
  store.rename(entry.alias, alias); await commit(source, store, password);
}

async function deleteEntry(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const entry = await pickEntry(store); if (!entry) return;
  const confirmed = await vscode.window.showWarningMessage(`Delete alias “${entry.alias}”? A backup will be created.`, { modal: true }, "Delete Entry");
  if (!confirmed) return;
  store.delete(entry.alias); await commit(source, store, password);
}

async function changeEntryPassword(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> {
  const entry = await pickEntry(store, true); if (!entry) return;
  if (store.type === "PKCS12") {
    const newPassword = await promptPassword("New PKCS#12 password"); if (newPassword === undefined) return;
    await writeTarget(source, store.bytes(newPassword));
    return;
  }
  const oldPassword = store.type === "JKS" ? await promptPassword("Current entry password") : password; if (oldPassword === undefined) return;
  const newPassword = await promptPassword("New entry password"); if (newPassword === undefined) return;
  store.changeEntryPassword(entry.alias, oldPassword, newPassword); await commit(source, store, password);
}

async function changeStorePassword(source: vscode.Uri, store: ManagedKeystore): Promise<void> {
  const password = await promptPassword("New keystore password"); if (password === undefined) return;
  await writeTarget(source, store.bytes(password));
}

async function convertStore(source: vscode.Uri, store: ManagedKeystore): Promise<void> {
  const pickedTarget = await vscode.window.showQuickPick(["JKS", "PKCS12", "PEM bundle"].filter(value => value !== store.type), { title: "Convert keystore" });
  if (!pickedTarget) return;
  const passwords = new Map<string, string>();
  for (const entry of store.entries().filter(entry => entry.kind === "private-key")) {
    const password = store.type === "JKS" ? await promptPassword(`Password for ${entry.alias}`) : ""; if (password === undefined) return;
    passwords.set(entry.alias, password);
  }
  if (pickedTarget === "PEM bundle") {
    const include = await vscode.window.showQuickPick(["Certificates only", "Certificates and unencrypted private keys"], { title: "PEM bundle contents" });
    if (!include) return;
    const includeKeys = include.includes("private keys");
    if (includeKeys) {
      const confirmed = await vscode.window.showWarningMessage("Private keys in the PEM bundle will be unencrypted.", { modal: true }, "Export Unencrypted Keys");
      if (!confirmed) return;
    }
    const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(path.dirname(source.fsPath), `${path.parse(source.fsPath).name}.pem`)), saveLabel: "Convert" });
    if (target) await writeTarget(target, Buffer.from(store.pemBundle(passwords, includeKeys)), !includeKeys);
    return;
  }
  const targetType = pickedTarget as WritableKeystoreType;
  const targetPassword = await promptPassword(`New ${targetType} password`); if (targetPassword === undefined) return;
  const converted = store.convert(targetType, passwords, targetPassword);
  const extension = targetType === "JKS" ? "jks" : "p12";
  const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(path.dirname(source.fsPath), `${path.parse(source.fsPath).name}.${extension}`)), saveLabel: "Convert" });
  if (target) await writeTarget(target, converted.bytes(targetPassword));
}

async function generateEntry(source: vscode.Uri, store: ManagedKeystore, password: string, csr: boolean): Promise<void> {
  const alias = await promptAlias(store, csr ? "request" : "server"); if (!alias) return;
  const commonName = await vscode.window.showInputBox({ title: "Common name", value: "localhost", validateInput: value => value.trim() ? undefined : "Required" }); if (!commonName) return;
  const identifiersInput = await vscode.window.showInputBox({ title: "DNS names and IP addresses", value: commonName, validateInput: value => { try { parseIdentifiers(value); return undefined; } catch (error) { return safeMessage(error); } } }); if (identifiersInput === undefined) return;
  const pickedKeyType = await vscode.window.showQuickPick(["RSA-2048", "RSA-3072", "EC-P256", "EC-P384"], { title: "Key algorithm" }); if (!pickedKeyType) return;
  const keyType = pickedKeyType as SelfSignedKeyType;
  const entryPassword = await promptPassword("Entry password"); if (entryPassword === undefined) return;
  const options = { commonName: commonName.trim(), dnsNames: parseIdentifiers(identifiersInput), validityDays: 365, keyType, password: entryPassword, friendlyName: alias };
  if (csr) {
    const generated = generateCsrWithKeystore(options);
    store.importPkcs12(generated.pkcs12, entryPassword, entryPassword); await commit(source, store, password);
    const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(path.join(path.dirname(source.fsPath), `${alias}.csr`)), saveLabel: "Save CSR" });
    if (target) await writeTarget(target, Buffer.from(generated.csrPem), true);
  } else {
    const generated = generateSelfSigned(options);
    store.importPkcs12(generated.pkcs12, entryPassword, entryPassword); await commit(source, store, password);
  }
}

async function compareEntries(store: ManagedKeystore): Promise<void> {
  const first = await pickEntry(store, false, true); if (!first) return;
  const second = await pickEntry(store, false, true); if (!second) return;
  const left = parseCertificateFile(store.exportCertificate(first.alias))[0];
  const right = parseCertificateFile(store.exportCertificate(second.alias))[0];
  const rows = compareCertificates(left, right);
  const text = [`# ${first.alias} ↔ ${second.alias}`, "", "| Field | First | Second |", "| --- | --- | --- |", ...rows.map(row => `| ${escapeCell(row.field)} | ${escapeCell(row.left)} | ${escapeCell(row.right)} |`)].join("\n");
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument({ language: "markdown", content: text }), { preview: true });
}

async function commit(source: vscode.Uri, store: ManagedKeystore, password: string): Promise<void> { await writeTarget(source, store.bytes(password)); }
async function writeTarget(target: vscode.Uri, bytes: Uint8Array, isPublic = false): Promise<void> {
  const exists = await vscode.workspace.fs.stat(target).then(() => true, () => false);
  if (exists) {
    const confirmed = await vscode.window.showWarningMessage(`Replace ${target.fsPath}? CertView will create a sibling .bak backup first.`, { modal: true }, "Replace and Back Up");
    if (!confirmed) return;
  }
  const backup = await writeKeystoreSafely(target.fsPath, bytes, exists, isPublic ? 0o666 : 0o600);
  vscode.window.showInformationMessage(`CertView: Wrote ${path.basename(target.fsPath)}${backup ? `; backup: ${path.basename(backup)}` : ""}.`);
}
async function pickEntry(store: ManagedKeystore, privateOnly = false, certificatesOnly = false): Promise<Readonly<ManagedEntry> | undefined> {
  const entries = store.entries().filter(entry => (!privateOnly || entry.kind === "private-key") && (!certificatesOnly || entry.certificateDers.length > 0));
  const picked = await vscode.window.showQuickPick(entries.map(entry => ({ label: entry.alias, description: `${entry.kind} · ${entry.certificateDers.length} certificate(s)`, entry })), { title: "Choose keystore entry" });
  return picked?.entry;
}
async function promptAlias(store: ManagedKeystore, value: string): Promise<string | undefined> {
  return vscode.window.showInputBox({ title: "Entry alias", value, validateInput: alias => !alias.trim() ? "Alias is required" : store.entries().some(entry => entry.alias.toLowerCase() === alias.trim().toLowerCase() && entry.alias !== value) ? "Alias already exists" : undefined }).then(alias => alias?.trim());
}
function promptPassword(title: string): Thenable<string | undefined> { return vscode.window.showInputBox({ title, password: true, ignoreFocusOut: true }); }
async function openOne(title: string, extensions: string[]): Promise<vscode.Uri | undefined> { return (await vscode.window.showOpenDialog({ title, canSelectMany: false, filters: { Files: extensions } }))?.[0]; }
function activeResourceUri(): vscode.Uri | undefined { const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input; return input instanceof vscode.TabInputText || input instanceof vscode.TabInputCustom ? input.uri : undefined; }
function safeMessage(error: unknown): string { const message = error instanceof Error ? error.message : String(error); return /password/i.test(message) ? "The password is incorrect or the entry is corrupt." : message; }
function escapeCell(value: string): string { return value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " "); }
