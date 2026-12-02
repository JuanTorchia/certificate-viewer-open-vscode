import * as path from "path";
import * as vscode from "vscode";
import { ParsedDocument } from "../models/parsedDocument";
import { isKeystorePasswordError, openKeystore } from "../parsers/keystoreDocument";
import { LintWorkerClient } from "../parsers/lintWorkerClient";
import { keystoreVaultKey, unlockKeystore } from "../utils/keystoreUnlock";

/**
 * Opens a keystore for the viewer and the tools: remembered password, then empty password, then a
 * prompt. Only public certificates are sent to the lint worker. After a typed password works, offers to remember it; nothing is stored otherwise.
 */
export async function openKeystoreFile(
  context: vscode.ExtensionContext,
  lintWorker: LintWorkerClient,
  uri: vscode.Uri,
  raw: Uint8Array): Promise<ParsedDocument> {
  const name = path.basename(uri.fsPath);
  const vaultKey = keystoreVaultKey(uri.toString());
  try {
    const unlocked = await unlockKeystore({
      open: password => openKeystore(raw, password),
      isPasswordError: isKeystorePasswordError,
      vault: context.secrets,
      vaultKey,
      prompt: () => vscode.window.showInputBox({
        prompt: `Password for ${name}`,
        placeHolder: "Enter keystore password",
        password: true,
        ignoreFocusOut: true,
      }),
    });
    if (!unlocked) {
      return { type: "error", message: "Keystore password required", detail: "No password was provided." };
    }
    if (unlocked.source === "prompt" && unlocked.password !== "") offerToRememberPassword(context, name, vaultKey, unlocked.password);
    // Only public certificates go to the lint worker; the password and key entries stay here.
    const parsed = await lintWorker.parseCertificates(unlocked.value.pems, uri.fsPath);
    if (parsed.type !== "certificates") return parsed;
    return { ...parsed, keystore: { ...unlocked.value.keystore, passwordRemembered: unlocked.source === "stored" } };
  } catch (e) {
    if (isKeystorePasswordError(e)) {
      return { type: "error", message: "Invalid keystore password", detail: "The password is incorrect or the file is corrupt." };
    }
    return { type: "error", message: `Failed to parse ${name}`, detail: e instanceof Error ? e.message : String(e) };
  }
}

function offerToRememberPassword(context: vscode.ExtensionContext, name: string, vaultKey: string, password: string): void {
  void vscode.window
    .showInformationMessage(`Remember the password for ${name} in VS Code's secret storage?`, "Remember", "Not now")
    .then(choice => choice === "Remember" ? context.secrets.store(vaultKey, password) : undefined);
}
