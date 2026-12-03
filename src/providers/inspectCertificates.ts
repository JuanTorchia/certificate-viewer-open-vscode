import * as vscode from "vscode";
import { certificatesPem, decodeCertificateText, isX509Der } from "../parsers/certificateText";
import { MAX_CERTIFICATES } from "../parsers/limits";
import { CertEditorProvider } from "./certEditorProvider";

export const INSPECT_SCHEME = "certview-inspect";
const MAX_KEPT_DOCUMENTS = 50;

/**
 * Read-only in-memory PEM files, so certificates found in text open in the regular viewer
 * without writing anything to disk. They only ever hold CERTIFICATE blocks.
 */
class InspectedCertificates implements vscode.FileSystemProvider {
  private readonly files = new Map<string, { data: Uint8Array; mtime: number }>();
  private next = 0;
  private readonly changes = new vscode.EventEmitter<vscode.FileChangeEvent[]>();
  readonly onDidChangeFile = this.changes.event;

  add(name: string, pem: string): vscode.Uri {
    const uri = vscode.Uri.from({ scheme: INSPECT_SCHEME, path: `/${++this.next}/${name}.pem` });
    this.files.set(uri.path, { data: Buffer.from(pem, "utf8"), mtime: Date.now() });
    if (this.files.size > MAX_KEPT_DOCUMENTS) this.files.delete(this.files.keys().next().value!);
    return uri;
  }

  stat(uri: vscode.Uri): vscode.FileStat {
    const file = this.lookup(uri);
    return { type: vscode.FileType.File, ctime: file.mtime, mtime: file.mtime, size: file.data.length };
  }

  readFile(uri: vscode.Uri): Uint8Array {
    return this.lookup(uri).data;
  }

  watch(): vscode.Disposable {
    return new vscode.Disposable(() => undefined);
  }

  readDirectory(): [string, vscode.FileType][] {
    return [];
  }

  createDirectory(): void {
    throw vscode.FileSystemError.NoPermissions();
  }

  writeFile(): void {
    throw vscode.FileSystemError.NoPermissions();
  }

  delete(): void {
    throw vscode.FileSystemError.NoPermissions();
  }

  rename(): void {
    throw vscode.FileSystemError.NoPermissions();
  }

  private lookup(uri: vscode.Uri): { data: Uint8Array; mtime: number } {
    const file = this.files.get(uri.path);
    if (!file) throw vscode.FileSystemError.FileNotFound(uri);
    return file;
  }
}

export function registerInspectCommands(): vscode.Disposable {
  const documents = new InspectedCertificates();
  const open = async (ders: Uint8Array[], name: string): Promise<vscode.Uri> => {
    const uri = documents.add(name.replace(/[^A-Za-z0-9._-]+/g, "-"), certificatesPem(ders));
    await vscode.commands.executeCommand("vscode.openWith", uri, CertEditorProvider.viewType);
    return uri;
  };
  return vscode.Disposable.from(
    vscode.workspace.registerFileSystemProvider(INSPECT_SCHEME, documents, { isCaseSensitive: true, isReadonly: true }),
    vscode.commands.registerCommand("certview.inspectSelection", () => inspectSelection(open)),
    vscode.commands.registerCommand("certview.inspectCertificates", (base64Ders: unknown, name: unknown) => {
      const ders = Array.isArray(base64Ders)
        ? base64Ders.slice(0, MAX_CERTIFICATES).filter((der): der is string => typeof der === "string").map(der => new Uint8Array(Buffer.from(der, "base64"))).filter(isX509Der)
        : [];
      return ders.length > 0 ? open(ders, typeof name === "string" && name ? name : "certificate") : undefined;
    })
  );
}

async function inspectSelection(open: (ders: Uint8Array[], name: string) => Promise<vscode.Uri>): Promise<vscode.Uri | undefined> {
  const editor = vscode.window.activeTextEditor;
  const selected = editor ? editor.selections.map(selection => editor.document.getText(selection)).join("\n").trim() : "";
  const source = selected ? "selection" : "clipboard";
  const text = selected || await vscode.env.clipboard.readText();
  if (!text.trim()) {
    vscode.window.showWarningMessage("CertView: Select a certificate (PEM, base64 DER or a base64 Secret value) or copy one to the clipboard.");
    return undefined;
  }
  let ders: Uint8Array[];
  try {
    ders = decodeCertificateText(text);
  } catch (error) {
    vscode.window.showErrorMessage(`CertView: ${error instanceof Error ? error.message : String(error)}`);
    return undefined;
  }
  if (ders.length === 0) {
    vscode.window.showWarningMessage(`CertView: No X.509 certificate found in the ${source}.`);
    return undefined;
  }
  return open(ders, source);
}
