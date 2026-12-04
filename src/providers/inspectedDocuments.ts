import * as vscode from "vscode";
import { ChainConnection } from "../tools/hostChain";

export const INSPECT_SCHEME = "certview-inspect";
const MAX_KEPT_DOCUMENTS = 50;

/**
 * Read-only in-memory PEM files, so certificates found in text open in the regular viewer
 * without writing anything to disk. They only ever hold CERTIFICATE blocks.
 */
class InspectedCertificates implements vscode.FileSystemProvider {
  private readonly files = new Map<string, { data: Uint8Array; mtime: number; connection?: ChainConnection }>();
  private next = 0;
  private readonly changes = new vscode.EventEmitter<vscode.FileChangeEvent[]>();
  readonly onDidChangeFile = this.changes.event;

  add(name: string, pem: string, connection?: ChainConnection): vscode.Uri {
    const uri = vscode.Uri.from({ scheme: INSPECT_SCHEME, path: `/${++this.next}/${name}.pem` });
    this.files.set(uri.path, { data: Buffer.from(pem, "utf8"), mtime: Date.now(), connection });
    if (this.files.size > MAX_KEPT_DOCUMENTS) this.files.delete(this.files.keys().next().value!);
    return uri;
  }

  /** The TLS connection a fetched chain came from; undefined for certificates found in text. */
  connection(uri: vscode.Uri): ChainConnection | undefined {
    return uri.scheme === INSPECT_SCHEME ? this.files.get(uri.path)?.connection : undefined;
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

export const inspectedCertificates = new InspectedCertificates();

/** Writes an inspected document's certificates to a PEM file the user picks, or to `target` when given. */
export async function saveInspectedAsPem(uri: vscode.Uri, target?: vscode.Uri): Promise<vscode.Uri | undefined> {
  const data = inspectedCertificates.readFile(uri);
  const fileName = uri.path.slice(uri.path.lastIndexOf("/") + 1);
  const folder = vscode.workspace.workspaceFolders?.[0]?.uri;
  const destination = target ?? await vscode.window.showSaveDialog({
    defaultUri: folder ? vscode.Uri.joinPath(folder, fileName) : undefined,
    filters: { "PEM bundle": ["pem", "crt"] },
    saveLabel: "Save PEM bundle",
    title: "Save certificate chain as PEM bundle",
  });
  if (!destination) return undefined;
  await vscode.workspace.fs.writeFile(destination, data);
  const count = (Buffer.from(data).toString("utf8").match(/-----BEGIN CERTIFICATE-----/g) ?? []).length;
  void vscode.window.showInformationMessage(`CertView: Saved ${count === 1 ? "1 certificate" : `${count} certificates`} to ${vscode.workspace.asRelativePath(destination)}.`);
  return destination;
}
