import * as net from "net";
import * as vscode from "vscode";
import { certificatesPem, decodeCertificateText, isX509Der } from "../parsers/certificateText";
import { MAX_CERTIFICATES } from "../parsers/limits";
import { CertEditorProvider } from "./certEditorProvider";
import { INSPECT_SCHEME, inspectedCertificates, saveInspectedAsPem } from "./inspectedDocuments";
import { ChainConnection, fetchCertificateChain, HostTarget, parseHostTarget } from "../tools/hostChain";

export function registerInspectCommands(): vscode.Disposable {
  const documents = inspectedCertificates;
  const open = async (ders: Uint8Array[], name: string, connection?: ChainConnection): Promise<vscode.Uri> => {
    const uri = documents.add(name.replace(/[^A-Za-z0-9._-]+/g, "-"), certificatesPem(ders), connection);
    await vscode.commands.executeCommand("vscode.openWith", uri, CertEditorProvider.viewType);
    return uri;
  };
  return vscode.Disposable.from(
    vscode.workspace.registerFileSystemProvider(INSPECT_SCHEME, documents, { isCaseSensitive: true, isReadonly: true }),
    vscode.commands.registerCommand("certview.inspectSelection", () => inspectSelection(open)),
    vscode.commands.registerCommand("certview.fetchChain", (target?: unknown, servername?: unknown) => fetchChain(open, target, servername)),
    vscode.commands.registerCommand("certview.saveAsPemBundle", (uri?: vscode.Uri, target?: vscode.Uri) => {
      const source = uri ?? activeInspectedUri();
      return source ? saveInspectedAsPem(source, target) : undefined;
    }),
    vscode.commands.registerCommand("certview.inspectCertificates", (base64Ders: unknown, name: unknown) => {
      const ders = Array.isArray(base64Ders)
        ? base64Ders.slice(0, MAX_CERTIFICATES).filter((der): der is string => typeof der === "string").map(der => new Uint8Array(Buffer.from(der, "base64"))).filter(isX509Der)
        : [];
      return ders.length > 0 ? open(ders, typeof name === "string" && name ? name : "certificate") : undefined;
    })
  );
}

async function inspectSelection(open: OpenInspected): Promise<vscode.Uri | undefined> {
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
    vscode.window.showErrorMessage(`CertView: ${errorMessage(error)}`);
    return undefined;
  }
  if (ders.length === 0) {
    vscode.window.showWarningMessage(`CertView: No X.509 certificate found in the ${source}.`);
    return undefined;
  }
  return open(ders, source);
}

type OpenInspected = (ders: Uint8Array[], name: string, connection?: ChainConnection) => Promise<vscode.Uri>;

/** Prompts for host[:port] and SNI name unless a target is passed (programmatic use). */
async function fetchChain(open: OpenInspected, target?: unknown, servername?: unknown): Promise<vscode.Uri | undefined> {
  let host: HostTarget;
  let sni: string | undefined;
  if (typeof target === "string") {
    try {
      host = parseHostTarget(target);
    } catch (error) {
      vscode.window.showErrorMessage(`CertView: ${errorMessage(error)}`);
      return undefined;
    }
    sni = typeof servername === "string" ? servername : undefined;
  } else {
    const input = await vscode.window.showInputBox({
      title: "Fetch Certificate Chain from Host (1/2)",
      prompt: "Host and optional port; the port defaults to 443.",
      placeHolder: "example.com or example.com:8443",
      ignoreFocusOut: true,
      validateInput: value => {
        try {
          parseHostTarget(value);
          return undefined;
        } catch (error) {
          return errorMessage(error);
        }
      },
    });
    if (input === undefined) return undefined;
    host = parseHostTarget(input);
    const name = await vscode.window.showInputBox({
      title: "Fetch Certificate Chain from Host (2/2)",
      prompt: "Server name (SNI) to send and check against the certificate. Leave empty to use the host.",
      value: net.isIP(host.host) ? "" : host.host,
      ignoreFocusOut: true,
    });
    if (name === undefined) return undefined;
    sni = name;
  }

  const label = `${net.isIPv6(host.host) ? `[${host.host}]` : host.host}:${host.port}`;
  try {
    const { ders, ...result } = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `CertView: Fetching the certificate chain from ${label}...`, cancellable: true },
      (_progress, token) => {
        const controller = new AbortController();
        token.onCancellationRequested(() => controller.abort());
        return fetchCertificateChain({ ...host, servername: sni, signal: controller.signal });
      }
    );
    return await open(ders.slice(0, MAX_CERTIFICATES), `${host.host}-${host.port}`, { ...result, ...host, fetchedAt: new Date().toISOString() });
  } catch (error) {
    vscode.window.showErrorMessage(`CertView: ${errorMessage(error)}`);
    return undefined;
  }
}

function activeInspectedUri(): vscode.Uri | undefined {
  const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
  return input instanceof vscode.TabInputCustom && input.uri.scheme === INSPECT_SCHEME ? input.uri : undefined;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
