import * as vscode from "vscode";
import { findViewablePemHeader } from "../parsers/pemParser";

/**
 * Offers "Open in CertView" above certificates, CSRs and CRLs in text editors, so a certificate
 * saved as .txt, .key or without an extension is recognised from its content.
 */
export class OpenByContentCodeLensProvider implements vscode.CodeLensProvider {
  provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    const line = findViewablePemHeader(document.getText());
    if (line === undefined) return [];
    return [new vscode.CodeLens(new vscode.Range(line, 0, line, 0), {
      title: "$(shield) Open in CertView",
      tooltip: "Show this certificate, CSR or CRL in the CertView viewer",
      command: "certview.openCertificate",
      arguments: [document.uri],
    })];
  }

  static register(): vscode.Disposable {
    return vscode.languages.registerCodeLensProvider([{ scheme: "file" }, { scheme: "vscode-remote" }], new OpenByContentCodeLensProvider());
  }
}
