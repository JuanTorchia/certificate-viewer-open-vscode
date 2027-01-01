import * as vscode from "vscode";
import * as crypto from "crypto";
import { ParsedDocument } from "../models/parsedDocument";
import { CertificateInfo, getCertificateStatus, summarizeValidity } from "../models/certificate";
import { CsrInfo } from "../parsers/csrParser";
import { describeValidity, formatDate, formatRelativeExpiry, getCertDisplayName } from "../utils/formatters";
import { issuerIndexes } from "../parsers/certificateRelations";
import { BundleReview } from "../parsers/bundleReview";
import { ChainConnection } from "../tools/hostChain";
import { publicTlsLifetime } from "../models/publicTlsLifetime";
import { RevocationResult } from "../revocation/revocationChecker";
import { REPOSITORY_URL } from "../utils/ratingPrompt";

export function buildWebviewHtml(
  webview: vscode.Webview,
  extensionUri: vscode.Uri,
  doc: ParsedDocument,
  warningDays: number,
  review?: BundleReview,
  connection?: ChainConnection,
  revocation?: RevocationResult[]
): string {
  const scriptUri = webview.asWebviewUri(
    vscode.Uri.joinPath(extensionUri, "media", "webview.js")
  );
  const nonce = getNonce();
  const payload = { ...buildPayload(doc, warningDays, revocation), bundleReview: serializeBundleReview(review), connection: serializeConnection(connection) };

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy"
    content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
  <meta name="viewport" content="width=device-width,initial-scale=1.0">
  <title>CertView</title>
  <style nonce="${nonce}">
    *{box-sizing:border-box;margin:0;padding:0}
    body{font-family:var(--vscode-font-family,system-ui,-apple-system,"Segoe UI",sans-serif);font-size:var(--vscode-font-size,13px);
         color:var(--vscode-foreground,#d4d4d4);background:var(--vscode-editor-background,#1e1e1e);padding:16px}
    .tabs{display:flex;gap:4px;border-bottom:1px solid var(--vscode-panel-border,#3c3c3c);margin-bottom:12px;padding-bottom:4px}
    .tab{background:none;border:none;color:var(--vscode-foreground,#d4d4d4);cursor:pointer;padding:4px 12px;
         border-radius:4px 4px 0 0;opacity:.6;font-size:var(--vscode-font-size,13px)}
    .tab.active{opacity:1;background:var(--vscode-tab-activeBackground,#252526);
                border-bottom:2px solid var(--vscode-focusBorder,#007fd4)}
    .panel{display:none}.panel.active{display:block}
    .banner{padding:8px 12px;border-radius:6px;margin-bottom:12px;font-weight:600}
    .banner.ok  {background:rgba(0,200,100,.15);color:#4ec994}
    .banner.warn{background:rgba(255,180,0,.15);color:#e5a500}
    .banner.err {background:rgba(220,50,50,.15);color:#f14c4c}
    .banner.info{background:rgba(100,150,255,.15);color:#82b1ff}
    .asn1{margin:8px 0;padding:8px 12px;border:1px solid var(--vscode-panel-border,#3c3c3c);border-radius:6px;overflow:auto;max-height:480px;
          font-family:var(--vscode-editor-font-family,ui-monospace,SFMono-Regular,Consolas,monospace);font-size:.85em;white-space:pre}
    .bundle-review ul{margin:6px 0 0 18px;font-weight:400}
    .bundle-review .copy-btn{margin:8px 0 0}
    .connection ul{margin:6px 0 0 18px;font-weight:400}
    .connection .copy-btn{margin:8px 0 0}
    .chain-summary{border:1px solid var(--vscode-panel-border,#3c3c3c);border-radius:6px;margin-bottom:12px;overflow:hidden}
    .chain-head{display:flex;justify-content:space-between;gap:12px;align-items:start;padding:10px 12px;
                background:var(--vscode-sideBarSectionHeader-background,#2d2d30);border-bottom:1px solid var(--vscode-panel-border,#3c3c3c)}
    .chain-head h2{font-size:1em;margin-bottom:2px}
    .chain-head p,.chain-note,.chain-sub{color:var(--vscode-descriptionForeground,#9d9d9d);font-size:.85em}
    .chain-note{white-space:nowrap}
    .chain-row{display:grid;grid-template-columns:32px minmax(0,1fr) minmax(180px,.75fr);gap:8px;padding:8px 12px;
               border-bottom:1px solid var(--vscode-panel-border,#3c3c3c)}
    .chain-row:last-child{border-bottom:none}
    .chain-index{font-family:var(--vscode-editor-font-family,ui-monospace,SFMono-Regular,Consolas,monospace);color:var(--vscode-descriptionForeground,#9d9d9d)}
    .chain-role{margin-left:6px;color:var(--vscode-descriptionForeground,#9d9d9d);font-size:.85em}
    .chain-meta{display:flex;flex-direction:column;gap:3px;font-size:.85em}
    .chain-status{font-weight:700}.chain-status.valid{color:#4ec994}.chain-status.expired{color:#f14c4c}.chain-status.expiring-soon{color:#e5a500}.chain-status.not-yet-valid{color:#82b1ff}
    @media (max-width:560px){.chain-head{flex-direction:column}.chain-note{white-space:normal}.chain-row{grid-template-columns:32px minmax(0,1fr)}.chain-meta{grid-column:2}}
    details{border:1px solid var(--vscode-panel-border,#3c3c3c);border-radius:6px;margin-bottom:8px;overflow:hidden}
    summary{padding:8px 12px;background:var(--vscode-sideBarSectionHeader-background,#2d2d30);
            cursor:pointer;font-weight:600;font-size:.85em;text-transform:uppercase;letter-spacing:.04em;
            list-style:none}
    summary::-webkit-details-marker{display:none}
    details[open] summary{border-bottom:1px solid var(--vscode-panel-border,#3c3c3c)}
    .section-body{padding:4px 0}
    .row{display:grid;grid-template-columns:160px 1fr;gap:4px;padding:4px 12px;
         border-bottom:1px solid var(--vscode-panel-border,#3c3c3c)}
    .row:last-child{border-bottom:none}
    .lbl{color:var(--vscode-descriptionForeground,#9d9d9d);font-size:.9em;align-self:start;padding-top:1px}
    .val{font-family:var(--vscode-editor-font-family,ui-monospace,SFMono-Regular,Consolas,monospace);word-break:break-all;white-space:pre-wrap}
    .mono{font-family:var(--vscode-editor-font-family,ui-monospace,SFMono-Regular,Consolas,monospace)}
    .tags{display:flex;flex-wrap:wrap;gap:4px}
    .tag{padding:2px 8px;border-radius:12px;background:var(--vscode-badge-background,#4d4d4d);
         color:var(--vscode-badge-foreground,#fff);font-size:.8em}
    .copy-btn{margin-left:8px;padding:1px 6px;background:none;cursor:pointer;
               border:1px solid var(--vscode-panel-border,#3c3c3c);border-radius:4px;
               color:var(--vscode-foreground,#d4d4d4);font-size:.78em}
    .copy-btn:hover{background:var(--vscode-button-secondaryHoverBackground,#3a3d41)}
    .link-btn{margin-top:8px;background:none;border:none;
               color:var(--vscode-textLink-foreground,#3794ff);cursor:pointer;
              text-decoration:underline;font-size:.85em}
    .badge-type{display:inline-block;padding:3px 10px;border-radius:12px;
                 background:var(--vscode-badge-background,#4d4d4d);color:var(--vscode-badge-foreground,#fff);
                font-size:.78em;font-weight:700;letter-spacing:.05em;margin-bottom:12px}
    .error-card{padding:16px;border:1px solid rgba(220,50,50,.4);border-radius:6px;
                background:rgba(220,50,50,.08)}
    .error-title{font-weight:700;color:#f14c4c;margin-bottom:8px}
    .error-detail{font-family:var(--vscode-editor-font-family,ui-monospace,SFMono-Regular,Consolas,monospace);font-size:.85em;
                  white-space:pre-wrap;word-break:break-all;
                  color:var(--vscode-descriptionForeground,#9d9d9d)}
    .help{display:inline-flex;align-items:center;justify-content:center;margin-left:6px;width:14px;height:14px;border-radius:50%;
          border:1px solid var(--vscode-descriptionForeground,#9d9d9d);color:var(--vscode-descriptionForeground,#9d9d9d);font-size:10px;font-weight:700;position:relative}
    .help:hover::after,.help:focus::after{content:attr(data-help);position:absolute;z-index:10;left:18px;top:-4px;width:320px;
          padding:8px;border:1px solid var(--vscode-panel-border,#3c3c3c);border-radius:6px;background:var(--vscode-editorHoverWidget-background,#252526);
          color:var(--vscode-editorHoverWidget-foreground,#d4d4d4);box-shadow:0 2px 8px rgba(0,0,0,.35);font-size:12px;font-weight:400;line-height:1.35;text-transform:none;letter-spacing:normal}
    .project-links{margin-top:16px;color:var(--vscode-descriptionForeground,#9d9d9d);font-size:.85em}
    .project-links a{color:var(--vscode-textLink-foreground,#3794ff);text-decoration:none}
    .project-links a:hover,.project-links a:focus-visible{text-decoration:underline}
    .project-links a:focus-visible{outline:1px solid var(--vscode-focusBorder,#007fd4);outline-offset:2px}
  </style>
</head>
<body>
  <div id="__cv" data-payload="${escapeAttr(JSON.stringify(payload))}" style="display:none"></div>
  <div id="connection"></div>
  <div id="fileValidity"></div>
  <div id="bundleReview"></div>
  <div id="unreadable"></div>
  <div id="keystore"></div>
  <div id="app"></div>
  <footer class="project-links"><a href="${REPOSITORY_URL}/issues/new/choose">Report a problem</a> <span aria-hidden="true">·</span> <a href="${REPOSITORY_URL}">Star on GitHub</a></footer>
  <script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
}

// ── Payload builders ──────────────────────────────────────────────────────────

function serializeBundleReview(review: BundleReview | undefined): Record<string, unknown> | undefined {
  if (!review || review.findings.length === 0) return undefined;
  return {
    findings: review.findings.map(finding => ({ severity: finding.severity, code: finding.code, message: finding.message })),
    canReorder: review.reorderedText !== undefined,
  };
}

function serializeConnection(connection: ChainConnection | undefined): Record<string, unknown> | undefined {
  if (!connection) return undefined;
  const { host, port } = connection;
  return {
    target: `${host.includes(":") ? `[${host}]` : host}:${port}`,
    checkedName: connection.checkedName,
    trusted: connection.trusted,
    trustError: connection.trustError,
    hostnameMatch: connection.hostnameMatch,
    hostnameError: connection.hostnameError,
    protocol: [connection.protocol, connection.cipher].filter(Boolean).join(", "),
    fetchedAt: formatDate(new Date(connection.fetchedAt)),
  };
}

function serializeValidity(certs: CertificateInfo[], warningDays: number): Record<string, unknown> | undefined {
  const summary = summarizeValidity(certs, warningDays);
  return summary && { status: summary.status, message: describeValidity(summary, warningDays) };
}

function buildPayload(doc: ParsedDocument, warningDays: number, revocation?: RevocationResult[]): Record<string, unknown> {
  switch (doc.type) {
    case "certificates":
      return { type: "certificates", certs: serializeCerts(doc.items, warningDays, revocation), warningDays, keystore: doc.keystore, validity: serializeValidity(doc.items, warningDays), unreadable: doc.unreadable };
    case "bundle":
      return { type: "bundle", certs: serializeCerts(doc.certificates, warningDays, revocation), keys: doc.keys, warningDays, validity: serializeValidity(doc.certificates, warningDays), unreadable: doc.unreadable };
    case "csr":
      return { type: "csr", csrs: doc.items.map(serializeCsr) };
    case "crl":
      return { type: "crl", crl: { issuer: doc.issuer, thisUpdate: doc.thisUpdate, nextUpdate: doc.nextUpdate, revokedCount: doc.revokedCount, signatureAlgorithm: doc.signatureAlgorithm, crlNumber: doc.crlNumber, authorityKeyIdentifier: doc.authorityKeyIdentifier, fingerprints: doc.fingerprints } };
    case "keys":
      return { type: "keys", keys: doc.items };
    case "parameters":
      return { type: "parameters", parameters: doc.items };
    case "error":
      return { type: "error", message: doc.message, detail: doc.detail ?? "" };
  }
}

function serializeCsr(csr: CsrInfo): Record<string, unknown> {
  return {
    displayName: csr.subject.commonName ?? "Certificate Request",
    subject: {
      commonName: csr.subject.commonName,
      org: csr.subject.organization,
      ou: csr.subject.organizationalUnit,
      country: csr.subject.country,
      state: csr.subject.state,
      locality: csr.subject.locality,
      email: csr.subject.emailAddress,
    },
    pubKey: csr.publicKeyAlgorithm,
    pubKeyDisplay: csr.publicKeyDisplay,
    keySize: csr.publicKeySize,
    keyCurve: csr.publicKeyCurve,
    keyExponent: csr.publicKeyExponent,
    publicKeyPem: csr.publicKeyPem,
    spkiFingerprints: csr.spkiFingerprints,
    fingerprints: csr.fingerprints,
    sigAlg: csr.signatureAlgorithm,
    sans: csr.subjectAltNames,
    requestedExtensions: csr.requestedExtensions,
  };
}

function serializeCerts(certs: CertificateInfo[], warningDays: number, revocation?: RevocationResult[]): Record<string, unknown>[] {
  const issuers = issuerIndexes(certs);
  return certs.map((cert, index) => ({ ...serializeCert(cert, warningDays, revocation?.[index]), issuerIndex: issuers[index] }));
}

function serializeCert(cert: CertificateInfo, warningDays: number, revocation?: RevocationResult): Record<string, unknown> {
  const status = getCertificateStatus(cert, warningDays);
  const lifetime = publicTlsLifetime(cert);
  return {
    displayName: getCertDisplayName(cert.subject, cert.serialNumber),
    version: cert.version,
    serial: cert.serialNumber,
    subject: {
      commonName: cert.subject.commonNames?.join(", ") ?? cert.subject.commonName,
      org: cert.subject.organization,
      ou: cert.subject.organizationalUnit,
      country: cert.subject.country,
      state: cert.subject.state,
      locality: cert.subject.locality,
      email: cert.subject.emailAddress,
    },
    issuer: {
      commonName: cert.issuer.commonNames?.join(", ") ?? cert.issuer.commonName,
      org: cert.issuer.organization,
      ou: cert.issuer.organizationalUnit,
      country: cert.issuer.country,
      state: cert.issuer.state,
      locality: cert.issuer.locality,
      email: cert.issuer.emailAddress,
    },
    notBefore: formatDate(cert.validity.notBefore),
    notAfter: formatDate(cert.validity.notAfter),
    relExpiry: formatRelativeExpiry(cert.validity.notAfter),
    renewBefore: formatDate(lifetime.renewBefore),
    sc081: {
      publicWebPki: lifetime.publicWebPki,
      validityDays: lifetime.validityDays,
      maximumDays: lifetime.maximumDays,
      compliant: lifetime.compliant,
      nextMaximumDays: lifetime.nextReduction?.maximumDays,
      nextEffective: lifetime.nextReduction && formatDate(lifetime.nextReduction.effective),
    },
    revocation,
    status,
    sans: cert.subjectAltNames,
    keyUsage: cert.keyUsage,
    extKeyUsage: cert.extendedKeyUsage,
    extKeyUsageDetails: cert.extendedKeyUsageDetails,
    sha1: cert.fingerprints.sha1,
    sha256: cert.fingerprints.sha256,
    pubKey: cert.publicKeyAlgorithm,
    pubKeyDisplay: cert.publicKeyDisplay,
    keySize: cert.publicKeySize,
    keyCurve: cert.publicKeyCurve,
    keyExponent: cert.publicKeyExponent,
    sigAlg: cert.signatureAlgorithm,
    selfSigned: cert.isSelfSigned,
    isCA: cert.isCA,
    basicConstraints: cert.basicConstraints,
    nameConstraints: cert.nameConstraints,
    extensions: cert.extensions,
    publicKeyPem: cert.publicKeyPem,
    findings: cert.findings,
    lintReport: JSON.stringify({ subject: cert.subject.commonName, serial: cert.serialNumber, findings: cert.findings }, null, 2),
  };
}


function getNonce(): string {
  return crypto.randomBytes(16).toString("base64url");
}

function escapeAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}
