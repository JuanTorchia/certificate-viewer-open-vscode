import * as path from "path";
import { CertificateInfo } from "../models/certificate";
import { splitPemBlocks } from "../parsers/pemParser";
import { getCertDisplayName, subjectToString } from "../utils/formatters";

/** PEM text with one CERTIFICATE block per distinct certificate (by SHA-256). Never includes keys. */
export function certificatesToPem(certs: CertificateInfo[]): string {
  const seen = new Set<string>();
  const blocks: string[] = [];
  for (const cert of certs) {
    if (seen.has(cert.fingerprints.sha256)) continue;
    seen.add(cert.fingerprints.sha256);
    const block = splitPemBlocks(cert.pem).find(candidate => candidate.type === "CERTIFICATE");
    if (!block) continue;
    const body = block.base64.match(/.{1,64}/g)!.join("\n");
    blocks.push(`-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`);
  }
  return blocks.join("");
}

/** `name`, or `name-2`, `name-3`… so that none of `dir/<result><ext>` exists. Tools never overwrite files. */
export async function nextFreeBaseName(dir: string, baseName: string, exts: string[], exists: (candidate: string) => PromiseLike<boolean>): Promise<string> {
  for (let n = 1; ; n++) {
    const candidate = n === 1 ? baseName : `${baseName}-${n}`;
    const taken = await Promise.all(exts.map(ext => exists(path.join(dir, `${candidate}${ext}`))));
    if (!taken.some(Boolean)) return candidate;
  }
}

export interface ComparisonRow {
  field: string;
  left: string;
  right: string;
  differs: boolean;
}

/** The viewer card's fields, side by side. */
export function compareCertificates(left: CertificateInfo, right: CertificateInfo): ComparisonRow[] {
  return comparisonFields(left).map(([field, value], index) => {
    const other = comparisonFields(right)[index][1];
    return { field, left: value, right: other, differs: value !== other };
  });
}

function comparisonFields(cert: CertificateInfo): Array<[string, string]> {
  return [
    ["Subject", subjectToString(cert.subject)],
    ["Issuer", subjectToString(cert.issuer)],
    ["Serial Number", cert.serialNumber],
    ["Version", `v${cert.version}`],
    ["Not Before", cert.validity.notBefore.toISOString()],
    ["Not After", cert.validity.notAfter.toISOString()],
    ["Subject Alternative Names", cert.subjectAltNames.map(san => `${san.type.toUpperCase()}:${san.value}`).join(", ")],
    ["Public Key", cert.publicKeyDisplay],
    ["Signature Algorithm", cert.signatureAlgorithm],
    ["Key Usage", cert.keyUsage.join(", ")],
    ["Extended Key Usage", cert.extendedKeyUsage.join(", ")],
    ["CA", cert.isCA ? "Yes" : "No"],
    ["Self-Signed", cert.isSelfSigned ? "Yes" : "No"],
    ["SHA-1", cert.fingerprints.sha1],
    ["SHA-256", cert.fingerprints.sha256],
  ];
}

/**
 * One "Field: value" line per row, so VS Code's diff editor highlights the differing fields.
 * Both sides list the same fields in the same order.
 */
export function comparisonText(cert: CertificateInfo, rows: ComparisonRow[], side: "left" | "right"): string {
  return [`# ${getCertDisplayName(cert.subject, cert.serialNumber)}`, "", ...rows.map(row => `${row.field}: ${row[side] || "-"}`), ""].join("\n");
}
