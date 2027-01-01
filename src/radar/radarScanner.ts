import { ParsedDocument } from "../models/parsedDocument";
import { CertificateInfo } from "../models/certificate";
import { isKeystoreContent, isKeystoreFile, isKeystorePasswordError, openKeystore } from "../parsers/keystoreDocument";
import { MAX_INPUT_BYTES } from "../parsers/limits";
import { decodePemText, isPemContent } from "../parsers/pemParser";
import { keystoreVaultKey, PasswordVault, unlockKeystore } from "../utils/keystoreUnlock";
import { inspectCertificates, inspectPemChainOrder, RadarFinding } from "./radarRules";
import { RevocationResult } from "../revocation/revocationChecker";
import { isShortLivedSubscriber } from "../models/publicTlsLifetime";
import { getCertDisplayName } from "../utils/formatters";

export interface RadarFile {
  uri: string;
  fsPath: string;
}

export interface RadarFileFindings {
  file: RadarFile;
  findings: RadarFinding[];
}

export interface RadarScanResult {
  files: RadarFileFindings[];
  scanned: number;
  skippedLarge: number;
  failed: number;
}

export interface RadarScanDependencies {
  stat(uri: string): PromiseLike<{ size: number }>;
  readFile(uri: string): PromiseLike<Uint8Array>;
  /** Parses a non-keystore file; the extension passes its parsed-document cache. */
  parse(uri: string, fsPath: string): PromiseLike<ParsedDocument>;
  /** Parses a keystore's public certificates; the extension passes its lint worker. */
  parseCertificates(pems: string[], fsPath: string): PromiseLike<ParsedDocument>;
  vault: PasswordVault;
  warningDays: number;
  clientAuthNotice?: boolean;
  isCancelled?(): boolean;
  checkRevocation?(certificates: CertificateInfo[]): Promise<RevocationResult[]>;
}

/**
 * Scans files for Radar findings. Keystores are read only with a remembered or empty password;
 * nothing prompts. Files over the parser limit are skipped and counted.
 */
export async function scanForRadar(files: RadarFile[], deps: RadarScanDependencies): Promise<RadarScanResult> {
  const result: RadarScanResult = { files: [], scanned: 0, skippedLarge: 0, failed: 0 };
  for (const file of files) {
    if (deps.isCancelled?.()) break;
    try {
      if ((await deps.stat(file.uri)).size > MAX_INPUT_BYTES) {
        result.skippedLarge++;
        continue;
      }
      const findings = await scanFile(file, deps);
      result.scanned++;
      if (findings.length) result.files.push({ file, findings });
    } catch {
      result.failed++;
    }
  }
  return result;
}

async function scanFile(file: RadarFile, deps: RadarScanDependencies): Promise<RadarFinding[]> {
  const raw = isKeystoreFile(file.fsPath) ? await deps.readFile(file.uri) : undefined;
  if (raw && isKeystoreContent(file.fsPath, raw)) {
    const unlocked = await unlockKeystore({
      open: password => openKeystore(raw, password),
      isPasswordError: isKeystorePasswordError,
      vault: deps.vault,
      vaultKey: keystoreVaultKey(file.uri),
    });
    if (!unlocked) {
      return [{ severity: "info", kind: "keystore-locked", message: "Password-protected keystore not scanned. Open it and choose Remember to include it." }];
    }
    const certs = certificatesOf(await deps.parseCertificates(unlocked.value.pems, file.fsPath));
    return [...inspectCertificates(certs, deps.warningDays, { clientAuthNotice: deps.clientAuthNotice }), ...await revocationFindings(certs, deps)];
  }

  const parsed = await deps.parse(file.uri, file.fsPath);
  const certs = certificatesOf(parsed);
  const findings = inspectCertificates(certs, deps.warningDays, { clientAuthNotice: deps.clientAuthNotice });
  findings.push(...await revocationFindings(certs, deps));
  if (certs.length > 1) {
    const text = decodePemText(await deps.readFile(file.uri));
    if (isPemContent(text)) findings.push(...inspectPemChainOrder(text));
  }
  return findings;
}

async function revocationFindings(certs: CertificateInfo[], deps: RadarScanDependencies): Promise<RadarFinding[]> {
  if (!deps.checkRevocation || certs.length === 0) return [];
  const checked = await deps.checkRevocation(certs);
  return checked.map((item, index) => ({
    severity: item.status === "revoked" ? "error" : item.status === "unknown" && !(item.method === "none" && isShortLivedSubscriber(certs[index])) ? "warning" : "info",
    kind: item.status === "revoked" ? "revoked" : item.status === "good" ? "revocation-good" : "revocation-unknown",
    certificate: getCertDisplayName(certs[index].subject, certs[index].serialNumber),
    message: `${item.method}: ${item.status.toUpperCase()} — ${item.detail}`,
  }));
}

function certificatesOf(parsed: ParsedDocument): CertificateInfo[] {
  if (parsed.type === "certificates") return parsed.items;
  if (parsed.type === "bundle") return parsed.certificates;
  return [];
}

export function summarizeRadar(result: RadarScanResult): { expired: number; expiring: number; total: number } {
  const all = result.files.flatMap(file => file.findings);
  return {
    expired: all.filter(finding => finding.kind === "expired").length,
    expiring: all.filter(finding => finding.kind === "expiring").length,
    total: all.length,
  };
}

/** Status line for the Radar view, e.g. "3 findings in 12 files · 1 skipped (larger than 5 MB)". */
export function describeRadarScan(result: RadarScanResult, limitedTo?: number): string {
  const { total } = summarizeRadar(result);
  const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? "" : "s"}`;
  const parts = [`${plural(total, "finding")} in ${plural(result.scanned, "file")}`];
  if (result.skippedLarge) parts.push(`${result.skippedLarge} skipped (larger than ${MAX_INPUT_BYTES / 1024 / 1024} MB)`);
  if (result.failed) parts.push(`${result.failed} could not be read`);
  if (limitedTo !== undefined) parts.push(`scan limited to ${limitedTo} files`);
  return parts.join(" · ");
}
