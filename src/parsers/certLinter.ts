import * as crypto from "crypto";
import { CertificateExtension, CertificateFinding, CertificateInfo, CertificateSubject } from "../models/certificate";
import { issuerIndexes, isSingleChain } from "./certificateRelations";
import { p256CaFinding, publicP256CaDependencies } from "./chromeP256";

export interface CertificateLintInput {
  x509: Pick<crypto.X509Certificate, "serialNumber" | "validFrom" | "validTo" | "subjectAltName" | "ca">;
  subject: CertificateSubject;
  keyUsage: string[];
  extendedKeyUsage: string[];
  extensions: CertificateExtension[];
  basicConstraints?: { ca: boolean; pathLenConstraint?: number };
  publicKeyAlgorithm: string;
  publicKeySize?: number;
  signatureAlgorithm: string;
}

export function validateCertificate(input: CertificateLintInput): CertificateFinding[] {
  const findings: CertificateFinding[] = [];
  const now = Date.now();
  const negativeSerial = input.x509.serialNumber.startsWith("-");
  const serialHex = input.x509.serialNumber.replace(/^-/, "");
  const serialBytes = Buffer.from(serialHex.length % 2 ? `0${serialHex}` : serialHex, "hex");
  const subjectEmpty = Object.values(input.subject).every(value => value === undefined || (Array.isArray(value) && value.length === 0));
  const sanExtension = extensionByOid(input.extensions, "2.5.29.17");
  const basicConstraintsExtension = extensionByOid(input.extensions, "2.5.29.19");
  const nameConstraintsExtension = extensionByOid(input.extensions, "2.5.29.30");
  const aiaExtension = extensionByOid(input.extensions, "1.3.6.1.5.5.7.1.1");
  const crlDistributionPointsExtension = extensionByOid(input.extensions, "2.5.29.31");
  const freshestCrlExtension = extensionByOid(input.extensions, "2.5.29.46");

  if (!input.x509.serialNumber || serialBytes.length === 0) findings.push({ severity: "error", message: "Certificate serial number is empty.", rfc: "RFC 5280 §4.1.2.2" });
  if (negativeSerial) findings.push({ severity: "error", message: "Certificate serial number is negative; it must be a positive integer.", rfc: "RFC 5280 §4.1.2.2" });
  if (serialBytes.length > 20) findings.push({ severity: "warning", message: `Certificate serial number is ${serialBytes.length} octets; conforming CAs must not use serial numbers longer than 20 octets.`, rfc: "RFC 5280 §4.1.2.2" });
  if (new Date(input.x509.validTo).getTime() < now) findings.push({ severity: "error", message: "Certificate is expired.", rfc: "RFC 5280 §4.1.2.5" });
  if (new Date(input.x509.validFrom).getTime() > now) findings.push({ severity: "error", message: "Certificate is not yet valid.", rfc: "RFC 5280 §4.1.2.5" });
  if (new Date(input.x509.validFrom).getTime() > new Date(input.x509.validTo).getTime()) findings.push({ severity: "error", message: "Certificate notBefore is after notAfter.", rfc: "RFC 5280 §4.1.2.5" });
  if (!input.subject.commonName && !input.x509.subjectAltName) findings.push({ severity: "warning", message: "Certificate has neither subject CN nor SAN.", rfc: "RFC 5280 §4.1.2.6, §4.2.1.6" });
  if (subjectEmpty && !sanExtension) findings.push({ severity: "error", message: "Certificate subject is empty but subjectAltName is absent.", rfc: "RFC 5280 §4.1.2.6, §4.2.1.6" });
  if (subjectEmpty && sanExtension && !sanExtension.critical) findings.push({ severity: "error", message: "subjectAltName must be critical when the subject distinguished name is empty.", rfc: "RFC 5280 §4.2.1.6" });
  if (!subjectEmpty && sanExtension?.critical) findings.push({ severity: "warning", message: "subjectAltName should be noncritical when the subject distinguished name is present.", rfc: "RFC 5280 §4.2.1.6" });
  if (safeCA(input.x509) && !input.basicConstraints?.ca) findings.push({ severity: "error", message: "Certificate is treated as a CA but Basic Constraints CA=true was not decoded.", rfc: "RFC 5280 §4.2.1.9" });
  if (input.basicConstraints?.ca && !basicConstraintsExtension?.critical) findings.push({ severity: "warning", message: "CA Basic Constraints should be marked critical.", rfc: "RFC 5280 §4.2.1.9" });
  if (input.basicConstraints && !input.basicConstraints.ca && input.basicConstraints.pathLenConstraint !== undefined) findings.push({ severity: "error", message: "Basic Constraints pathLenConstraint is present while CA=false.", rfc: "RFC 5280 §4.2.1.9" });
  if (input.basicConstraints?.ca && input.basicConstraints.pathLenConstraint === 0) findings.push({ severity: "info", message: "Basic Constraints pathLenConstraint=0 means this CA may issue end-entity certificates but not subordinate CA certificates.", rfc: "RFC 5280 §4.2.1.9" });
  if (input.basicConstraints?.pathLenConstraint !== undefined && !input.keyUsage.includes("keyCertSign")) findings.push({ severity: "warning", message: "Basic Constraints pathLenConstraint is present but keyCertSign is not asserted.", rfc: "RFC 5280 §4.2.1.9" });
  if (input.basicConstraints?.ca && !input.keyUsage.includes("keyCertSign")) findings.push({ severity: "warning", message: "CA certificate lacks keyCertSign key usage.", rfc: "RFC 5280 §4.2.1.3, §4.2.1.9" });
  if (!input.basicConstraints?.ca && input.keyUsage.includes("keyCertSign")) findings.push({ severity: "warning", message: "End-entity certificate includes keyCertSign.", rfc: "RFC 5280 §4.2.1.3" });
  if (input.keyUsage.includes("encipherOnly") && !input.keyUsage.includes("keyAgreement")) findings.push({ severity: "error", message: "encipherOnly is meaningful only when keyAgreement is asserted.", rfc: "RFC 5280 §4.2.1.3" });
  if (input.keyUsage.includes("decipherOnly") && !input.keyUsage.includes("keyAgreement")) findings.push({ severity: "error", message: "decipherOnly is meaningful only when keyAgreement is asserted.", rfc: "RFC 5280 §4.2.1.3" });
  if (hasAnyExtendedKeyUsage(input.extendedKeyUsage) && input.extendedKeyUsage.length > 1) findings.push({ severity: "warning", message: "anyExtendedKeyUsage appears with specific extended key usages.", rfc: "RFC 5280 §4.2.1.12" });
  if (nameConstraintsExtension && !nameConstraintsExtension.critical) findings.push({ severity: "error", message: "Name Constraints must be marked critical.", rfc: "RFC 5280 §4.2.1.10" });
  if (nameConstraintsExtension && !input.basicConstraints?.ca) findings.push({ severity: "warning", message: "Name Constraints is present on a certificate that is not marked as a CA.", rfc: "RFC 5280 §4.2.1.10" });
  if (aiaExtension?.critical) findings.push({ severity: "error", message: "Authority Information Access must be noncritical.", rfc: "RFC 5280 §4.2.2.1" });
  if (crlDistributionPointsExtension?.critical) findings.push({ severity: "warning", message: "CRL Distribution Points should be noncritical.", rfc: "RFC 5280 §4.2.1.13" });
  if (freshestCrlExtension?.critical) findings.push({ severity: "error", message: "Freshest CRL must be noncritical.", rfc: "RFC 5280 §4.2.1.15" });
  if (hasServerAuth(input.extendedKeyUsage) && !input.basicConstraints?.ca && !input.x509.subjectAltName) findings.push({ severity: "warning", message: "TLS server certificate should include DNS/IP subjectAltName.", rfc: "RFC 6125 §6.4.4" });
  if (/MD5|SHA1|SHA-1/i.test(input.signatureAlgorithm)) findings.push({ severity: "warning", message: `Weak signature algorithm: ${input.signatureAlgorithm}.`, rfc: "RFC 5280 §4.1.1.2" });
  if (input.publicKeyAlgorithm.startsWith("RSA") && input.publicKeySize !== undefined && input.publicKeySize < 2048) findings.push({ severity: "warning", message: `RSA public key is ${input.publicKeySize} bits; 2048 bits or larger is recommended.`, rfc: "NIST SP 800-131A" });
  for (const oid of duplicateExtensionOids(input.extensions)) findings.push({ severity: "error", message: `Duplicate extension OID ${oid}.`, rfc: "RFC 5280 §4.2" });
  for (const ext of input.extensions) {
    if (ext.oid === "unknown") findings.push({ severity: "info", message: `Unrecognized extension: ${ext.name}.`, rfc: "RFC 5280 §4.2" });
    if (ext.critical && ext.name === ext.oid) findings.push({ severity: "warning", message: `Critical extension ${ext.oid} is not decoded by name; relying parties must understand it.`, rfc: "RFC 5280 §4.2" });
  }
  return findings;
}

export interface ChainFindingOptions {
  /** Public trust anchors for the Chrome P-256 CA check; Node's bundled roots by default. */
  anchors?: readonly string[];
  now?: number;
}

export function addChainFindings(certs: CertificateInfo[], { anchors, now }: ChainFindingOptions = {}): void {
  for (const dependency of publicP256CaDependencies(certs.map(cert => cert.pem), anchors)) certs[dependency.index].findings.push(p256CaFinding(dependency, now));
  if (certs.length < 2) return;
  const issuers = issuerIndexes(certs);
  const singleChain = isSingleChain(issuers);
  certs.forEach((child, index) => {
    const issuerIndex = issuers[index];
    if (issuerIndex === undefined) return;
    const issuer = certs[issuerIndex];
    // Bundles and keystores hold several chains in any order; only a file with a single chain has an expected one.
    if (singleChain && issuerIndex !== index + 1) child.findings.push({ severity: "warning", message: "The next certificate in the file is not the issuer of this certificate.", rfc: "RFC 5280 §6" });
    if (!issuer.isCA) child.findings.push({ severity: "error", message: "Issuer certificate is not marked as a CA.", rfc: "RFC 5280 §4.2.1.9, §6" });
    if (!issuer.keyUsage.includes("keyCertSign")) child.findings.push({ severity: "warning", message: "Issuer certificate lacks keyCertSign key usage.", rfc: "RFC 5280 §4.2.1.3, §6" });
    // RFC 5280 does not require nesting; path validation only needs every certificate valid at the time of use.
    if (child.validity.notAfter > issuer.validity.notAfter) child.findings.push({ severity: "info", message: `Certificate outlives its issuer in this file: paths through that issuer stop validating when it expires on ${issuer.validity.notAfter.toISOString().slice(0, 10)}.`, rfc: "RFC 5280 §6.1.3" });
  });
  subordinateCaCounts(certs, issuers).forEach((subordinateCaCount, index) => {
    const pathLenConstraint = certs[index].basicConstraints?.pathLenConstraint;
    if (pathLenConstraint !== undefined && subordinateCaCount > pathLenConstraint) certs[index].findings.push({ severity: "error", message: `Path length constraint ${pathLenConstraint} is exceeded by ${subordinateCaCount} subordinate CA certificate(s).`, rfc: "RFC 5280 §4.2.1.9, §6" });
  });
}

/** For each certificate, the most CA certificates found below it on one path of the file. */
function subordinateCaCounts(certs: CertificateInfo[], issuers: (number | undefined)[]): number[] {
  const counts = certs.map(() => 0);
  certs.forEach((_, start) => {
    const seen = new Set<number>();
    let below = 0;
    for (let index: number | undefined = start; index !== undefined && !seen.has(index); index = issuers[index]) {
      seen.add(index);
      counts[index] = Math.max(counts[index], below);
      if (certs[index].isCA) below++;
    }
  });
  return counts;
}

export function safeCA(x509: Pick<crypto.X509Certificate, "ca">): boolean {
  try { return x509.ca; } catch { return false; }
}

function hasServerAuth(extendedKeyUsage: string[]): boolean {
  return extendedKeyUsage.includes("serverAuth") || extendedKeyUsage.includes("1.3.6.1.5.5.7.3.1") || extendedKeyUsage.includes("TLS Web Server Authentication");
}

function hasAnyExtendedKeyUsage(extendedKeyUsage: string[]): boolean {
  return extendedKeyUsage.includes("anyExtendedKeyUsage") || extendedKeyUsage.includes("2.5.29.37.0") || extendedKeyUsage.includes("Any Extended Key Usage");
}

function extensionByOid(extensions: CertificateExtension[], oid: string): CertificateExtension | undefined {
  return extensions.find(ext => ext.oid === oid);
}

function duplicateExtensionOids(extensions: CertificateExtension[]): string[] {
  const counts = new Map<string, number>();
  for (const ext of extensions) counts.set(ext.oid, (counts.get(ext.oid) ?? 0) + 1);
  return Array.from(counts.entries()).filter(([oid, count]) => oid !== "unknown" && count > 1).map(([oid]) => oid);
}
