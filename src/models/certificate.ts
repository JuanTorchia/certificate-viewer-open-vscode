export interface CertificateSubject {
  /** The most specific (last) CN. */
  commonName?: string;
  /** Every CN in certificate order, set only when there is more than one. */
  commonNames?: string[];
  organization?: string[];
  organizationalUnit?: string[];
  country?: string[];
  state?: string[];
  locality?: string[];
  emailAddress?: string[];
  /** Every other attribute, such as serialNumber, DC or UID, in certificate order. */
  otherAttributes?: NameAttributeValues[];
}

export interface NameAttributeValues {
  oid: string;
  /** Short name for one-line text, such as DC, or the OID when the type is unknown. */
  keyword: string;
  label: string;
  values: string[];
}

export interface CertificateValidity {
  notBefore: Date;
  notAfter: Date;
}

export interface SubjectAlternativeName {
  type: "dns" | "ip" | "email" | "uri" | "otherName" | "dirName" | "rid" | "unknown";
  value: string;
}

export interface CertificateExtension {
  oid: string;
  name: string;
  critical: boolean;
  value: string;
}

export interface ExtendedKeyUsageInfo {
  key: string;
  oid?: string;
  name?: string;
}

export type CertificateFindingSeverity = "error" | "warning" | "info";

export interface CertificateFinding {
  severity: CertificateFindingSeverity;
  message: string;
  rfc?: string;
}

export interface CertificateInfo {
  /** Raw PEM string */
  pem: string;
  version: number;
  serialNumber: string;
  subject: CertificateSubject;
  issuer: CertificateSubject;
  validity: CertificateValidity;
  subjectAltNames: SubjectAlternativeName[];
  keyUsage: string[];
  extendedKeyUsage: string[];
  extendedKeyUsageDetails?: ExtendedKeyUsageInfo[];
  extensions: CertificateExtension[];
  basicConstraints?: {
    ca: boolean;
    pathLenConstraint?: number;
  };
  nameConstraints?: string;
  signatureAlgorithm: string;
  publicKeyAlgorithm: string;
  publicKeyDisplay: string;
  publicKeySize?: number;
  publicKeyCurve?: string;
  publicKeyExponent?: string;
  publicKeyPem?: string;
  fingerprints: {
    sha1: string;
    sha256: string;
  };
  isSelfSigned: boolean;
  isCA: boolean;
  findings: CertificateFinding[];
}

export type CertificateStatus = "valid" | "expiring-soon" | "expired" | "not-yet-valid";

export function getCertificateStatus(
  cert: CertificateInfo,
  warningDays: number = 30
): CertificateStatus {
  const now = new Date();
  if (now < cert.validity.notBefore) return "not-yet-valid";
  if (now > cert.validity.notAfter) return "expired";
  const daysUntilExpiry = Math.floor(
    (cert.validity.notAfter.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
  );
  if (daysUntilExpiry <= expiryWarningDays(cert, warningDays)) return "expiring-soon";
  return "valid";
}

/**
 * Warning threshold relative to the certificate lifetime: the configured days, capped at a third of
 * the validity period so short-lived certificates (for example 6-day ACME certificates) are not
 * reported as expiring from the moment they are issued.
 */
export function expiryWarningDays(cert: CertificateInfo, warningDays: number): number {
  const lifetimeDays = (cert.validity.notAfter.getTime() - cert.validity.notBefore.getTime()) / (1000 * 60 * 60 * 24);
  return Math.min(warningDays, lifetimeDays / 3);
}

export function getDaysUntilExpiry(cert: CertificateInfo): number {
  return Math.floor(
    (cert.validity.notAfter.getTime() - Date.now()) / (1000 * 60 * 60 * 24)
  );
}

export function getExpiryDescription(cert: CertificateInfo, warningDays: number): string {
  const days = getDaysUntilExpiry(cert);
  if (days < 0) return `Expired ${Math.abs(days)}d ago`;
  if (days <= expiryWarningDays(cert, warningDays)) return `Expires in ${days}d`;
  return cert.validity.notAfter.toLocaleDateString();
}

export interface ValiditySummary {
  status: CertificateStatus;
  /** Certificates in the file that have this status. */
  count: number;
  total: number;
  /** Earliest notAfter among the certificates with this status. */
  earliestNotAfter: Date;
}

const STATUS_PRIORITY: CertificateStatus[] = ["expired", "not-yet-valid", "expiring-soon", "valid"];

/** The worst status in a file (expired > not yet valid > expiring > valid) with its earliest expiry. */
export function summarizeValidity(certs: CertificateInfo[], warningDays: number = 30): ValiditySummary | undefined {
  if (certs.length === 0) return undefined;
  const statuses = certs.map(cert => getCertificateStatus(cert, warningDays));
  const status = STATUS_PRIORITY.find(candidate => statuses.includes(candidate))!;
  const matching = certs.filter((_, index) => statuses[index] === status);
  const earliestNotAfter = matching.reduce((earliest, cert) => cert.validity.notAfter < earliest ? cert.validity.notAfter : earliest, matching[0].validity.notAfter);
  return { status, count: matching.length, total: certs.length, earliestNotAfter };
}
