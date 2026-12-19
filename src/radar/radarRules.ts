import { CertificateInfo, getCertificateStatus } from "../models/certificate";
import { reviewPemBundle } from "../parsers/bundleReview";
import { getCertDisplayName } from "../utils/formatters";
import { publicTlsLifetime } from "../models/publicTlsLifetime";
import { p256CaFinding, publicP256CaDependencies } from "../parsers/chromeP256";

export type RadarSeverity = "error" | "warning" | "info";
export type RadarKind = "expired" | "expiring" | "weak-key" | "self-signed" | "chain-order" | "keystore-locked" | "lifetime-limit" | "automation" | "revoked" | "revocation-good" | "revocation-unknown" | "client-auth-eku" | "p256-ca";

export interface RadarFinding {
  severity: RadarSeverity;
  kind: RadarKind;
  /** Display name of the certificate, when the finding is about one. */
  certificate?: string;
  message: string;
}

const MIN_RSA_BITS = 2048;
const MIN_EC_BITS = 256;
const DAY_MS = 24 * 60 * 60 * 1000;

export interface RadarRuleOptions {
  now?: number;
  /** Notice for public TLS leaves that still assert clientAuth (Chrome Root Program Policy 1.8 §1.3.2). */
  clientAuthNotice?: boolean;
  /** Public trust anchors for the Chrome P-256 CA check; Node's bundled roots by default. */
  anchors?: readonly string[];
}

// Chrome Root Program Policy 1.8 §1.3.2: subscriber certificates issued on or after this date must assert only id-kp-serverAuth.
const CHROME_SERVER_AUTH_ONLY = Date.parse("2027-03-15T00:00:00Z");

/** Findings for the certificates of one file. Pure: the caller parses the file. */
export function inspectCertificates(certs: CertificateInfo[], warningDays: number, { now = Date.now(), clientAuthNotice = true, anchors }: RadarRuleOptions = {}): RadarFinding[] {
  const findings: RadarFinding[] = [];
  for (const cert of certs) {
    const certificate = getCertDisplayName(cert.subject, cert.serialNumber);
    const date = cert.validity.notAfter.toISOString().slice(0, 10);
    const status = getCertificateStatus(cert, warningDays);
    if (status === "expired") {
      findings.push({ severity: "error", kind: "expired", certificate, message: `Expired on ${date}` });
    } else if (status === "expiring-soon") {
      const days = Math.max(0, Math.floor((cert.validity.notAfter.getTime() - now) / DAY_MS));
      findings.push({ severity: "warning", kind: "expiring", certificate, message: `Expires in ${days} day${days === 1 ? "" : "s"} (${date})` });
    }

    const weakKey = weakKeyMessage(cert);
    if (weakKey) findings.push({ severity: "warning", kind: "weak-key", certificate, message: weakKey });

    const lifetime = publicTlsLifetime(cert);
    if (lifetime.publicWebPki && !lifetime.compliant) {
      findings.push({ severity: "error", kind: "lifetime-limit", certificate, message: `${lifetime.validityDays}-day public TLS certificate exceeds the ${lifetime.maximumDays}-day SC-081 maximum` });
    } else if (lifetime.publicWebPki && lifetime.nextReduction && lifetime.validityDays > lifetime.nextReduction.maximumDays) {
      findings.push({ severity: "warning", kind: "automation", certificate, message: `${lifetime.validityDays}-day lifetime will exceed the ${lifetime.nextReduction.maximumDays}-day public TLS maximum from ${lifetime.nextReduction.effective.toISOString().slice(0, 10)}; automate renewal` });
    }

    if (clientAuthNotice && lifetime.publicWebPki && hasEku(cert, "clientAuth", "1.3.6.1.5.5.7.3.2") && hasEku(cert, "serverAuth", "1.3.6.1.5.5.7.3.1")) {
      findings.push(cert.validity.notBefore.getTime() >= CHROME_SERVER_AUTH_ONLY
        ? { severity: "warning", kind: "client-auth-eku", certificate, message: "Public TLS certificate asserts clientAuth; Chrome requires serverAuth-only certificates issued from 2027-03-15 (Chrome Root Program Policy 1.8 §1.3.2)" }
        : { severity: "info", kind: "client-auth-eku", certificate, message: "Public TLS certificate also asserts clientAuth; Chrome requires serverAuth-only certificates issued from 2027-03-15 (Chrome Root Program Policy 1.8 §1.3.2), so renewals will drop clientAuth: use a private CA for mTLS client certificates" });
    }

    if (cert.isSelfSigned && !cert.isCA) {
      findings.push({ severity: "info", kind: "self-signed", certificate, message: "Self-signed end-entity certificate" });
    }
  }
  for (const dependency of publicP256CaDependencies(certs.map(cert => cert.pem), anchors)) {
    const cert = certs[dependency.index];
    const { severity, message } = p256CaFinding(dependency, now);
    findings.push({ severity, kind: "p256-ca", certificate: getCertDisplayName(cert.subject, cert.serialNumber), message });
  }
  return findings;
}

/** Chain order finding for PEM text, from the same review the viewer's bundle banner uses. */
export function inspectPemChainOrder(text: string): RadarFinding[] {
  return reviewPemBundle(text).findings
    .filter(finding => finding.code === "chain-order")
    .map(finding => ({ severity: "warning", kind: "chain-order", message: finding.message }));
}

function hasEku(cert: CertificateInfo, name: string, oid: string): boolean {
  return cert.extendedKeyUsage.some(value => value === name || value === oid);
}

function weakKeyMessage(cert: CertificateInfo): string | undefined {
  const algorithm = cert.publicKeyAlgorithm.toUpperCase();
  if ((algorithm.startsWith("RSA") || algorithm === "DSA") && cert.publicKeySize !== undefined && cert.publicKeySize < MIN_RSA_BITS) {
    return `Weak ${algorithm === "DSA" ? "DSA" : "RSA"} key: ${cert.publicKeySize} bits (minimum ${MIN_RSA_BITS})`;
  }
  if (algorithm === "EC") {
    const bits = ecCurveBits(cert.publicKeyCurve);
    if (bits !== undefined && bits < MIN_EC_BITS) return `Weak EC key: ${cert.publicKeyCurve} (minimum ${MIN_EC_BITS} bits)`;
  }
  return undefined;
}

/** Field size from names such as "prime256v1 (P-256 / secp256r1)", "secp224r1" or "brainpoolP160r1". */
function ecCurveBits(curve: string | undefined): number | undefined {
  const match = curve?.match(/(?:P-|secp|prime|brainpoolP)(\d{3})/i);
  return match ? Number(match[1]) : undefined;
}
