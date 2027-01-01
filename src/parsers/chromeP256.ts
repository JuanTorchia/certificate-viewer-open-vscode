import * as crypto from "crypto";
import * as tls from "tls";
import { CertificateFinding } from "../models/certificate";

/**
 * Chrome Root Program, CCADB public list, 2026-12-04: from 2027-03-15 (Chrome 164) Chrome rejects TLS
 * certificates chaining to a Chrome Root Store root if any CA certificate in the chain, root or subordinate,
 * has an ECDSA P-256 key, whenever the certificate was issued. Subscriber (leaf) keys are not affected.
 * Microsoft Edge applies the same rule from the same date (Microsoft Edge blog, 2026-12-04).
 */
export const CHROME_P256_CA_ENFORCEMENT = Date.parse("2027-03-15T00:00:00Z");
/** Microsoft Trusted Root Program, 2026-12-04: Windows removes trust in ECDSA P-256 roots. Intermediates are not affected. */
export const WINDOWS_P256_ROOT_REMOVAL = Date.parse("2027-02-23T00:00:00Z");
const CA_SOURCE = "Chrome Root Program, CCADB 2026-12-04; Microsoft Edge 2026-12-04";
const ROOT_SOURCE = `${CA_SOURCE}; Microsoft Trusted Root Program 2026-12-04`;

export interface P256CaDependency {
  /** Certificate of the input the finding belongs to: the P-256 CA itself, or the one it issued when the CA is a root outside the input. */
  index: number;
  /** Common name (or subject) of the P-256 CA. */
  caName: string;
  /** The P-256 CA certificate is part of the input. */
  inChain: boolean;
  /** The P-256 CA is the public root the chain ends at. */
  isRoot: boolean;
}

let bundledRoots: crypto.X509Certificate[] | undefined;

/**
 * P-256 CA certificates that publicly-trusted certificates of `chain` rely on. Public means the issuer path
 * ends at one of `anchors`, Node's bundled Mozilla roots by default (an approximation of the Chrome Root
 * Store); private PKIs, including the Local Dev CA, never reach them. Roots of a pure trust bundle are not
 * reported: only CAs that something in the input chains through, or that are themselves subordinate CAs.
 */
export function publicP256CaDependencies(chain: ReadonlyArray<string | Uint8Array>, anchors?: readonly string[]): P256CaDependency[] {
  const roots = anchors ? parseAll(anchors) : (bundledRoots ??= parseAll(tls.rootCertificates));
  const certs = chain.map(parse);
  const rootFingerprints = new Set(roots.map(root => root.fingerprint256));
  const found = new Map<string, P256CaDependency>();

  certs.forEach((start, startIndex) => {
    if (!start || rootFingerprints.has(start.fingerprint256)) return;
    const path: { cert: crypto.X509Certificate; index?: number }[] = [{ cert: start, index: startIndex }];
    const seen = new Set([start.fingerprint256]);
    let anchored = false;
    for (let current = start; ;) {
      const root = roots.find(candidate => issuedBy(current, candidate));
      if (root) {
        if (!seen.has(root.fingerprint256)) path.push({ cert: root });
        anchored = true;
        break;
      }
      const nextIndex = certs.findIndex(candidate => candidate !== undefined && !seen.has(candidate.fingerprint256) && issuedBy(current, candidate));
      if (nextIndex < 0) break;
      current = certs[nextIndex]!;
      seen.add(current.fingerprint256);
      path.push({ cert: current, index: nextIndex });
    }
    if (!anchored) return;

    path.forEach((step, position) => {
      if ((position === 0 && !isCa(step.cert)) || !isP256(step.cert)) return;
      const index = step.index ?? path[position - 1].index!;
      const key = `${index}:${step.cert.fingerprint256}`;
      if (!found.has(key)) found.set(key, { index, caName: commonName(step.cert), inChain: step.index !== undefined, isRoot: rootFingerprints.has(step.cert.fingerprint256) });
    });
  });
  return Array.from(found.values()).sort((a, b) => a.index - b.index);
}

export function p256CaFinding(dependency: P256CaDependency, now = Date.now()): CertificateFinding {
  const { isRoot } = dependency;
  const subject = dependency.inChain ? "This CA certificate has" : `Issuing root "${dependency.caName}" has`;
  const windows = isRoot ? `Windows ${now >= WINDOWS_P256_ROOT_REMOVAL ? "stopped" : "stops"} trusting P-256 roots on 2027-02-23, and ` : "";
  return {
    severity: now >= (isRoot ? WINDOWS_P256_ROOT_REMOVAL : CHROME_P256_CA_ENFORCEMENT) ? "error" : "warning",
    message: `${subject} an ECDSA P-256 key: ${windows}${now >= CHROME_P256_CA_ENFORCEMENT ? "since" : "from"} 2027-03-15 Chrome 164 and Microsoft Edge reject publicly-trusted chains that include a P-256 CA, including certificates already issued. Reissue from a CA chain without P-256 keys (P-384 or RSA 3072+).`,
    rfc: isRoot ? ROOT_SOURCE : CA_SOURCE,
  };
}

function parseAll(pems: readonly string[]): crypto.X509Certificate[] {
  return pems.map(parse).filter((cert): cert is crypto.X509Certificate => cert !== undefined);
}

function parse(input: string | Uint8Array): crypto.X509Certificate | undefined {
  try {
    return new crypto.X509Certificate(typeof input === "string" ? input : Buffer.from(input));
  } catch {
    return undefined;
  }
}

function issuedBy(child: crypto.X509Certificate, issuer: crypto.X509Certificate): boolean {
  if (child.issuer !== issuer.subject) return false;
  try {
    return child.checkIssued(issuer) && child.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

function isCa(cert: crypto.X509Certificate): boolean {
  try { return cert.ca; } catch { return false; }
}

function isP256(cert: crypto.X509Certificate): boolean {
  try {
    return cert.publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1";
  } catch {
    return false;
  }
}

function commonName(cert: crypto.X509Certificate): string {
  return /^CN=(.*)$/m.exec(cert.subject)?.[1] ?? cert.subject.replace(/\n/g, ", ");
}
