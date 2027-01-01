import * as crypto from "crypto";
import { CertificateInfo, CertificateSubject } from "../models/certificate";

/**
 * For each certificate, the index of the certificate of the same file that signed it. The next certificate wins
 * when several match. Undefined for self-signed certificates and when the issuer is not in the file.
 */
export function issuerIndexes(certs: readonly CertificateInfo[]): (number | undefined)[] {
  const bySubject = new Map<string, number[]>();
  certs.forEach((cert, index) => {
    const name = principalKey(cert.subject);
    const indexes = bySubject.get(name);
    if (indexes) indexes.push(index);
    else bySubject.set(name, [index]);
  });
  return certs.map((cert, index) => {
    // A self-signed certificate is its own issuer: a second copy of the same root does not make a chain.
    if (cert.isSelfSigned) return undefined;
    const signers = (bySubject.get(principalKey(cert.issuer)) ?? []).filter(candidate => candidate !== index && signedBy(cert, certs[candidate]));
    return signers.includes(index + 1) ? index + 1 : signers[0];
  });
}

/** Every certificate belongs to one leaf → intermediates → root path, in any order. */
export function isSingleChain(issuers: readonly (number | undefined)[]): boolean {
  const linked = issuers.filter(issuer => issuer !== undefined);
  return issuers.length > 1 && linked.length === issuers.length - 1 && new Set(linked).size === linked.length;
}

function signedBy(cert: CertificateInfo, issuer: CertificateInfo): boolean {
  let key: crypto.KeyObject;
  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(cert.pem);
    key = crypto.createPublicKey(issuer.publicKeyPem!);
  } catch {
    // This runtime cannot read the certificate or the key (for example ML-DSA), so the matching name decides.
    return true;
  }
  try {
    return x509.verify(key);
  } catch {
    return false;
  }
}

function principalKey(subject: CertificateSubject): string {
  return JSON.stringify([
    subject.commonNames ?? subject.commonName ?? "",
    subject.organization ?? [],
    subject.organizationalUnit ?? [],
    subject.country ?? [],
    subject.state ?? [],
    subject.locality ?? [],
    subject.emailAddress ?? [],
    subject.otherAttributes ?? [],
  ]);
}
