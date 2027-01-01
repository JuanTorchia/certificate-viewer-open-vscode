import * as crypto from "crypto";
import * as forge from "node-forge";
import { CertificateSubject } from "../models/certificate";
import { splitPemBlocks, base64ToDer } from "./pemParser";
import { signatureAlgorithmName } from "./certParser";
import { generalNameText, parseGeneralNames } from "./generalNames";
import { nameAttributes, subjectFromAttributes } from "./x509Names";

export interface CsrInfo {
  pem: string;
  subject: CertificateSubject;
  publicKeyAlgorithm: string;
  publicKeyDisplay: string;
  publicKeySize?: number;
  publicKeyCurve?: string;
  publicKeyExponent?: string;
  publicKeyPem?: string;
  spkiFingerprints?: {
    sha1: string;
    sha256: string;
  };
  fingerprints: {
    sha1: string;
    sha256: string;
  };
  subjectAltNames: string[];
  requestedExtensions: string[];
  signatureAlgorithm: string;
}

/**
 * Parses one or more CSR blocks from PEM content.
 */
export function parseCsrFile(content: string): CsrInfo[] {
  const blocks = splitPemBlocks(content).filter(
    b => b.type === "CERTIFICATE REQUEST" || b.type === "NEW CERTIFICATE REQUEST"
  );

  if (blocks.length === 0) {
    throw new Error("No CERTIFICATE REQUEST blocks found.");
  }

  return blocks.map(b => parseSingleCsr(b.pem, b.base64));
}

/** Parses a binary PKCS#10 request from DER bytes. */
export function parseCsrDer(content: Uint8Array): CsrInfo {
  const base64 = Buffer.from(content).toString("base64");
  const body = base64.match(/.{1,64}/g)?.join("\n") ?? "";
  const pem = `-----BEGIN CERTIFICATE REQUEST-----\n${body}\n-----END CERTIFICATE REQUEST-----`;
  return parseSingleCsr(pem, base64);
}

function parseSingleCsr(pem: string, base64: string): CsrInfo {
  // Node.js doesn't expose a CSR API, so we parse the ASN.1 structure minimally.
  // The CSR (PKCS#10) DER structure:
  //   SEQUENCE {
  //     CertificationRequestInfo {
  //       INTEGER version
  //       SEQUENCE subject (RDNSequence)
  //       SubjectPublicKeyInfo
  //       [0] IMPLICIT Attributes
  //     }
  //     AlgorithmIdentifier
  //     BIT STRING signature
  //   }
  //
  // We extract the public key by creating a temporary self-signed cert context.
  // For the subject we use a creative workaround: sign a cert request using
  // the raw public key from the CSR.

  const der = base64ToDer(base64);
  const forgeCsr = tryParseForgeCsr(pem);
  const keyInfo = extractForgePublicKey(forgeCsr) ?? extractCsrPublicKey(der);
  const subject = extractCsrSubject(der);
  const requestedExtensions = requestedExtensionsOf(der);

  return {
    pem,
    subject,
    publicKeyAlgorithm: keyInfo.algorithm,
    publicKeyDisplay: keyInfo.display,
    publicKeySize: keyInfo.keySize,
    publicKeyCurve: keyInfo.curve,
    publicKeyExponent: keyInfo.exponent,
    publicKeyPem: keyInfo.publicKeyPem,
    spkiFingerprints: keyInfo.spkiFingerprints,
    fingerprints: { sha1: fingerprint(Buffer.from(der), "sha1"), sha256: fingerprint(Buffer.from(der), "sha256") },
    subjectAltNames: requestedExtensions.filter(ext => ext.oid === "2.5.29.17").flatMap(ext => parseGeneralNames(ext.value) ?? []).map(generalNameText),
    requestedExtensions: requestedExtensions.map(ext => forge.pki.oids[ext.oid] ?? ext.oid),
    signatureAlgorithm: detectCsrSignatureAlgorithm(der),
  };
}

function extractForgePublicKey(csr: forge.pki.CertificateSigningRequest | undefined): ReturnType<typeof extractCsrPublicKey> | undefined {
  if (!csr?.publicKey) return undefined;
  try {
    return keyInfoFromObject(crypto.createPublicKey(forge.pki.publicKeyToPem(csr.publicKey)));
  } catch {
    return undefined;
  }
}

function tryParseForgeCsr(pem: string): forge.pki.CertificateSigningRequest | undefined {
  try { return forge.pki.certificationRequestFromPem(pem); } catch { return undefined; }
}

/** Top-level PKCS#10 parts: CertificationRequestInfo subject and SPKI, and the outer signature AlgorithmIdentifier. */
function csrParts(der: Uint8Array): { subject?: forge.asn1.Asn1; spki?: Uint8Array; signatureOid?: string } {
  try {
    const root = forge.asn1.fromDer(Buffer.from(der).toString("binary"));
    const [info, algorithm] = root.value as forge.asn1.Asn1[];
    const [, subject, spki] = info.value as forge.asn1.Asn1[];
    const oidNode = (algorithm.value as forge.asn1.Asn1[])[0];
    const bytes = (node: forge.asn1.Asn1): Buffer => Buffer.from(forge.asn1.toDer(node).getBytes(), "binary");
    return { subject, spki: bytes(spki), signatureOid: forge.asn1.derToOid(oidNode.value as string) };
  } catch {
    return {};
  }
}

function extractCsrSubject(der: Uint8Array): CertificateSubject {
  const subject = csrParts(der).subject;
  try {
    return subject ? subjectFromAttributes(nameAttributes(subject)) : {};
  } catch {
    return {};
  }
}

function extractCsrPublicKey(der: Uint8Array): { algorithm: string; display: string; keySize?: number; curve?: string; exponent?: string; publicKeyPem?: string; spkiFingerprints?: { sha1: string; sha256: string } } {
  const spki = csrParts(der).spki;
  if (!spki) return { algorithm: "Unknown", display: "Unknown" };
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
    if (key.asymmetricKeyType) return keyInfoFromObject(key);
  } catch { /* named from the SPKI OID below */ }
  // Runtimes without support for the key type (ML-DSA, SLH-DSA before Node 24) still get the algorithm name.
  const algorithm = spkiAlgorithmName(spki);
  return { algorithm, display: algorithm, spkiFingerprints: { sha1: fingerprint(Buffer.from(spki), "sha1"), sha256: fingerprint(Buffer.from(spki), "sha256") } };
}

function spkiAlgorithmName(spki: Uint8Array): string {
  try {
    const node = forge.asn1.fromDer(Buffer.from(spki).toString("binary"));
    const algorithm = (node.value as forge.asn1.Asn1[])[0];
    return signatureAlgorithmName(forge.asn1.derToOid((algorithm.value as forge.asn1.Asn1[])[0].value as string));
  } catch {
    return "Unknown";
  }
}

function keyInfoFromObject(key: crypto.KeyObject): { algorithm: string; display: string; keySize?: number; curve?: string; exponent?: string; publicKeyPem?: string; spkiFingerprints?: { sha1: string; sha256: string } } {
  const type = (key.asymmetricKeyType ?? "unknown").toUpperCase();
  const details = key.asymmetricKeyDetails ?? {};
  const keySize = "modulusLength" in details ? (details.modulusLength as number) : undefined;
  const curve = "namedCurve" in details && typeof details.namedCurve === "string" ? friendlyCurveName(details.namedCurve) : undefined;
  const exponent = "publicExponent" in details && details.publicExponent !== undefined ? details.publicExponent.toString() : undefined;
  const exported = key.export({ type: "spki", format: "der" }) as Buffer;
  return {
    algorithm: type,
    display: publicKeyDisplay(type, keySize, curve),
    keySize,
    curve,
    exponent,
    publicKeyPem: key.export({ type: "spki", format: "pem" }).toString(),
    spkiFingerprints: { sha1: fingerprint(exported, "sha1"), sha256: fingerprint(exported, "sha256") },
  };
}

function publicKeyDisplay(type: string, keySize?: number, curve?: string): string {
  if (keySize) return `${type}-${keySize}`;
  if (curve) return `${type}-${shortCurveName(curve)}`;
  return type;
}

function shortCurveName(curve: string): string {
  const match = curve.match(/P-\d+/);
  return match ? match[0] : curve.split("/")[0].trim();
}

/** Extensions requested by the CSR, read from the DER because forge only parses requests with RSA keys. */
function requestedExtensionsOf(der: Uint8Array): Array<{ oid: string; value: string }> {
  try {
    const root = forge.asn1.fromDer(Buffer.from(der).toString("binary"));
    const attributes = children(children(root)[0]).find(node => node.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && node.type === 0);
    return children(attributes)
      .filter(attribute => forge.asn1.derToOid(children(attribute)[0].value as string) === forge.pki.oids.extensionRequest)
      .flatMap(attribute => children(children(attribute)[1]).flatMap(children))
      .map(extension => {
        const parts = children(extension);
        return { oid: forge.asn1.derToOid(parts[0].value as string), value: parts[parts.length - 1].value as string };
      });
  } catch {
    return [];
  }
}

function children(node: forge.asn1.Asn1 | undefined): forge.asn1.Asn1[] {
  return Array.isArray(node?.value) ? node.value as forge.asn1.Asn1[] : [];
}

function friendlyCurveName(curve: string): string {
  const normalized = curve.toLowerCase();
  if (normalized === "prime256v1" || normalized === "secp256r1") return "secp256r1 / prime256v1 / P-256";
  if (normalized === "secp384r1") return "secp384r1 / P-384";
  if (normalized === "secp521r1") return "secp521r1 / P-521";
  return curve;
}

function fingerprint(bytes: Buffer, algorithm: "sha1" | "sha256"): string {
  return crypto.createHash(algorithm).update(bytes).digest("hex").toUpperCase().match(/.{2}/g)?.join(":") ?? "";
}

function detectCsrSignatureAlgorithm(der: Uint8Array): string {
  const oid = csrParts(der).signatureOid;
  return oid ? LEGACY_CSR_SIGNATURE_NAMES[oid] ?? signatureAlgorithmName(oid) : "Unknown";
}

const LEGACY_CSR_SIGNATURE_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.11": "SHA256withRSA",
  "1.2.840.113549.1.1.13": "SHA512withRSA",
  "1.2.840.113549.1.1.5": "SHA1withRSA",
  "1.2.840.10045.4.3.2": "SHA256withECDSA",
  "1.2.840.10045.4.3.3": "SHA384withECDSA",
};
