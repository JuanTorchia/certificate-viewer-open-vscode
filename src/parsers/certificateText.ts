import * as forge from "node-forge";
import { derToPem } from "./pemParser";
import { MAX_CERTIFICATES, MAX_INPUT_BYTES, MAX_PEM_BLOCK_CHARS } from "./limits";

const PEM_CERTIFICATE_RE = new RegExp(
  `-----BEGIN (?:X509 )?CERTIFICATE-----([\\s\\S]{0,${MAX_PEM_BLOCK_CHARS}}?)-----END (?:X509 )?CERTIFICATE-----`,
  "g"
);
/**
 * Base64 values of certificate keys: `tls.crt`, `ca.crt`, `caBundle` (Kubernetes Secrets, Helm values, webhook configs),
 * kubeconfig `certificate-authority-data` and `client-certificate-data`, and Traefik acme.json `certificate`.
 * Never `tls.key`, `client-key-data` or `key`.
 */
const CERTIFICATE_VALUE_RE = /(["']?)(?:tls\.crt|ca\.crt|caBundle|certificate-authority-data|client-certificate-data|certificate)\1\s*:\s*["']?([A-Za-z0-9+/]{200,}={0,2})/g;
const CERTIFICATE_KEY_RE = /tls\.crt|ca\.crt|caBundle|certificate/;
/** SAML and XML-DSig `<ds:X509Certificate>` (any or no prefix): base64 DER, often wrapped over lines. */
const XML_CERTIFICATE_RE = /<(?:[A-Za-z_][\w.-]*:)?X509Certificate>\s*([A-Za-z0-9+/=\s]{200,}?)\s*<\/(?:[A-Za-z_][\w.-]*:)?X509Certificate>/g;
/** JWK `x5c`: a JSON array of base64 DER certificates. */
const X5C_RE = /"x5c"\s*:\s*\[([^\]]*)\]/g;
const X5C_ITEM_RE = /"([A-Za-z0-9+/]{200,}={0,2})"/g;
/** Shortest base64 worth trying: a minimal certificate is a few hundred bytes. */
const MIN_BASE64_CHARS = 200;

/**
 * True when `der` is a DER X.509 certificate: SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
 * with the RFC 5280 TBSCertificate fields, and nothing after it. Cheap enough to run on every candidate,
 * so base64 that merely decodes to something is never reported as a certificate.
 */
export function isX509Der(der: Uint8Array): boolean {
  if (der.length < 64 || der.length > MAX_PEM_BLOCK_CHARS || der[0] !== 0x30) return false;
  let root: forge.asn1.Asn1;
  try {
    // The typings only declare the boolean form; forge also accepts these options.
    const options = { strict: true, parseAllBytes: true, decodeBitStrings: false } as unknown as boolean;
    root = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(der).toString("binary")), options);
  } catch {
    return false;
  }
  const [tbs, algorithm, signature] = children(root);
  if (children(root).length !== 3 || !isUniversal(tbs, forge.asn1.Type.SEQUENCE) || !isUniversal(algorithm, forge.asn1.Type.SEQUENCE) || !isUniversal(signature, forge.asn1.Type.BITSTRING)) {
    return false;
  }
  const fields = children(tbs);
  const start = fields[0]?.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && fields[0].type === 0 ? 1 : 0;
  const [serial, signatureAlgorithm, issuer, validity, subject, spki] = fields.slice(start);
  return isUniversal(serial, forge.asn1.Type.INTEGER)
    && [signatureAlgorithm, issuer, validity, subject, spki].every(field => isUniversal(field, forge.asn1.Type.SEQUENCE))
    && children(validity).length === 2;
}

/**
 * DER certificates in free text: PEM blocks (also inside strings with escaped `\n`), PEM bodies without
 * BEGIN/END lines, base64 DER, and base64 of PEM text as in a Kubernetes Secret's `tls.crt`.
 * Only certificates are returned; private keys and other PEM types are never decoded.
 */
export function decodeCertificateText(text: string): Uint8Array[] {
  if (text.length > MAX_INPUT_BYTES) {
    throw new Error(`The text is ${text.length} characters; CertView decodes at most ${MAX_INPUT_BYTES}.`);
  }
  const unescaped = text.replace(/\\r|\\n|\\t/g, "\n");
  const found = /-----BEGIN (?:X509 )?CERTIFICATE-----/.test(unescaped) ? pemCertificates(unescaped) : base64Certificates(unescaped);
  return unique(found).slice(0, MAX_CERTIFICATES);
}

/** Certificates from the PEM CERTIFICATE blocks in `text`; other block types are skipped. */
export function pemCertificates(text: string): Uint8Array[] {
  const found: Uint8Array[] = [];
  for (const match of text.matchAll(PEM_CERTIFICATE_RE)) {
    const der = decodeBase64(match[1].replace(/\\[rnt]/g, ""));
    if (der && isX509Der(der)) found.push(der);
  }
  return found;
}

/**
 * Certificates in a base64 value: DER directly, or PEM text that was base64-encoded (Kubernetes Secret data).
 * Anything else, such as an encoded private key, yields nothing.
 */
export function base64ValueCertificates(value: string): Uint8Array[] {
  const bytes = decodeBase64(value);
  if (!bytes) return [];
  if (isX509Der(bytes)) return [bytes];
  const decodedText = Buffer.from(bytes).toString("utf8");
  return decodedText.includes("-----BEGIN") ? pemCertificates(decodedText) : [];
}

/** Certificates found at one place in a document: a PEM block or a base64 value. */
export interface EmbeddedCertificates {
  start: number;
  end: number;
  ders: Uint8Array[];
}

/**
 * Where certificates sit in a text document: PEM CERTIFICATE blocks (also in strings with escaped `\n`),
 * base64 values of Kubernetes Secrets, kubeconfig and Traefik acme.json certificate keys, SAML/XML-DSig
 * `X509Certificate` elements and JWKS `x5c` entries. Only spans that decode to X.509 certificates are returned.
 */
export function findEmbeddedCertificates(text: string): EmbeddedCertificates[] {
  if (text.length > MAX_INPUT_BYTES) return [];
  const found: EmbeddedCertificates[] = [];
  if (text.includes("CERTIFICATE-----")) {
    for (const match of text.matchAll(PEM_CERTIFICATE_RE)) {
      const ders = pemCertificates(match[0]);
      if (ders.length > 0) found.push({ start: match.index, end: match.index + match[0].length, ders });
      if (found.length >= MAX_CERTIFICATES) return found;
    }
  }
  const add = (start: number, value: string): boolean => {
    const ders = base64ValueCertificates(value);
    if (ders.length > 0) found.push({ start, end: start + value.length, ders });
    return found.length < MAX_CERTIFICATES;
  };
  if (CERTIFICATE_KEY_RE.test(text)) {
    for (const match of text.matchAll(CERTIFICATE_VALUE_RE)) {
      if (!add(match.index + match[0].length - match[2].length, match[2])) return sorted(found);
    }
  }
  if (text.includes("X509Certificate>")) {
    for (const match of text.matchAll(XML_CERTIFICATE_RE)) {
      if (!add(match.index + match[0].indexOf(match[1]), match[1])) return sorted(found);
    }
  }
  if (text.includes("\"x5c\"")) {
    for (const array of text.matchAll(X5C_RE)) {
      const offset = array.index + array[0].indexOf("[") + 1;
      for (const item of array[1].matchAll(X5C_ITEM_RE)) {
        if (!add(offset + item.index + 1, item[1])) return sorted(found);
      }
    }
  }
  return sorted(found);
}

function sorted(found: EmbeddedCertificates[]): EmbeddedCertificates[] {
  return found.sort((a, b) => a.start - b.start);
}

export function certificatesPem(ders: Uint8Array[]): string {
  return ders.map(der => `${derToPem(der)}\n`).join("");
}

function base64Certificates(text: string): Uint8Array[] {
  // Line breaks and indentation wrap one value; blank lines and anything else that is not base64 separate values.
  const tokens = text.split(/\n\s*\n/)
    .flatMap(paragraph => paragraph.replace(/\s+/g, "").split(/[^A-Za-z0-9+/=_-]+/))
    .filter(token => token.length >= MIN_BASE64_CHARS);
  return tokens.flatMap(token => base64ValueCertificates(token));
}

function decodeBase64(value: string): Uint8Array | undefined {
  const base64 = value.replace(/[^A-Za-z0-9+/=_-]/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (base64.length === 0 || base64.length > MAX_INPUT_BYTES) return undefined;
  return new Uint8Array(Buffer.from(base64, "base64"));
}

function unique(ders: Uint8Array[]): Uint8Array[] {
  const seen = new Set<string>();
  return ders.filter(der => {
    const key = Buffer.from(der).toString("base64");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function children(node: forge.asn1.Asn1 | undefined): forge.asn1.Asn1[] {
  return node && Array.isArray(node.value) ? node.value : [];
}

function isUniversal(node: forge.asn1.Asn1 | undefined, type: number): boolean {
  return node?.tagClass === forge.asn1.Class.UNIVERSAL && node.type === type;
}
