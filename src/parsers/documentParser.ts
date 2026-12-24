import * as path from "path";
import * as crypto from "crypto";
import * as forge from "node-forge";
import { certificatePemBlocks, splitPemBlocks, isPemContent, isDerBuffer, decodePemText, detectFormat, utf16ToUtf8 } from "./pemParser";
import { parseCertificateFile, signatureAlgorithmName } from "./certParser";
import { CertificateInfo } from "../models/certificate";
import { extractCertsFromPkcs7, isPkcs7SignedData } from "./pkcs7Parser";
import { parseCsrDer, parseCsrFile } from "./csrParser";
import { parseKeyFile, parseKeyPemBlocks } from "./keyParser";
import { parseKeyParameters } from "./keyParameters";
import { parseNonX509Keys } from "./nonX509Keys";
import { ParsedDocument } from "../models/parsedDocument";
import { assertWithinInputLimit, maxInputBytesFor } from "./limits";
import { errorWithCause } from "./errors";
import { formatName, nameAttributes } from "./x509Names";

/**
 * Parses raw file bytes into a ParsedDocument.
 * Pure function — no VSCode dependency, fully testable.
 */
export function parseDocument(input: Uint8Array, filename: string): ParsedDocument {
  assertWithinInputLimit(input.byteLength, "Input file", maxInputBytesFor(filename));
  const raw = utf16ToUtf8(input);
  const ext = path.extname(filename).toLowerCase();

  try {
    if ([".key", ".pub", ".jwk"].includes(ext)) {
      const text = decodePemText(raw);
      const nonX509Keys = parseNonX509Keys(text, filename);
      if (nonX509Keys) return { type: "keys", items: nonX509Keys };
      if (isPemContent(text)) {
        const blocks = splitPemBlocks(text);
        const hasCertificates = certificatePemBlocks(blocks).length > 0;
        const hasKeys = blocks.some(isKeyPemBlock);
        if (hasCertificates && hasKeys) {
          return { type: "bundle", ...readCertificates(text, "certificates"), keys: parseKeyPemBlocks(text) };
        }
        // A certificate, CSR or CRL saved as .key/.pub opens by its content.
        if (!hasKeys) return parseDocument(raw, `${filename}.pem`);
      }
      return { type: "keys", items: parseKeyFile(raw, filename) };
    }

    // Binary PKCS#7, also saved as .cer/.crt/.der — must check before generic DER path
    const hasPkcs7Extension = [".p7b", ".p7c", ".p7"].includes(ext);
    if (isDerBuffer(raw) && (hasPkcs7Extension || isPkcs7SignedData(raw))) {
      const pems = extractCertsFromPkcs7(raw);
      if (hasPkcs7Extension || pems.length > 0) {
        return { type: "certificates", items: pems.flatMap(pem => parseCertificateFile(pem)) };
      }
    }

    if ([".csr", ".req"].includes(ext) && isDerBuffer(raw)) {
      return { type: "csr", items: [parseCsrDer(raw)] };
    }

    // DER CRLs also start with an ASN.1 SEQUENCE. Route them before the
    // generic DER certificate/key fallback so a valid binary .crl is not
    // reported as an unsupported key.
    if (ext === ".crl" && isDerBuffer(raw)) {
      return crlDocument(Buffer.from(raw));
    }

    if (!isDerBuffer(raw)) {
      const text = decodePemText(raw);

      if (!isPemContent(text)) {
        return parseDer(raw, filename);
      }

      const blocks = splitPemBlocks(text);
      const hasCertificates = certificatePemBlocks(blocks).length > 0;
      const hasKeys = blocks.some(isKeyPemBlock);
      if (hasCertificates && hasKeys) {
        return { type: "bundle", ...readCertificates(text, "certificates"), keys: parseKeyPemBlocks(text) };
      }

      if (hasCertificates) {
        return { type: "certificates", ...readCertificates(text, "items") };
      }

      const nonX509Keys = parseNonX509Keys(text, filename);
      if (nonX509Keys) return { type: "keys", items: nonX509Keys };

      const parameters = parseKeyParameters(blocks);
      if (parameters) return { type: "parameters", items: parameters };

      if (hasKeys) {
        return { type: "keys", items: parseKeyFile(raw, filename) };
      }

      const format = detectFormat(text, ext);

      if (format === "X509 CRL") {
        return parseCrlPem(text);
      }

      if (format === "PKCS7") {
        const pems = extractCertsFromPkcs7(text);
        return { type: "certificates", items: pems.flatMap(pem => parseCertificateFile(pem)) };
      }

      if (format === "CERTIFICATE REQUEST" || format === "NEW CERTIFICATE REQUEST") {
        return { type: "csr", items: parseCsrFile(text) };
      }

      return { type: "certificates", items: parseCertificateFile(text) };
    }

    return parseDer(raw, filename);

  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      type: "error",
      message: `Failed to parse ${path.basename(filename)}`,
      detail: message,
    };
  }
}

/** Parses every readable certificate; the unreadable ones are listed instead of failing the file. */
function readCertificates<K extends "items" | "certificates">(text: string, key: K): Record<K, CertificateInfo[]> & { unreadable?: string[] } {
  const unreadable: string[] = [];
  const certificates = parseCertificateFile(text, message => unreadable.push(message));
  return { [key]: certificates, ...(unreadable.length ? { unreadable } : {}) } as Record<K, CertificateInfo[]> & { unreadable?: string[] };
}

function isKeyPemBlock(block: { type: string }): boolean {
  return /(?:^| )PRIVATE KEY$/.test(block.type) || /(?:^| )PUBLIC KEY$/.test(block.type);
}

function parseDer(raw: Uint8Array, filename: string): ParsedDocument {
  assertWithinInputLimit(raw.byteLength, "DER file");
  try {
    return { type: "certificates", items: parseCertificateFile(raw) };
  } catch (certificateError) {
    try {
      return { type: "keys", items: parseKeyFile(raw, filename) };
    } catch (keyError) {
      const certMessage = certificateError instanceof Error ? certificateError.message : String(certificateError);
      const keyMessage = keyError instanceof Error ? keyError.message : String(keyError);
      const error = errorWithCause(
        `DER data is neither a supported certificate nor key. Certificate parse failed: ${certMessage}. Key parse failed: ${keyMessage}`,
        keyError
      ) as Error & { certificateCause?: unknown };
      error.certificateCause = certificateError;
      throw error;
    }
  }
}

function parseCrlPem(text: string): ParsedDocument {
  const blocks = splitPemBlocks(text).filter(b => b.type === "X509 CRL");
  if (blocks.length === 0) {
    throw new Error("No X509 CRL block found.");
  }
  const der = Buffer.from(blocks[0].base64, "base64");
  return crlDocument(der, blocks[0].pem);
}

function crlDocument(der: Buffer, rawPem: string = pemBlock("X509 CRL", der)): ParsedDocument {
  const parsed = parseCrlDer(der);
  return {
    type: "crl",
    issuer: parsed.issuer,
    thisUpdate: parsed.thisUpdate,
    nextUpdate: parsed.nextUpdate,
    revokedCount: parsed.revokedCount,
    signatureAlgorithm: parsed.signatureAlgorithm,
    crlNumber: parsed.crlNumber,
    authorityKeyIdentifier: parsed.authorityKeyIdentifier,
    fingerprints: { sha1: fingerprint(der, "sha1"), sha256: fingerprint(der, "sha256") },
    rawPem,
  };
}

function pemBlock(type: string, der: Buffer): string {
  const body = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN ${type}-----\n${body}\n-----END ${type}-----`;
}

function parseCrlDer(der: Buffer): { issuer: string; thisUpdate: string; nextUpdate: string; revokedCount: number; signatureAlgorithm?: string; crlNumber?: string; authorityKeyIdentifier?: string } {
  try {
    const root = forge.asn1.fromDer(der.toString("binary"));
    const top = Array.isArray(root.value) ? root.value as forge.asn1.Asn1[] : [];
    const tbs = top[0];
    if (!tbs || !Array.isArray(tbs.value)) throw new Error("missing tbsCertList");
    const nodes = tbs.value as forge.asn1.Asn1[];
    let index = nodes[0]?.type === forge.asn1.Type.INTEGER ? 1 : 0;
    const sigAlgOid = oidFromNode((nodes[index++]?.value as forge.asn1.Asn1[] | undefined)?.[0]);
    const sigAlg = sigAlgOid ? signatureAlgorithmName(sigAlgOid) : undefined;
    const issuerNode = nodes[index++];
    const thisUpdateNode = nodes[index++];
    const nextUpdateNode = nodes[index]?.type === forge.asn1.Type.UTCTIME || nodes[index]?.type === forge.asn1.Type.GENERALIZEDTIME ? nodes[index++] : undefined;
    const revokedNode = nodes[index]?.type === forge.asn1.Type.SEQUENCE ? nodes[index++] : undefined;
    const extWrapper = nodes.find(node => node.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && node.type === 0);
    const extensions = parseCrlExtensions(extWrapper);
    return {
      issuer: issuerFromAsn1(issuerNode),
      thisUpdate: timeFromAsn1(thisUpdateNode),
      nextUpdate: nextUpdateNode ? timeFromAsn1(nextUpdateNode) : "Not present",
      revokedCount: Array.isArray(revokedNode?.value) ? revokedNode.value.length : 0,
      signatureAlgorithm: sigAlg,
      crlNumber: extensions.crlNumber,
      authorityKeyIdentifier: extensions.authorityKeyIdentifier,
    };
  } catch { /* ignore */ }
  return { issuer: "Unknown", thisUpdate: "Unknown", nextUpdate: "Unknown", revokedCount: -1 };
}

function parseCrlExtensions(wrapper: forge.asn1.Asn1 | undefined): { crlNumber?: string; authorityKeyIdentifier?: string } {
  const result: { crlNumber?: string; authorityKeyIdentifier?: string } = {};
  const seq = Array.isArray(wrapper?.value) ? wrapper.value[0] as forge.asn1.Asn1 : undefined;
  if (!seq || !Array.isArray(seq.value)) return result;
  for (const ext of seq.value as forge.asn1.Asn1[]) {
    if (!Array.isArray(ext.value)) continue;
    const values = ext.value as forge.asn1.Asn1[];
    const oid = oidFromNode(values[0]);
    const valueNode = values.find(node => node.type === forge.asn1.Type.OCTETSTRING);
    if (!oid || typeof valueNode?.value !== "string") continue;
    if (oid === "2.5.29.20") result.crlNumber = parseCrlNumber(valueNode.value);
    if (oid === "2.5.29.35") result.authorityKeyIdentifier = parseAuthorityKeyIdentifier(valueNode.value);
  }
  return result;
}

function issuerFromAsn1(node: forge.asn1.Asn1 | undefined): string {
  if (!node) return "Unknown";
  try {
    return formatName(nameAttributes(node)) || "Unknown";
  } catch {
    return "Unknown";
  }
}

function timeFromAsn1(node: forge.asn1.Asn1 | undefined): string {
  if (!node || typeof node.value !== "string") return "Unknown";
  try {
    const date = node.type === forge.asn1.Type.UTCTIME ? forge.asn1.utcTimeToDate(node.value) : forge.asn1.generalizedTimeToDate(node.value);
    return date.toISOString();
  } catch {
    return String(node.value);
  }
}

function oidFromNode(node: forge.asn1.Asn1 | undefined): string | undefined {
  return typeof node?.value === "string" ? forge.asn1.derToOid(node.value) : undefined;
}

function parseCrlNumber(value: string): string {
  try {
    const node = forge.asn1.fromDer(value);
    if (typeof node.value !== "string") return "Unknown";
    const hex = Buffer.from(node.value, "binary").toString("hex").toUpperCase() || "00";
    const number = BigInt(`0x${hex}`).toString(10);
    return `${number} (0x${hex})`;
  } catch {
    return "Unknown";
  }
}

function parseAuthorityKeyIdentifier(value: string): string {
  try {
    const node = forge.asn1.fromDer(value);
    const values = Array.isArray(node.value) ? node.value as forge.asn1.Asn1[] : [];
    const keyIdentifier = values.find(item => item.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && item.type === 0);
    if (typeof keyIdentifier?.value === "string") return formatColonHex(Buffer.from(keyIdentifier.value, "binary"));
  } catch { /* ignore */ }
  return formatColonHex(Buffer.from(value, "binary"));
}

function formatColonHex(bytes: Buffer): string {
  return bytes.toString("hex").toUpperCase().match(/.{2}/g)?.join(":") ?? "";
}

function fingerprint(bytes: Buffer, algorithm: "sha1" | "sha256"): string {
  return crypto.createHash(algorithm).update(bytes).digest("hex").toUpperCase().match(/.{2}/g)?.join(":") ?? "";
}
