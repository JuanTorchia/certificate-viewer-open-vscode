import * as forge from "node-forge";
import { ParsedDocument } from "../models/parsedDocument";
import { splitPemBlocks } from "./pemParser";

export interface Asn1Line {
  depth: number;
  tag: string;
  detail?: string;
}

export interface Asn1Tree {
  lines: Asn1Line[];
  truncated: boolean;
}

export const MAX_ASN1_NODES = 5_000;
const MAX_DEPTH = 64;
const MAX_HEX_BYTES = 32;

const UNIVERSAL_TAGS: Record<number, string> = {
  1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL", 6: "OBJECT IDENTIFIER",
  10: "ENUMERATED", 12: "UTF8String", 16: "SEQUENCE", 17: "SET", 18: "NumericString", 19: "PrintableString",
  20: "T61String", 22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 26: "VisibleString",
  28: "UniversalString", 30: "BMPString",
};
const CLASS_PREFIX = ["", "APPLICATION ", "", "PRIVATE "];

interface Element {
  tagClass: number;
  constructed: boolean;
  tagNumber: number;
  content: Buffer;
  end: number;
}

class TruncatedTree extends Error {}

/**
 * Decodes DER into an indented list of nodes, the way `openssl asn1parse -i` does. OCTET and BIT
 * STRINGs that hold well-formed DER (extension values, public keys) are decoded as children.
 */
export function buildAsn1Tree(der: Uint8Array, maxNodes: number = MAX_ASN1_NODES): Asn1Tree {
  const lines: Asn1Line[] = [];
  const bytes = Buffer.from(der.buffer, der.byteOffset, der.byteLength);
  try {
    walk(bytes, 0, lines, maxNodes);
  } catch (error) {
    if (!(error instanceof TruncatedTree)) throw error;
    return { lines, truncated: true };
  }
  return { lines, truncated: false };
}

function walk(bytes: Buffer, depth: number, lines: Asn1Line[], maxNodes: number): void {
  if (depth > MAX_DEPTH) throw new Error("ASN.1 structure is nested too deeply.");
  let offset = 0;
  while (offset < bytes.length) {
    const element = readElement(bytes, offset);
    if (lines.length >= maxNodes) throw new TruncatedTree();
    const line: Asn1Line = { depth, tag: tagName(element) };
    lines.push(line);

    if (element.constructed) {
      walk(element.content, depth + 1, lines, maxNodes);
    } else if (element.tagClass === 0) {
      const encapsulated = encapsulatedDer(element);
      if (encapsulated) {
        line.detail = element.tagNumber === 3 ? `${bitLength(element.content)} bit, encapsulates` : "encapsulates";
        walk(encapsulated, depth + 1, lines, maxNodes);
      } else {
        line.detail = describePrimitive(element);
      }
    } else if (element.content.length > 0) {
      line.detail = hex(element.content);
    }
    offset = element.end;
  }
}

function readElement(bytes: Buffer, start: number): Element {
  let offset = start;
  const need = (count: number): void => {
    if (offset + count > bytes.length) throw new Error("ASN.1 element is truncated.");
  };
  need(2);
  const first = bytes[offset++];
  let tagNumber = first & 0x1f;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let next: number;
    do {
      need(1);
      next = bytes[offset++];
      tagNumber = tagNumber * 128 + (next & 0x7f);
      if (tagNumber > 0xffffff) throw new Error("ASN.1 tag number is too large.");
    } while (next & 0x80);
    need(1);
  }
  let length = bytes[offset++];
  if (length === 0x80) throw new Error("Indefinite-length encoding is not DER.");
  if (length & 0x80) {
    const lengthBytes = length & 0x7f;
    if (lengthBytes > 4) throw new Error("ASN.1 length is too large.");
    need(lengthBytes);
    length = 0;
    for (let i = 0; i < lengthBytes; i++) length = length * 256 + bytes[offset++];
  }
  need(length);
  return {
    tagClass: first >> 6,
    constructed: (first & 0x20) !== 0,
    tagNumber,
    content: bytes.subarray(offset, offset + length),
    end: offset + length,
  };
}

function tagName(element: Element): string {
  if (element.tagClass === 0) return UNIVERSAL_TAGS[element.tagNumber] ?? `UNIVERSAL ${element.tagNumber}`;
  if (element.tagClass === 2) return `[${element.tagNumber}]`;
  return `${CLASS_PREFIX[element.tagClass]}[${element.tagNumber}]`;
}

function encapsulatedDer(element: Element): Buffer | undefined {
  let inner: Buffer;
  if (element.tagNumber === 4) inner = element.content;
  else if (element.tagNumber === 3 && element.content[0] === 0) inner = element.content.subarray(1);
  else return undefined;
  // Only SEQUENCE/SET or nested strings count as structure; short random bytes can look like DER.
  if (inner.length < 2 || ![0x30, 0x31, 0x03, 0x04].includes(inner[0])) return undefined;
  return isWellFormed(inner, 0) ? inner : undefined;
}

function isWellFormed(bytes: Buffer, depth: number): boolean {
  if (depth > MAX_DEPTH) return false;
  try {
    let offset = 0;
    while (offset < bytes.length) {
      const element = readElement(bytes, offset);
      if (element.constructed && !isWellFormed(element.content, depth + 1)) return false;
      offset = element.end;
    }
    return true;
  } catch {
    return false;
  }
}

function describePrimitive(element: Element): string | undefined {
  const content = element.content;
  switch (element.tagNumber) {
    case 1:
      return content[0] ? "TRUE" : "FALSE";
    case 2:
    case 10:
      return content.length <= 6 ? content.readIntBE(0, Math.max(content.length, 1)).toString() : hex(content);
    case 3:
      return `${bitLength(content)} bit` + (content.length > 1 ? ` ${hex(content.subarray(1))}` : "");
    case 5:
      return undefined;
    case 6: {
      const oid = forge.asn1.derToOid(forge.util.createBuffer(content.toString("binary")));
      const name = (forge.pki.oids as Record<string, string>)[oid];
      return name ? `${oid} (${name})` : oid;
    }
    case 30:
      return content.length % 2 === 0 ? Buffer.from(content).swap16().toString("utf16le") : hex(content);
    case 12: case 18: case 19: case 20: case 22: case 23: case 24: case 26:
      return content.toString(element.tagNumber === 12 ? "utf8" : "latin1");
    default:
      return content.length ? hex(content) : undefined;
  }
}

function bitLength(content: Buffer): number {
  return content.length === 0 ? 0 : (content.length - 1) * 8 - content[0];
}

function hex(content: Buffer): string {
  const shown = content.subarray(0, MAX_HEX_BYTES).toString("hex").toUpperCase();
  return content.length > MAX_HEX_BYTES ? `${shown}… (${content.length} bytes)` : shown;
}

/** DER of the certificate, CSR or CRL shown at `index` in the viewer, for the ASN.1 view. */
export function derForAsn1View(doc: ParsedDocument, kind: string, index: number): Buffer | undefined {
  let pem: string | undefined;
  if (kind === "cert" && doc.type === "certificates") pem = doc.items[index]?.pem;
  else if (kind === "cert" && doc.type === "bundle") pem = doc.certificates[index]?.pem;
  else if (kind === "csr" && doc.type === "csr") pem = doc.items[index]?.pem;
  else if (kind === "crl" && doc.type === "crl" && index === 0) pem = doc.rawPem;
  const block = pem ? splitPemBlocks(pem)[0] : undefined;
  return block ? Buffer.from(block.base64, "base64") : undefined;
}
