import { MAX_PEM_BLOCK_CHARS, MAX_PEM_BLOCKS } from "./limits";

const PEM_SEP = "-".repeat(5);
const PEM_HEADER_RE = new RegExp(`^${PEM_SEP}BEGIN ([A-Z0-9 #.]+)${PEM_SEP}$`);
const PEM_FOOTER_RE = new RegExp(`^${PEM_SEP}END ([A-Z0-9 #.]+)${PEM_SEP}$`);

export interface PemBlock {
  type: string;
  base64: string;
  pem: string;
}

/** Certificate types we know how to display */
export type KnownPemType =
  | "CERTIFICATE"
  | "CERTIFICATE REQUEST"
  | "NEW CERTIFICATE REQUEST"
  | "PKCS7"
  | "X509 CRL"
  | "PUBLIC KEY";

export interface LocatedPemBlock extends PemBlock {
  /** Offset of the first character of the BEGIN line (after leading whitespace). */
  start: number;
  /** Offset just past the END boundary text. */
  end: number;
  /** Zero-based line of the BEGIN boundary. */
  line: number;
}

/**
 * Splits a PEM file (potentially multi-block) into individual blocks.
 */
export function splitPemBlocks(pemContent: string): PemBlock[] {
  return locatePemBlocks(pemContent).map(({ type, base64, pem }) => ({ type, base64, pem }));
}

/**
 * Like splitPemBlocks, but also reports where each block sits in the original text
 * so callers can point diagnostics at it or rewrite the file without touching block bytes.
 */
export function locatePemBlocks(pemContent: string): LocatedPemBlock[] {
  const blocks: LocatedPemBlock[] = [];
  const lineRe = /[^\n]*(?:\n|$)/g;

  let inBlock = false;
  let blockType = "";
  let blockLines: string[] = [];
  let blockCharLength = 0;
  let blockStart = 0;
  let blockLine = 0;
  let lineNumber = 0;

  for (let match = lineRe.exec(pemContent); match && match[0] !== ""; match = lineRe.exec(pemContent), lineNumber++) {
    const line = match[0].replace(/\r?\n$/, "");
    const trimmed = line.trim();
    const headerMatch = trimmed.match(PEM_HEADER_RE);
    const footerMatch = trimmed.match(PEM_FOOTER_RE);

    if (headerMatch && !inBlock) {
      inBlock = true;
      blockType = headerMatch[1];
      blockLines = [trimmed];
      blockCharLength = trimmed.length;
      blockStart = match.index + line.indexOf(trimmed);
      blockLine = lineNumber;
    } else if (footerMatch && inBlock) {
      if (footerMatch[1] !== blockType) {
        throw new Error(`PEM END boundary ${footerMatch[1]} does not match BEGIN ${blockType}.`);
      }
      blockCharLength += 1 + trimmed.length;
      if (blockCharLength > MAX_PEM_BLOCK_CHARS) {
        throw new Error(`PEM block exceeds the maximum of ${MAX_PEM_BLOCK_CHARS} characters.`);
      }
      blockLines.push(trimmed);
      const pem = blockLines.join("\n");
      const firstNewline = pem.indexOf("\n");
      const lastNewline = pem.lastIndexOf("\n");
      const base64 = pem.slice(firstNewline + 1, lastNewline).replace(/\s/g, "");
      const end = match.index + line.indexOf(trimmed) + trimmed.length;
      blocks.push({ type: blockType, base64, pem, start: blockStart, end, line: blockLine });
      if (blocks.length > MAX_PEM_BLOCKS) {
        throw new Error(`PEM file exceeds the maximum of ${MAX_PEM_BLOCKS} blocks.`);
      }
      inBlock = false;
      blockType = "";
      blockLines = [];
      blockCharLength = 0;
    } else if (inBlock) {
      blockCharLength += 1 + trimmed.length;
      if (blockCharLength > MAX_PEM_BLOCK_CHARS) {
        throw new Error(`PEM block exceeds the maximum of ${MAX_PEM_BLOCK_CHARS} characters.`);
      }
      blockLines.push(trimmed);
    }
  }

  return blocks;
}

/** PKCS#7 / CMS labels: OpenSSL, RFC 7468 (CMS) and other tools (PKCS #7 SIGNED DATA, CERTIFICATE CHAIN). */
export const PKCS7_PEM_TYPES = new Set(["PKCS7", "CMS", "PKCS #7 SIGNED DATA", "CERTIFICATE CHAIN"]);

const CERTIFICATE_PEM_TYPES = new Set(["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"]);

/**
 * Certificate blocks, as CERTIFICATE. OpenSSL's TRUSTED CERTIFICATE (`openssl x509 -addtrust`,
 * RHEL's ca-bundle.trust.crt) appends its trust settings after the certificate: keep the certificate.
 */
export function certificatePemBlocks<T extends PemBlock>(blocks: T[]): T[] {
  return blocks.filter(block => CERTIFICATE_PEM_TYPES.has(block.type)).map(block => {
    if (block.type === "CERTIFICATE") return block;
    const der = firstDerElement(Buffer.from(block.base64, "base64"));
    const pem = derToPem(der);
    return { ...block, type: "CERTIFICATE", base64: der.toString("base64"), pem };
  });
}

function firstDerElement(der: Buffer): Buffer {
  if (der.length < 2) return der;
  const lengthByte = der[1];
  if (lengthByte < 0x80) return der.subarray(0, 2 + lengthByte);
  const lengthBytes = lengthByte & 0x7f;
  if (lengthBytes === 0 || lengthBytes > 4 || der.length < 2 + lengthBytes) return der;
  const length = der.subarray(2, 2 + lengthBytes).reduce((total, byte) => total * 256 + byte, 0);
  return der.subarray(0, Math.min(der.length, 2 + lengthBytes + length));
}

/**
 * Returns true if the content contains a PEM BEGIN boundary on its own line.
 * RFC 7468 §2 allows explanatory text (e.g. `openssl x509 -text` output or
 * PKCS#12 Bag Attributes) before and between encapsulation boundaries.
 */
export function isPemContent(content: string): boolean {
  return content.split("\n").some(line => PEM_HEADER_RE.test(line.trim()));
}

export function hasPkcs7PemHeader(content: string): boolean {
  return content.split("\n").some(line => PKCS7_PEM_TYPES.has(line.trim().match(PEM_HEADER_RE)?.[1] ?? ""));
}

/** Text that starts with a UTF-16 BOM, as `>` writes it in Windows PowerShell 5.1; undefined for anything else. */
function utf16Text(raw: Uint8Array): string | undefined {
  const isLittleEndian = raw[0] === 0xff && raw[1] === 0xfe;
  const isBigEndian = raw[0] === 0xfe && raw[1] === 0xff;
  if (!isLittleEndian && !isBigEndian) return undefined;
  const units = Buffer.from(raw.subarray(2, raw.length - raw.length % 2));
  return (isBigEndian ? units.swap16() : units).toString("utf16le");
}

/** Text of a PEM file in UTF-8 or UTF-16, without its BOM. */
export function decodePemText(raw: Uint8Array): string {
  return utf16Text(raw) ?? Buffer.from(raw).toString("utf8").replace(/^\uFEFF/, "");
}

/** Re-encodes UTF-16 text as UTF-8 and returns any other content unchanged. */
export function utf16ToUtf8(raw: Uint8Array): Uint8Array {
  const text = utf16Text(raw);
  return text === undefined ? raw : Buffer.from(text, "utf8");
}

/**
 * Returns true if the buffer looks like a DER-encoded ASN.1 SEQUENCE.
 * DER files start with 0x30 (SEQUENCE tag).
 */
export function isDerBuffer(buffer: Uint8Array): boolean {
  return buffer.length > 1 && buffer[0] === 0x30;
}

/** Converts DER bytes to a PEM CERTIFICATE string. */
export function derToPem(derBytes: Uint8Array, tag = "CERTIFICATE"): string {
  const base64 = Buffer.from(derBytes).toString("base64");
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `${PEM_SEP}BEGIN ${tag}${PEM_SEP}\n${lines.join("\n")}\n${PEM_SEP}END ${tag}${PEM_SEP}`;
}

/** Converts a base64 body to DER bytes. */
export function base64ToDer(base64: string): Uint8Array {
  return new Uint8Array(Buffer.from(base64, "base64"));
}

/**
 * Detects which format a file is in based on content + extension.
 * Returns the primary PEM block type or 'DER'.
 */
export function detectFormat(
  content: string | Uint8Array,
  _extension: string
): KnownPemType | "DER" | "UNKNOWN" {
  if (typeof content !== "string") {
    return isDerBuffer(content) ? "DER" : "UNKNOWN";
  }

  if (!isPemContent(content)) {
    // Binary with .cer/.der extension → try DER
    return "DER";
  }

  const blocks = splitPemBlocks(content);
  if (blocks.length === 0) return "UNKNOWN";

  if (PKCS7_PEM_TYPES.has(blocks[0].type)) return "PKCS7";
  return blocks[0].type as KnownPemType;
}

const VIEWABLE_PEM_HEADER_RE = /^-----BEGIN (?:TRUSTED CERTIFICATE|X509 CERTIFICATE|CERTIFICATE|PKCS7|CMS|PKCS #7 SIGNED DATA|CERTIFICATE CHAIN|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|X509 CRL)-----\s*$/;
export const CONTENT_SNIFF_CHARS = 64 * 1024;

/**
 * Line of the first certificate, PKCS#7, CSR or CRL BEGIN boundary in the first 64 KiB, so a file
 * saved as .txt or without an extension can be offered to the viewer. Keys alone do not count.
 */
export function findViewablePemHeader(text: string): number | undefined {
  const lines = text.slice(0, CONTENT_SNIFF_CHARS).split("\n");
  const index = lines.findIndex(line => VIEWABLE_PEM_HEADER_RE.test(line.trim()));
  return index >= 0 ? index : undefined;
}
