import { derToPem, PKCS7_PEM_TYPES, splitPemBlocks } from "./pemParser";
import { assertWithinInputLimit, MAX_CERTIFICATES, MAX_PEM_BLOCK_CHARS } from "./limits";
import { errorWithCause } from "./errors";

/**
 * Extracts DER-encoded X.509 certificates from a PKCS#7 (CMS) SignedData structure.
 *
 * Handles both:
 *   - PEM-wrapped PKCS#7  (-----BEGIN PKCS7-----, CMS, PKCS #7 SIGNED DATA, CERTIFICATE CHAIN)
 *   - Raw DER or BER (indefinite-length, as written by openssl cms -stream and Bouncy Castle) PKCS#7
 *
 * PKCS#7 SignedData ASN.1 layout:
 *   SEQUENCE (ContentInfo)
 *     OID  1.2.840.113549.1.7.2  (signedData)
 *     [0]  (content)
 *       SEQUENCE (SignedData)
 *         INTEGER   version
 *         SET       digestAlgorithms
 *         SEQUENCE  encapContentInfo
 *         [0]       certificates   ← what we extract
 *           SEQUENCE  Certificate
 *           SEQUENCE  Certificate …
 *         [1]       crls (optional)
 *         SET       signerInfos
 */
export function extractCertsFromPkcs7(input: string | Uint8Array): string[] {
  assertWithinInputLimit(typeof input === "string" ? Buffer.byteLength(input, "utf8") : input.byteLength, "PKCS#7 file");
  let der: Uint8Array;

  if (typeof input === "string") {
    // PEM-wrapped: find the PKCS7 block
    const blocks = splitPemBlocks(input).filter(b => PKCS7_PEM_TYPES.has(b.type));
    if (blocks.length === 0) {
      // Maybe it has direct CERTIFICATE blocks (some tools do this)
      const certBlocks = splitPemBlocks(input).filter(b => b.type === "CERTIFICATE");
      if (certBlocks.length > MAX_CERTIFICATES) throw new Error(`PKCS#7 file exceeds the maximum of ${MAX_CERTIFICATES} certificates.`);
      return certBlocks.map(b => b.pem);
    }
    der = new Uint8Array(Buffer.from(blocks[0].base64, "base64"));
  } else {
    der = input;
  }

  try {
    return extractCertsFromDer(der);
  } catch (err) {
    if (typeof input === "string") {
        const certBlocks = splitPemBlocks(input).filter(b => b.type === "CERTIFICATE");
        if (certBlocks.length > 0) {
          if (certBlocks.length > MAX_CERTIFICATES) throw errorWithCause(`PKCS#7 file exceeds the maximum of ${MAX_CERTIFICATES} certificates.`, err);
          return certBlocks.map(b => b.pem);
      }
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw errorWithCause(`Failed to parse PKCS#7 structure: ${msg}`, err);
  }
}

const SIGNED_DATA_OID = Buffer.from("06092a864886f70d010702", "hex");

/** True for a DER or BER ContentInfo that holds SignedData, whatever the file extension. */
export function isPkcs7SignedData(raw: Uint8Array): boolean {
  if (raw[0] !== 0x30) return false;
  try {
    const { contentStart } = readHeader(raw, 0);
    return SIGNED_DATA_OID.equals(raw.subarray(contentStart, contentStart + SIGNED_DATA_OID.length));
  } catch {
    return false;
  }
}

function extractCertsFromDer(der: Uint8Array): string[] {
  let pos = 0;

  // 1. ContentInfo SEQUENCE
  const ci = readSeq(der, pos);
  pos = ci.contentStart;

  // 2. Skip OID (signedData OID)
  const oid = readElement(der, pos);
  if (oid.tag !== 0x06) throw new Error("Expected OID in ContentInfo");
  pos = oid.nextOffset;

  // 3. [0] EXPLICIT context wrapping SignedData
  const ctx0 = readElement(der, pos);
  if (ctx0.tag !== 0xa0) throw new Error("Expected [0] context wrapping SignedData");
  pos = ctx0.contentStart;

  // 4. SignedData SEQUENCE
  const sd = readSeq(der, pos);
  pos = sd.contentStart;
  const sdEnd = sd.contentEnd;

  // 5. Walk SignedData children
  while (pos < sdEnd) {
    const el = readElement(der, pos);

    if (el.tag === 0xa0) {
      // certificates [0] IMPLICIT — extract each SEQUENCE
      return extractSequencesFrom(der, el.contentStart, el.contentEnd);
    }

    pos = el.nextOffset;
  }

  return [];
}

/** Reads a SEQUENCE tag and returns its content range. */
function readSeq(
  buf: Uint8Array,
  offset: number
): DerElement {
  const el = readElement(buf, offset);
  if (el.tag !== 0x30) throw new Error(`Expected SEQUENCE (0x30) at offset ${offset}, got 0x${el.tag.toString(16)}`);
  return el;
}

/** Extracts all top-level SEQUENCE elements from a range as PEM strings. */
function extractSequencesFrom(buf: Uint8Array, start: number, end: number): string[] {
  const pems: string[] = [];
  let pos = start;

  while (pos < end) {
    const el = readElement(buf, pos);
    if (el.tag === 0x30) {
      // Full element bytes (tag + length + content)
      const certDer = buf.slice(pos, el.nextOffset);
      if (certDer.byteLength > MAX_PEM_BLOCK_CHARS) throw new Error(`Certificate exceeds the maximum of ${MAX_PEM_BLOCK_CHARS} bytes.`);
      pems.push(derToPem(certDer));
      if (pems.length > MAX_CERTIFICATES) throw new Error(`PKCS#7 file exceeds the maximum of ${MAX_CERTIFICATES} certificates.`);
    }
    pos = el.nextOffset;
  }

  return pems;
}

// ── DER/BER element reader ────────────────────────────────────────────────────

interface DerElement {
  tag: number;
  contentStart: number;
  /** End of the content, before the end-of-contents octets of an indefinite-length element. */
  contentEnd: number;
  nextOffset: number;
}

function readElement(buf: Uint8Array, offset: number): DerElement {
  const header = readHeader(buf, offset);
  if (header.length !== undefined) {
    const nextOffset = header.contentStart + header.length;
    return { tag: header.tag, contentStart: header.contentStart, contentEnd: nextOffset, nextOffset };
  }
  const contentEnd = findEndOfContents(buf, header.contentStart);
  return { tag: header.tag, contentStart: header.contentStart, contentEnd, nextOffset: contentEnd + 2 };
}

/** Reads tag and length; length is undefined for BER indefinite length (0x80). */
function readHeader(buf: Uint8Array, offset: number): { tag: number; contentStart: number; length: number | undefined } {
  if (offset >= buf.length) {
    throw new Error(`Offset ${offset} out of bounds (len ${buf.length})`);
  }

  const tag = buf[offset];
  const { length, headerBytes } = readLength(buf, offset + 1);
  const contentStart = offset + 1 + headerBytes;

  if (length === undefined) {
    if ((tag & 0x20) === 0) throw new Error(`Indefinite length on primitive element at offset ${offset}`);
    return { tag, contentStart, length };
  }
  if (contentStart + length > buf.length) {
    throw new Error(`Element at ${offset} extends beyond buffer (${contentStart + length} > ${buf.length})`);
  }
  return { tag, contentStart, length };
}

/** Offset of the end-of-contents octets closing the indefinite-length content starting at `start`. */
function findEndOfContents(buf: Uint8Array, start: number): number {
  let pos = start;
  let depth = 1;
  for (;;) {
    const header = readHeader(buf, pos);
    if (header.tag === 0x00 && header.length === 0) {
      if (--depth === 0) return pos;
      pos = header.contentStart;
    } else if (header.length === undefined) {
      depth++;
      pos = header.contentStart;
    } else {
      pos = header.contentStart + header.length;
    }
  }
}

function readLength(buf: Uint8Array, offset: number): { length: number | undefined; headerBytes: number } {
  if (offset >= buf.length) {
    throw new Error(`Length offset ${offset} out of bounds (len ${buf.length})`);
  }
  const first = buf[offset];

  if (first < 0x80) {
    return { length: first, headerBytes: 1 };
  }
  if (first === 0x80) {
    return { length: undefined, headerBytes: 1 };
  }

  const numBytes = first & 0x7f;
  if (numBytes > 4) {
    throw new Error(`Unsupported length encoding at offset ${offset}`);
  }

  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    if (offset + 1 + i >= buf.length) {
      throw new Error(`Truncated length at offset ${offset}`);
    }
    length = (length << 8) | buf[offset + 1 + i];
  }

  return { length, headerBytes: 1 + numBytes };
}
