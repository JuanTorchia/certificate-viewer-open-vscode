import "reflect-metadata";
import { AsnParser } from "@peculiar/asn1-schema";
import { CertificateList } from "@peculiar/asn1-x509";
import { PemConverter, X509Crl, X509CrlEntry } from "@peculiar/x509";

const INTEGER = 0x02;
const UTC_TIME = 0x17;
const GENERALIZED_TIME = 0x18;
const SEQUENCE = 0x30;

interface Element { tag: number; start: number; content: number; end: number }

/**
 * Reads a CRL and looks up one serial without decoding every entry: a 9 MB CRL decoded into objects takes
 * 8 s and 1.3 GB in the extension host. The returned CRL has no entries, but it keeps the original signed
 * bytes, so `verify` still covers all of them. Malformed DER throws, including inside the entries.
 */
export function readCrl(body: Buffer, serial: Buffer): { crl: X509Crl; entry?: X509CrlEntry } {
  const der = body[0] === SEQUENCE ? body : pemToDer(body);
  const root = readElement(der, 0, der.length);
  if (root.tag !== SEQUENCE || root.end !== der.length) throw new Error("CRL is not a single DER sequence.");
  const tbs = readElement(der, root.content, root.end);
  if (tbs.tag !== SEQUENCE) throw new Error("CRL has no tbsCertList.");

  const revoked = revokedCertificates(der, tbs);
  const withoutEntries = revoked
    ? sequence(sequence(der.subarray(tbs.content, revoked.start), der.subarray(revoked.end, tbs.end)), der.subarray(tbs.end, root.end))
    : der;
  const list = AsnParser.parse(withoutEntries, CertificateList);
  list.tbsCertListRaw = Uint8Array.from(der.subarray(tbs.start, tbs.end)).buffer;
  return { crl: new X509Crl(list), entry: revoked && findEntry(der, revoked, serial) };
}

/** revokedCertificates is the only SEQUENCE after the thisUpdate and nextUpdate times. */
function revokedCertificates(der: Buffer, tbs: Element): Element | undefined {
  let afterTime = false;
  for (let offset = tbs.content; offset < tbs.end;) {
    const field = readElement(der, offset, tbs.end);
    if (afterTime && field.tag === SEQUENCE) return field;
    afterTime ||= field.tag === UTC_TIME || field.tag === GENERALIZED_TIME;
    offset = field.end;
  }
  return undefined;
}

function findEntry(der: Buffer, revoked: Element, serial: Buffer): X509CrlEntry | undefined {
  const wanted = significantBytes(serial);
  let found: Element | undefined;
  for (let offset = revoked.content; offset < revoked.end;) {
    const entry = readElement(der, offset, revoked.end);
    const userCertificate = readElement(der, entry.content, entry.end);
    if (entry.tag !== SEQUENCE || userCertificate.tag !== INTEGER) throw new Error("CRL has a malformed revoked certificate entry.");
    if (!found && significantBytes(der.subarray(userCertificate.content, userCertificate.end)).equals(wanted)) found = entry;
    offset = entry.end;
  }
  return found && new X509CrlEntry(Uint8Array.from(der.subarray(found.start, found.end)));
}

function readElement(der: Buffer, start: number, limit: number): Element {
  const first = der[start + 1];
  const lengthBytes = first < 0x80 ? 0 : first & 0x7f;
  const content = start + 2 + lengthBytes;
  if (first === 0x80 || lengthBytes > 4 || content > limit) throw new Error("CRL has an invalid DER length.");
  const end = content + (lengthBytes ? der.readUIntBE(start + 2, lengthBytes) : first);
  if (end > limit) throw new Error("CRL is truncated.");
  return { tag: der[start], start, content, end };
}

function sequence(...parts: Buffer[]): Buffer {
  const content = Buffer.concat(parts);
  const header = Buffer.alloc(6);
  header.writeUInt16BE(SEQUENCE << 8 | 0x84);
  header.writeUInt32BE(content.length, 2);
  return Buffer.concat([header, content]);
}

function significantBytes(integer: Buffer): Buffer {
  let start = 0;
  while (start < integer.length - 1 && integer[start] === 0) start++;
  return integer.subarray(start);
}

function pemToDer(body: Buffer): Buffer {
  const text = body.toString("latin1");
  if (!PemConverter.isPem(text)) throw new Error("CRL is neither DER nor PEM.");
  return Buffer.from(PemConverter.decode(text)[0]);
}
