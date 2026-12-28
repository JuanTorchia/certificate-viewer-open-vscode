import * as crypto from "crypto";
import { assertWithinInputLimit, MAX_CERTIFICATES } from "./limits";

export type JavaKeystoreType = "JKS" | "JCEKS";
export type KeystoreEntryKind = "private-key" | "trusted-certificate" | "secret-key";

export interface KeystoreEntry {
  alias: string;
  kind: KeystoreEntryKind;
  created: Date;
  /** Index into `certificatePems` of each certificate this entry holds. */
  certificateIndexes: number[];
  /** ProtectedPrivateKeyInfo bytes for a JKS private-key entry. Never logged or rendered. */
  protectedKey?: Buffer;
  /** DER certificates owned by this entry, retained for safe offline rewrites. */
  certificateDers: Buffer[];
}

export interface JavaKeystore {
  type: JavaKeystoreType;
  entries: KeystoreEntry[];
  /** PEM of every certificate in the store, in entry order. Parsed and linted by the caller. */
  certificatePems: string[];
}

export class KeystorePasswordError extends Error {
  constructor() {
    super("Keystore: invalid password or failed integrity check");
  }
}

const JKS_MAGIC = 0xfeedfeed;
const JCEKS_MAGIC = 0xcececece;
const DIGEST_LENGTH = 20;
const MAX_ENTRIES = 1_000;
const MAX_SERIALIZATION_DEPTH = 32;

export function detectJavaKeystore(raw: Uint8Array): JavaKeystoreType | undefined {
  if (raw.byteLength < 4) return undefined;
  const magic = Buffer.from(raw.buffer, raw.byteOffset, 4).readUInt32BE(0);
  if (magic === JKS_MAGIC) return "JKS";
  if (magic === JCEKS_MAGIC) return "JCEKS";
  return undefined;
}

/**
 * Reads the certificates of a JKS or JCEKS keystore after checking its integrity digest with the
 * store password. Private and secret key entries are listed by alias only; their protected bytes
 * are skipped and never decrypted.
 */
export function parseJavaKeystore(raw: Uint8Array, password: string): JavaKeystore {
  assertWithinInputLimit(raw.byteLength, "Keystore file");
  const type = detectJavaKeystore(raw);
  if (!type) throw new Error("Not a JKS or JCEKS keystore.");
  const data = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (data.length < 12 + DIGEST_LENGTH) throw new Error("Keystore is truncated.");

  const body = data.subarray(0, data.length - DIGEST_LENGTH);
  const reader = new ByteReader(body);
  reader.u32();
  const version = reader.u32();
  if (version !== 1 && version !== 2) throw new Error(`Unsupported ${type} version ${version}.`);
  const count = reader.u32();
  if (count > MAX_ENTRIES) throw new Error(`Keystore declares ${count} entries; CertView reads at most ${MAX_ENTRIES}.`);

  const entries: KeystoreEntry[] = [];
  const certificatePems: string[] = [];
  const readCertificate = (): { index: number; der: Buffer } => {
    if (version === 2) {
      const certType = reader.utf();
      if (certType !== "X.509") throw new Error(`Unsupported certificate type ${certType}.`);
    }
    const der = Buffer.from(reader.bytes(reader.u32()));
    certificatePems.push(certificateDerToPem(der));
    if (certificatePems.length > MAX_CERTIFICATES) {
      throw new Error(`Keystore exceeds the maximum of ${MAX_CERTIFICATES} certificates.`);
    }
    return { index: certificatePems.length - 1, der };
  };

  for (let i = 0; i < count; i++) {
    const tag = reader.u32();
    const alias = reader.utf();
    const created = new Date(Number(reader.u64()));
    if (tag === 1) {
      const protectedKey = Buffer.from(reader.bytes(reader.u32()));
      const chainLength = reader.u32();
      if (chainLength > MAX_CERTIFICATES) throw new Error(`Entry ${alias} declares ${chainLength} certificates.`);
      const certificateIndexes: number[] = [];
      const certificateDers: Buffer[] = [];
      for (let c = 0; c < chainLength; c++) {
        const certificate = readCertificate();
        certificateIndexes.push(certificate.index);
        certificateDers.push(certificate.der);
      }
      entries.push({ alias, kind: "private-key", created, certificateIndexes, protectedKey, certificateDers });
    } else if (tag === 2) {
      const certificate = readCertificate();
      entries.push({ alias, kind: "trusted-certificate", created, certificateIndexes: [certificate.index], certificateDers: [certificate.der] });
    } else if (tag === 3 && type === "JCEKS") {
      skipSerializedObject(reader);
      entries.push({ alias, kind: "secret-key", created, certificateIndexes: [], certificateDers: [] });
    } else {
      throw new Error(`Unknown ${type} entry tag ${tag}.`);
    }
  }
  if (reader.remaining() !== 0) throw new Error("Unexpected data after the last keystore entry.");
  // Checked after the structure, so a damaged file reports where it broke rather than a wrong password.
  if (!keystoreDigest(body, password).equals(data.subarray(data.length - DIGEST_LENGTH))) {
    throw new KeystorePasswordError();
  }
  return { type, entries, certificatePems };
}

/** SHA-1 over the password as UTF-16BE, the "Mighty Aphrodite" salt and the store body, as in the JDK. */
export function keystoreDigest(body: Buffer, password: string): Buffer {
  const passwordBytes = Buffer.alloc(password.length * 2);
  for (let i = 0; i < password.length; i++) passwordBytes.writeUInt16BE(password.charCodeAt(i), i * 2);
  return crypto.createHash("sha1").update(passwordBytes).update("Mighty Aphrodite", "utf8").update(body).digest();
}

export function certificateDerToPem(der: Buffer): string {
  const base64 = der.toString("base64").replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN CERTIFICATE-----\n${base64}-----END CERTIFICATE-----\n`;
}

const JKS_KEY_PROTECTOR_OID = "1.3.6.1.4.1.42.2.17.1.1";

/** Writes a version-2 JKS accepted by the JDK. JCEKS secret-key entries are intentionally unsupported. */
export function writeJks(entries: KeystoreEntry[], password: string): Buffer {
  if (entries.some(entry => entry.kind === "secret-key")) throw new Error("Secret-key entries cannot be written or converted.");
  const parts: Buffer[] = [u32(JKS_MAGIC), u32(2), u32(entries.length)];
  const aliases = new Set<string>();
  for (const entry of entries) {
    assertAlias(entry.alias);
    // The JDK lowercases the alias it looks up but not the one it reads, so an uppercase alias would be unreachable.
    const alias = entry.alias.toLowerCase();
    if (aliases.has(alias)) throw new Error(`JKS aliases are not case-sensitive and ${entry.alias} is repeated. Rename one of the entries first.`);
    aliases.add(alias);
    parts.push(u32(entry.kind === "private-key" ? 1 : 2), writeUtf(alias), u64(entry.created.getTime()));
    if (entry.kind === "private-key") {
      if (!entry.protectedKey) throw new Error(`Private-key entry ${entry.alias} has no protected key.`);
      parts.push(u32(entry.protectedKey.length), entry.protectedKey, u32(entry.certificateDers.length));
      for (const certificate of entry.certificateDers) parts.push(writeCertificate(certificate));
    } else {
      if (entry.certificateDers.length !== 1) throw new Error(`Trusted certificate ${entry.alias} must contain exactly one certificate.`);
      parts.push(writeCertificate(entry.certificateDers[0]));
    }
  }
  const body = Buffer.concat(parts);
  return Buffer.concat([body, keystoreDigest(body, password)]);
}

/** JDK KeyProtector algorithm used by JKS private-key entries. */
export function protectJksPrivateKey(pkcs8: Uint8Array, password: string): Buffer {
  const plain = Buffer.from(pkcs8);
  const passwordBytes = javaPasswordBytes(password);
  const salt = crypto.randomBytes(DIGEST_LENGTH);
  const encrypted = Buffer.alloc(plain.length);
  let digest = salt;
  // JKS KeyProtector fixes this SHA-1 stream in its wire format. It is format compatibility, not password hashing.
  for (let offset = 0; offset < plain.length; offset += DIGEST_LENGTH) {
    digest = crypto.createHash("sha1").update(passwordBytes).update(digest).digest();
    for (let index = 0; index < Math.min(DIGEST_LENGTH, plain.length - offset); index++) encrypted[offset + index] = plain[offset + index] ^ digest[index];
  }
  const checksum = crypto.createHash("sha1").update(passwordBytes).update(plain).digest();
  const protectedBytes = Buffer.concat([salt, encrypted, checksum]);
  return derSequence(derSequence(derOid(JKS_KEY_PROTECTOR_OID)), derOctetString(protectedBytes));
}

export function recoverJksPrivateKey(protectedInfo: Uint8Array, password: string): Buffer {
  const outer = readDer(Buffer.from(protectedInfo), 0);
  if (outer.tag !== 0x30 || outer.end !== protectedInfo.byteLength) throw new Error("Invalid JKS protected private key.");
  const algorithm = readDer(outer.content, 0);
  const oid = readDer(algorithm.content, 0);
  if (oid.tag !== 0x06 || decodeOid(oid.content) !== JKS_KEY_PROTECTOR_OID) throw new Error("Unsupported JKS key-protection algorithm.");
  const encrypted = readDer(outer.content, algorithm.end);
  if (encrypted.tag !== 0x04 || encrypted.end !== outer.content.length || encrypted.content.length < DIGEST_LENGTH * 2) throw new Error("Invalid JKS protected private key.");
  const salt = encrypted.content.subarray(0, DIGEST_LENGTH);
  const cipher = encrypted.content.subarray(DIGEST_LENGTH, encrypted.content.length - DIGEST_LENGTH);
  const expected = encrypted.content.subarray(encrypted.content.length - DIGEST_LENGTH);
  const passwordBytes = javaPasswordBytes(password);
  const plain = Buffer.alloc(cipher.length);
  let digest = salt;
  // JKS KeyProtector fixes this SHA-1 stream in its wire format. It is format compatibility, not password hashing.
  for (let offset = 0; offset < cipher.length; offset += DIGEST_LENGTH) {
    digest = crypto.createHash("sha1").update(passwordBytes).update(digest).digest();
    for (let index = 0; index < Math.min(DIGEST_LENGTH, cipher.length - offset); index++) plain[offset + index] = cipher[offset + index] ^ digest[index];
  }
  const actual = crypto.createHash("sha1").update(passwordBytes).update(plain).digest();
  if (!crypto.timingSafeEqual(actual, expected)) throw new KeystorePasswordError();
  return plain;
}

export function trustedCertificateEntry(alias: string, der: Uint8Array, created = new Date()): KeystoreEntry {
  return { alias, kind: "trusted-certificate", created, certificateIndexes: [], certificateDers: [Buffer.from(der)] };
}

export function privateKeyEntry(alias: string, pkcs8: Uint8Array, chain: Uint8Array[], password: string, created = new Date()): KeystoreEntry {
  if (chain.length === 0) throw new Error("A private-key entry needs a certificate chain.");
  return { alias, kind: "private-key", created, certificateIndexes: [], protectedKey: protectJksPrivateKey(pkcs8, password), certificateDers: chain.map(Buffer.from) };
}

function javaPasswordBytes(password: string): Buffer {
  const result = Buffer.alloc(password.length * 2);
  for (let index = 0; index < password.length; index++) result.writeUInt16BE(password.charCodeAt(index), index * 2);
  return result;
}

function writeCertificate(der: Buffer): Buffer { return Buffer.concat([writeUtf("X.509"), u32(der.length), der]); }
function assertAlias(alias: string): void {
  if (!alias.trim()) throw new Error("Alias cannot be blank.");
  if (Buffer.byteLength(alias, "utf8") > 65_535) throw new Error("Alias is too long.");
}
function writeUtf(value: string): Buffer {
  const bytes = Buffer.from(value, "utf8");
  const size = Buffer.alloc(2); size.writeUInt16BE(bytes.length); return Buffer.concat([size, bytes]);
}
function u32(value: number): Buffer { const result = Buffer.alloc(4); result.writeUInt32BE(value >>> 0); return result; }
function u64(value: number): Buffer { const result = Buffer.alloc(8); result.writeBigUInt64BE(BigInt(value)); return result; }

interface DerValue { tag: number; content: Buffer; end: number }
function readDer(data: Buffer, offset: number): DerValue {
  if (offset + 2 > data.length) throw new Error("Truncated DER.");
  const tag = data[offset]; let cursor = offset + 1; const first = data[cursor++]; let length = first;
  if (first & 0x80) { const count = first & 0x7f; if (count < 1 || count > 4 || cursor + count > data.length) throw new Error("Invalid DER length."); length = 0; for (let i = 0; i < count; i++) length = length * 256 + data[cursor++]; }
  const end = cursor + length; if (end > data.length) throw new Error("Truncated DER.");
  return { tag, content: data.subarray(cursor, end), end };
}
function derLength(length: number): Buffer { if (length < 128) return Buffer.from([length]); const bytes: number[] = []; for (let n = length; n > 0; n >>>= 8) bytes.unshift(n & 0xff); return Buffer.from([0x80 | bytes.length, ...bytes]); }
function der(tag: number, content: Buffer): Buffer { return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]); }
function derSequence(...values: Buffer[]): Buffer { return der(0x30, Buffer.concat(values)); }
function derOctetString(value: Buffer): Buffer { return der(0x04, value); }
function derOid(value: string): Buffer {
  const arcs = value.split(".").map(Number); const bytes = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) { const groups = [arc & 0x7f]; for (let n = Math.floor(arc / 128); n > 0; n = Math.floor(n / 128)) groups.unshift((n & 0x7f) | 0x80); bytes.push(...groups); }
  return der(0x06, Buffer.from(bytes));
}
function decodeOid(value: Buffer): string {
  if (!value.length) throw new Error("Invalid OID."); const arcs = [Math.min(2, Math.floor(value[0] / 40)), 0]; arcs[1] = value[0] - arcs[0] * 40;
  let current = 0; for (const byte of value.subarray(1)) { current = current * 128 + (byte & 0x7f); if (!(byte & 0x80)) { arcs.push(current); current = 0; } } return arcs.join(".");
}

class ByteReader {
  private offset = 0;
  constructor(private readonly data: Buffer) {}

  remaining(): number {
    return this.data.length - this.offset;
  }

  private take(length: number): Buffer {
    if (length < 0 || length > this.remaining()) throw new Error("Keystore is truncated.");
    const slice = this.data.subarray(this.offset, this.offset + length);
    this.offset += length;
    return slice;
  }

  u8(): number { return this.take(1).readUInt8(0); }
  u16(): number { return this.take(2).readUInt16BE(0); }
  u32(): number { return this.take(4).readUInt32BE(0); }
  i32(): number { return this.take(4).readInt32BE(0); }
  u64(): bigint { return this.take(8).readBigUInt64BE(0); }
  bytes(length: number): Buffer { return this.take(length); }
  skip(length: number): void { this.take(length); }
  unread(): void { this.offset -= 1; }
  // Java writes modified UTF-8; it differs from UTF-8 only for NUL and supplementary characters.
  utf(): string { return this.take(this.u16()).toString("utf8"); }
  longUtf(): string { return this.take(Number(this.u64())).toString("utf8"); }
}

// ── Java object serialization (JCEKS secret key entries) ──────────────────────
// A JCEKS secret key entry is a serialized javax.crypto.SealedObject with no length prefix, so
// the stream is walked just far enough to find where it ends. Its contents are not kept.

const TC_NULL = 0x70;
const TC_REFERENCE = 0x71;
const TC_CLASSDESC = 0x72;
const TC_OBJECT = 0x73;
const TC_STRING = 0x74;
const TC_ARRAY = 0x75;
const TC_BLOCKDATA = 0x77;
const TC_ENDBLOCKDATA = 0x78;
const TC_LONGSTRING = 0x7c;
const STREAM_MAGIC = 0xaced;
const BASE_HANDLE = 0x7e0000;
const SC_WRITE_METHOD = 0x01;
const PRIMITIVE_SIZES: Record<string, number> = { B: 1, Z: 1, C: 2, S: 2, I: 4, F: 4, J: 8, D: 8 };

interface ClassDesc {
  name: string;
  flags: number;
  fields: Array<{ type: string }>;
  superDesc?: ClassDesc;
}

function skipSerializedObject(reader: ByteReader): void {
  if (reader.u16() !== STREAM_MAGIC || reader.u16() !== 5) throw new Error("Unsupported JCEKS secret key entry.");
  const handles: unknown[] = [];
  readContent(reader, handles, 0);
}

function readContent(reader: ByteReader, handles: unknown[], depth: number): unknown {
  if (depth > MAX_SERIALIZATION_DEPTH) throw new Error("JCEKS secret key entry is nested too deeply.");
  const tag = reader.u8();
  switch (tag) {
    case TC_NULL:
      return undefined;
    case TC_REFERENCE: {
      const handle = reader.i32() - BASE_HANDLE;
      if (handle < 0 || handle >= handles.length) throw new Error("Invalid reference in JCEKS secret key entry.");
      return handles[handle];
    }
    case TC_STRING: {
      const value = reader.utf();
      handles.push(value);
      return value;
    }
    case TC_LONGSTRING: {
      const value = reader.longUtf();
      handles.push(value);
      return value;
    }
    case TC_CLASSDESC:
      return readClassDesc(reader, handles, depth);
    case TC_OBJECT: {
      const desc = expectClassDesc(readContent(reader, handles, depth + 1));
      handles.push(desc);
      const hierarchy: ClassDesc[] = [];
      for (let current: ClassDesc | undefined = desc; current; current = current.superDesc) hierarchy.unshift(current);
      for (const cls of hierarchy) {
        for (const field of cls.fields) readFieldValue(reader, handles, field.type, depth);
        if (cls.flags & SC_WRITE_METHOD) skipAnnotations(reader, handles, depth);
      }
      return desc;
    }
    case TC_ARRAY: {
      const desc = expectClassDesc(readContent(reader, handles, depth + 1));
      handles.push(desc);
      const length = reader.i32();
      if (length < 0) throw new Error("Invalid array length in JCEKS secret key entry.");
      const elementType = desc.name.charAt(1);
      const size = PRIMITIVE_SIZES[elementType];
      if (size) reader.skip(length * size);
      else for (let i = 0; i < length; i++) readContent(reader, handles, depth + 1);
      return desc;
    }
    default:
      throw new Error(`Unsupported serialization tag 0x${tag.toString(16)} in JCEKS secret key entry.`);
  }
}

function readClassDesc(reader: ByteReader, handles: unknown[], depth: number): ClassDesc {
  const desc: ClassDesc = { name: reader.utf(), flags: 0, fields: [] };
  reader.skip(8);
  handles.push(desc);
  desc.flags = reader.u8();
  const fieldCount = reader.u16();
  for (let i = 0; i < fieldCount; i++) {
    const type = String.fromCharCode(reader.u8());
    reader.utf();
    if (type === "[" || type === "L") readContent(reader, handles, depth + 1);
    desc.fields.push({ type });
  }
  skipAnnotations(reader, handles, depth);
  const superDesc = readContent(reader, handles, depth + 1);
  desc.superDesc = superDesc === undefined ? undefined : expectClassDesc(superDesc);
  return desc;
}

function readFieldValue(reader: ByteReader, handles: unknown[], type: string, depth: number): void {
  const size = PRIMITIVE_SIZES[type];
  if (size) reader.skip(size);
  else readContent(reader, handles, depth + 1);
}

function skipAnnotations(reader: ByteReader, handles: unknown[], depth: number): void {
  for (;;) {
    const tag = reader.u8();
    if (tag === TC_ENDBLOCKDATA) return;
    if (tag === TC_BLOCKDATA) {
      reader.skip(reader.u8());
      continue;
    }
    reader.unread();
    readContent(reader, handles, depth + 1);
  }
}

function expectClassDesc(value: unknown): ClassDesc {
  if (!value || typeof value !== "object" || !("fields" in value)) throw new Error("Invalid class descriptor in JCEKS secret key entry.");
  return value as ClassDesc;
}
