import * as crypto from "crypto";
import * as forge from "node-forge";
import { parseCertificateFile } from "./certParser";
import { CertificateInfo } from "../models/certificate";
import { assertWithinInputLimit, MAX_CERTIFICATES, MAX_PKCS12_KDF_ITERATIONS } from "./limits";

const SECRET_BAG_OID = "1.2.840.113549.1.12.10.1.5";
const CMS_DATA_OID = "1.2.840.113549.1.7.1";
const PBES2_OID = "1.2.840.113549.1.5.13";
const PBKDF2_OID = "1.2.840.113549.1.5.12";
const PBMAC1_OID = "1.2.840.113549.1.5.14";
const HMAC_SHA1_OID = "1.2.840.113549.2.7";
const MAX_PBMAC1_KEY_LENGTH = 512;
const PKCS12_PBE_OID_PREFIX = "1.2.840.113549.1.12.1.";
// Oracle's attribute on trusted certificate bags. node-forge drops bag attributes whose OID it does not know.
forge.pki.oids["2.16.840.1.113894.746875.1.1"] = "trustedKeyUsage";
/** Start of a distinguished name such as "CN=Example CA", which the JDK uses to name the issuers in a key's chain. */
const DISTINGUISHED_NAME = /^(?:[A-Za-z][A-Za-z0-9.]*|\d+(?:\.\d+)+)=/;

export interface Pkcs12Algorithms {
  encryption: string[];
  mac?: string;
  legacy: boolean;
}

const ALGORITHM_NAMES: Record<string, string> = {
  "1.2.840.113549.1.12.1.3": "3DES-CBC (PKCS#12 PBE/SHA-1)",
  "1.2.840.113549.1.12.1.6": "RC2-40-CBC (PKCS#12 PBE/SHA-1)",
  "2.16.840.1.101.3.4.1.2": "AES-128-CBC",
  "2.16.840.1.101.3.4.1.22": "AES-192-CBC",
  "2.16.840.1.101.3.4.1.42": "AES-256-CBC",
  "1.3.14.3.2.26": "SHA-1",
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
  [HMAC_SHA1_OID]: "HMAC-SHA1",
  "1.2.840.113549.2.9": "HMAC-SHA256",
  "1.2.840.113549.2.10": "HMAC-SHA384",
  "1.2.840.113549.2.11": "HMAC-SHA512",
};

// RFC 8018 leaves the PBKDF2 password as octets, and OpenSSL, the JDK and Node all use UTF-8. node-forge uses the low
// byte of each UTF-16 unit instead. The PKCS#12 MAC and the older PBE schemes keep the UTF-16 form it already gets right.
const pbe = (forge.pki as unknown as { pbe: { getCipherForPBES2(oid: string, parameters: forge.asn1.Asn1, password: string): forge.cipher.BlockCipher } }).pbe;
const getCipherForPbes2 = pbe.getCipherForPBES2;
pbe.getCipherForPBES2 = (oid, parameters, password): forge.cipher.BlockCipher => getCipherForPbes2(oid, parameters, forge.util.encodeUtf8(password));

const HMAC_ALGORITHMS: Record<string, { digest: string; outputBytes: number }> = {
  [HMAC_SHA1_OID]: { digest: "sha1", outputBytes: 20 },
  "1.2.840.113549.2.9": { digest: "sha256", outputBytes: 32 },
  "1.2.840.113549.2.10": { digest: "sha384", outputBytes: 48 },
  "1.2.840.113549.2.11": { digest: "sha512", outputBytes: 64 },
};

/** Reads container algorithms without decrypting or exposing key material. */
export function inspectPkcs12Algorithms(raw: Uint8Array): Pkcs12Algorithms {
  const root = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(raw).toString("binary")));
  const pfx = asn1Children(root) ?? [];
  const digestAlgorithm = asn1Children(asn1Children(asn1Children(pfx[2])?.[0])?.[0]);
  const macOid = asn1Oid(digestAlgorithm?.[0]);
  const found = new Set<string>();
  const visit = (node: forge.asn1.Asn1): void => {
    const values = asn1Children(node);
    if (values) {
      const oid = asn1Oid(values[0]);
      if (oid === PBES2_OID) {
        const parameters = asn1Children(values[1]);
        const cipherOid = asn1Oid(asn1Children(parameters?.[1])?.[0]);
        if (cipherOid) found.add(ALGORITHM_NAMES[cipherOid] ?? cipherOid);
      } else if (oid?.startsWith(PKCS12_PBE_OID_PREFIX)) {
        found.add(ALGORITHM_NAMES[oid] ?? oid);
      }
      values.forEach(visit);
      return;
    }
    if (node.type === forge.asn1.Type.OCTETSTRING && typeof node.value === "string") {
      try { visit(forge.asn1.fromDer(forge.util.createBuffer(node.value), false)); } catch { /* encrypted or ordinary bytes */ }
    }
  };
  visit(root);
  const encryption = [...found];
  const mac = macOid === PBMAC1_OID ? pbmac1Name(digestAlgorithm?.[1]) : macOid ? (ALGORITHM_NAMES[macOid] ?? macOid) : undefined;
  return { encryption, mac, legacy: encryption.some(name => /RC2-40|3DES|SHA-1/i.test(name)) || mac === "SHA-1" };
}

export class Pkcs12PasswordError extends Error {
  constructor() {
    super("PKCS#12: invalid password or failed MAC verification");
  }
}

/** The MAC algorithm cannot be verified, so the password cannot be judged right or wrong. */
export class Pkcs12UnsupportedMacError extends Error {
  constructor(detail: string) {
    super(`PKCS#12: unsupported MAC (${detail}); CertView cannot verify this store's integrity`);
  }
}

class Pkcs12IterationError extends Error {}

/**
 * Extracts certificates from a PKCS#12 / PFX binary buffer.
 * Throws Pkcs12PasswordError if the password is wrong or MAC verification fails.
 */
export function parsePkcs12(raw: Uint8Array, password: string): CertificateInfo[] {
  return extractPkcs12CertPems(raw, password).flatMap(pem => {
    try { return parseCertificateFile(pem); } catch { return []; }
  });
}

export function extractPkcs12CertPems(raw: Uint8Array, password: string): string[] {
  return readPkcs12Certificates(raw, password).pems;
}

export interface Pkcs12Certificates {
  pems: string[];
  /** Certificates that belong to no private key and lack the attribute Java needs to list them. */
  ignoredByJava: number;
}

/** Secret keys are skipped: they hold no certificate and are never decrypted. */
export function readPkcs12Certificates(raw: Uint8Array, password: string): Pkcs12Certificates {
  const p12 = openPfx(raw, password, { skipSecretKeys: true });
  const pems: string[] = [];
  let unmarked = 0;
  let hasPrivateKey = false;
  for (const sc of p12.safeContents) {
    for (const bag of sc.safeBags) {
      if (bag.type !== forge.pki.oids.certBag) {
        hasPrivateKey = true;
        continue;
      }
      if ((bag.attributes as Record<string, unknown> | undefined)?.trustedKeyUsage === undefined) unmarked++;
      try {
        // node-forge decodes only RSA certificates; for EC and others it keeps the raw ASN.1.
        if (bag.cert) pems.push(forge.pki.certificateToPem(bag.cert));
        else if (bag.asn1) pems.push(forge.pem.encode({ type: "CERTIFICATE", body: forge.asn1.toDer(bag.asn1).getBytes() }));
      } catch {
        // skip unreadable cert bags
      }
      if (pems.length > MAX_CERTIFICATES) {
        throw new Error(`PKCS#12 file exceeds the maximum of ${MAX_CERTIFICATES} certificates.`);
      }
    }
  }
  // With a private key, unmarked certificates are normally its chain.
  return { pems, ignoredByJava: hasPrivateKey ? 0 : unmarked };
}

export interface ManagedPkcs12Entry {
  alias: string;
  kind: "private-key" | "trusted-certificate";
  certificateDers: Buffer[];
  /** Decrypted PKCS#8 bytes, kept in memory only. */
  pkcs8?: Buffer;
}

/** Reads complete PKCS#12 entries for the explicitly invoked manager. No key bytes are logged or rendered. */
export function readPkcs12Entries(raw: Uint8Array, password: string): ManagedPkcs12Entry[] {
  const p12 = openPfx(raw, password);

  interface BagShape {
    type: string;
    attributes?: Record<string, string[]>;
    key?: forge.pki.PrivateKey | null;
    cert?: forge.pki.Certificate | null;
    asn1?: forge.asn1.Asn1;
  }
  const keys: Array<{ alias?: string; id?: string; pkcs8: Buffer }> = [];
  const certificates: Array<{ alias?: string; id?: string; der: Buffer; trusted: boolean }> = [];
  for (const safe of p12.safeContents) {
    for (const rawBag of safe.safeBags) {
      const bag = rawBag as BagShape;
      const alias = bag.attributes?.friendlyName?.[0];
      const local = bag.attributes?.localKeyId?.[0];
      const id = local === undefined ? undefined : Buffer.from(local, "binary").toString("hex");
      if (bag.type === forge.pki.oids.certBag) {
        const certAsn1 = bag.cert ? forge.pki.certificateToAsn1(bag.cert) : bag.asn1;
        if (certAsn1) certificates.push({ alias, id, der: Buffer.from(forge.asn1.toDer(certAsn1).getBytes(), "binary"), trusted: bag.attributes?.trustedKeyUsage !== undefined });
      } else if (bag.type === forge.pki.oids.pkcs8ShroudedKeyBag || bag.type === forge.pki.oids.keyBag) {
        const privateKeyInfo = bag.key ? forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(bag.key)) : bag.asn1;
        if (privateKeyInfo) keys.push({ alias, id, pkcs8: Buffer.from(forge.asn1.toDer(privateKeyInfo).getBytes(), "binary") });
      }
    }
  }

  const used = new Set<number>();
  const usedAliases = new Set<string>();
  const parsed = certificates.map(certificate => tryParseCertificate(certificate.der));
  const issuerIndex = (index: number): number => parsed.findIndex((candidate, candidateIndex) =>
    candidate !== undefined && !certificates[candidateIndex].trusted && parsed[index]?.checkIssued(candidate));

  const entries: ManagedPkcs12Entry[] = keys.map((key, keyIndex) => {
    const leafIndex = certificates.findIndex(certificate => key.id !== undefined && certificate.id === key.id);
    const fallback = leafIndex >= 0 ? leafIndex : certificates.findIndex((certificate, index) => !used.has(index) && !certificate.trusted);
    const baseAlias = key.alias || `key-${keyIndex + 1}`;
    const chain = new Set<number>();
    for (let index = fallback; index >= 0 && !chain.has(index); index = issuerIndex(index)) chain.add(index);
    certificates.forEach((certificate, index) => {
      if (certificate.trusted) return;
      const named = certificate.alias?.startsWith(`${baseAlias}-chain-`);
      // Unnamed bags in a single-key PKCS#12 are conventionally its intermediate/root chain.
      if (!used.has(index) && (named || (keys.length === 1 && certificate.alias === undefined))) chain.add(index);
    });
    const certificateDers = uniqueDers([...chain].map(index => certificates[index].der));
    if (fallback >= 0) used.add(fallback);
    certificates.forEach((certificate, index) => {
      // An issuer with its own name also stays as an entry: older CertView versions wrote trusted certificates unmarked.
      const chainOnly = certificate.alias === undefined || certificate.alias.startsWith(`${baseAlias}-chain-`) || DISTINGUISHED_NAME.test(certificate.alias);
      if (!certificate.trusted && chainOnly && certificateDers.some(der => der.equals(certificate.der))) used.add(index);
    });
    const alias = uniqueAlias(baseAlias, usedAliases);
    return { alias, kind: "private-key", certificateDers, pkcs8: key.pkcs8 };
  });
  certificates.forEach((certificate, index) => {
    if (!used.has(index)) entries.push({
      alias: uniqueAlias(certificate.alias || `certificate-${index + 1}`, usedAliases),
      kind: "trusted-certificate",
      certificateDers: [certificate.der],
    });
  });
  return entries;
}

function openPfx(raw: Uint8Array, password: string, options: { skipSecretKeys?: boolean } = {}): forge.pkcs12.Pkcs12Pfx {
  assertWithinInputLimit(raw.byteLength, "PKCS#12 file");
  let pfx: forge.asn1.Asn1;
  try {
    pfx = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(raw).toString("binary")));
  } catch (error) {
    throw classifyForgeError(error);
  }
  assertSafePkcs12Iterations(pfx);
  // node-forge only knows the RFC 7292 MAC: verify PBMAC1 here and hand it the PFX without macData.
  const verified = verifyPbmac1(pfx, password);
  try {
    return forge.pkcs12.pkcs12FromAsn1(verified, false, password);
  } catch (error) {
    // node-forge rejects secret bags, but only after checking the MAC, so the copy without them can go without it.
    if (!options.skipSecretKeys || (error as { oid?: unknown }).oid !== SECRET_BAG_OID) throw classifyForgeError(error);
  }
  try {
    return forge.pkcs12.pkcs12FromAsn1(withoutSecretBags(verified), false, password);
  } catch (error) {
    throw classifyForgeError(error);
  }
}

/** Removes secret bags from the unencrypted safe contents, where the JDK writes them, together with the MAC that covered them. */
function withoutSecretBags(pfx: forge.asn1.Asn1): forge.asn1.Asn1 {
  const pfxValues = asn1Children(pfx)!;
  const contentInfos = asn1Children(decodeDataContentInfo(pfxValues[1])) ?? [];
  const kept = contentInfos.map(contentInfo => {
    const bags = asn1Children(decodeDataContentInfo(contentInfo));
    return bags ? dataContentInfo(bags.filter(bag => asn1Oid(asn1Children(bag)?.[0]) !== SECRET_BAG_OID)) : contentInfo;
  });
  return forge.asn1.create(pfx.tagClass, pfx.type, true, [pfxValues[0], dataContentInfo(kept)]);
}

function dataContentInfo(sequence: forge.asn1.Asn1[]): forge.asn1.Asn1 {
  const { Class, Type, create, oidToDer, toDer } = forge.asn1;
  return create(Class.UNIVERSAL, Type.SEQUENCE, true, [
    create(Class.UNIVERSAL, Type.OID, false, oidToDer(CMS_DATA_OID).getBytes()),
    create(Class.CONTEXT_SPECIFIC, 0, true, [
      create(Class.UNIVERSAL, Type.OCTETSTRING, false, toDer(create(Class.UNIVERSAL, Type.SEQUENCE, true, sequence)).getBytes()),
    ]),
  ]);
}

function classifyForgeError(error: unknown): unknown {
  const message = error instanceof Error ? error.message : String(error);
  const unsupported = /unsupported MAC algorithm: (\S+)/i.exec(message);
  if (unsupported) return new Pkcs12UnsupportedMacError(ALGORITHM_NAMES[unsupported[1]] ?? unsupported[1]);
  if (/mac|password|integrity|verify|invalid|decrypt/i.test(message)) return new Pkcs12PasswordError();
  return error;
}

interface Pbmac1Parameters {
  salt: Buffer;
  iterations: forge.asn1.Asn1;
  keyLength?: number;
  prf?: { digest: string; outputBytes: number };
  prfOid: string;
  mac?: { digest: string; outputBytes: number };
  macOid?: string;
}

/** RFC 9579 PBMAC1 parameters: PBKDF2 with an explicit key length, then an HMAC. */
function readPbmac1Parameters(parameters: forge.asn1.Asn1 | undefined): Pbmac1Parameters | undefined {
  const [kdf, scheme] = asn1Children(parameters) ?? [];
  const kdfValues = asn1Children(kdf);
  if (asn1Oid(kdfValues?.[0]) !== PBKDF2_OID) return undefined;
  const [salt, iterations, ...rest] = asn1Children(kdfValues?.[1]) ?? [];
  if (salt?.type !== forge.asn1.Type.OCTETSTRING || typeof salt.value !== "string" || iterations?.type !== forge.asn1.Type.INTEGER) return undefined;
  const keyLengthNode = rest[0]?.type === forge.asn1.Type.INTEGER ? rest.shift() : undefined;
  const prfOid = asn1Oid(asn1Children(rest[0])?.[0]) ?? HMAC_SHA1_OID;
  const macOid = asn1Oid(asn1Children(scheme)?.[0]);
  return {
    salt: Buffer.from(salt.value, "binary"),
    iterations,
    keyLength: keyLengthNode && typeof keyLengthNode.value === "string" ? smallInteger(keyLengthNode.value) : undefined,
    prf: HMAC_ALGORITHMS[prfOid],
    prfOid,
    mac: macOid ? HMAC_ALGORITHMS[macOid] : undefined,
    macOid,
  };
}

function pbmac1Name(parameters: forge.asn1.Asn1 | undefined): string {
  const params = readPbmac1Parameters(parameters);
  if (!params) return "PBMAC1";
  const prf = ALGORITHM_NAMES[params.prfOid] ?? params.prfOid;
  const mac = params.macOid ? (ALGORITHM_NAMES[params.macOid] ?? params.macOid) : "unknown MAC";
  return prf === mac ? `PBMAC1 (PBKDF2-${prf})` : `PBMAC1 (PBKDF2-${prf}, ${mac})`;
}

function verifyPbmac1(pfx: forge.asn1.Asn1, password: string): forge.asn1.Asn1 {
  const pfxValues = asn1Children(pfx);
  const digestInfo = asn1Children(asn1Children(pfxValues?.[2])?.[0]);
  const algorithm = asn1Children(digestInfo?.[0]);
  if (!pfxValues || asn1Oid(algorithm?.[0]) !== PBMAC1_OID) return pfx;

  const params = readPbmac1Parameters(algorithm?.[1]);
  if (!params) throw new Pkcs12UnsupportedMacError("PBMAC1 without PBKDF2 parameters");
  if (!params.prf) throw new Pkcs12UnsupportedMacError(`PBMAC1 PBKDF2 PRF ${params.prfOid}`);
  if (!params.mac) throw new Pkcs12UnsupportedMacError(`PBMAC1 message authentication scheme ${params.macOid ?? "missing"}`);
  if (params.keyLength === undefined || params.keyLength > MAX_PBMAC1_KEY_LENGTH) {
    throw new Pkcs12UnsupportedMacError("PBMAC1 without a valid PBKDF2 key length");
  }
  // A key shorter than the HMAC output lets a forged store pass with a weak MAC key, so refuse it.
  if (params.keyLength < params.mac.outputBytes) {
    throw new Pkcs12UnsupportedMacError(`PBMAC1 HMAC key length of ${params.keyLength} bytes is shorter than the ${params.mac.outputBytes}-byte HMAC output`);
  }
  assertIterationLimit(typeof params.iterations.value === "string" ? params.iterations.value : "", "PKCS#12 PBMAC1");

  const expected = digestInfo?.[1];
  const authSafe = authSafeContent(pfxValues[1]);
  if (expected?.type !== forge.asn1.Type.OCTETSTRING || typeof expected.value !== "string" || authSafe === undefined) {
    throw new Pkcs12UnsupportedMacError("malformed PBMAC1 MacData");
  }
  const key = crypto.pbkdf2Sync(Buffer.from(password, "utf8"), params.salt, smallInteger(params.iterations.value as string)!, params.keyLength, params.prf.digest);
  const actual = crypto.createHmac(params.mac.digest, key).update(authSafe).digest();
  const wanted = Buffer.from(expected.value, "binary");
  if (wanted.length !== actual.length || !crypto.timingSafeEqual(wanted, actual)) throw new Pkcs12PasswordError();
  return forge.asn1.create(pfx.tagClass, pfx.type, true, pfxValues.slice(0, 2));
}

function authSafeContent(contentInfo: forge.asn1.Asn1 | undefined): Buffer | undefined {
  const values = asn1Children(contentInfo);
  const content = asn1Children(values?.[1])?.[0];
  if (asn1Oid(values?.[0]) !== CMS_DATA_OID || content?.type !== forge.asn1.Type.OCTETSTRING) return undefined;
  if (typeof content.value === "string") return Buffer.from(content.value, "binary");
  // BER constructed OCTET STRING: the MAC covers the concatenated primitive segments.
  const segments = asn1Children(content)?.map(part => typeof part.value === "string" ? part.value : undefined);
  return segments?.every(part => part !== undefined) ? Buffer.from(segments.join(""), "binary") : undefined;
}

function smallInteger(encoded: string): number | undefined {
  if (encoded.length === 0 || encoded.length > 6 || (encoded.charCodeAt(0) & 0x80) !== 0) return undefined;
  let value = 0;
  for (let index = 0; index < encoded.length; index += 1) value = value * 256 + encoded.charCodeAt(index);
  return value;
}

/** Java keystores compare aliases without case. */
function uniqueAlias(base: string, used: Set<string>): string {
  for (let suffix = 1; ; suffix += 1) {
    const candidate = suffix === 1 ? base : `${base}-${suffix}`;
    if (used.has(candidate.toLowerCase())) continue;
    used.add(candidate.toLowerCase());
    return candidate;
  }
}

function uniqueDers(ders: Buffer[]): Buffer[] {
  return ders.filter((der, index) => ders.findIndex(other => other.equals(der)) === index);
}

function tryParseCertificate(der: Buffer): crypto.X509Certificate | undefined {
  try { return new crypto.X509Certificate(der); } catch { return undefined; }
}

function assertSafePkcs12Iterations(pfx: forge.asn1.Asn1): void {
  const pfxValues = asn1Children(pfx);
  const macDataValues = asn1Children(pfxValues?.[2]);
  const iterations = macDataValues?.[2];
  if (iterations?.type === forge.asn1.Type.INTEGER && typeof iterations.value === "string") {
    assertIterationLimit(iterations.value, "PKCS#12 MAC");
  }

  const authenticatedSafe = decodeDataContentInfo(pfxValues?.[1]);
  if (!authenticatedSafe) {
    return;
  }

  assertVisibleKdfIterationLimits(authenticatedSafe);
  for (const contentInfo of asn1Children(authenticatedSafe) ?? []) {
    const safeContents = decodeDataContentInfo(contentInfo);
    if (safeContents) {
      assertVisibleKdfIterationLimits(safeContents);
    }
  }
}

function asn1Children(node: forge.asn1.Asn1 | undefined): forge.asn1.Asn1[] | undefined {
  return node && Array.isArray(node.value) ? node.value as forge.asn1.Asn1[] : undefined;
}

function decodeDataContentInfo(contentInfo: forge.asn1.Asn1 | undefined): forge.asn1.Asn1 | undefined {
  const values = asn1Children(contentInfo);
  if (asn1Oid(values?.[0]) !== CMS_DATA_OID) {
    return undefined;
  }

  const wrappedContent = asn1Children(values?.[1])?.[0];
  if (wrappedContent?.type !== forge.asn1.Type.OCTETSTRING || typeof wrappedContent.value !== "string") {
    return undefined;
  }

  try {
    return forge.asn1.fromDer(forge.util.createBuffer(wrappedContent.value), false);
  } catch {
    return undefined;
  }
}

function assertVisibleKdfIterationLimits(root: forge.asn1.Asn1): void {
  const pending = [root];
  while (pending.length > 0) {
    const node = pending.pop()!;
    const values = asn1Children(node);
    if (!values) {
      continue;
    }

    const algorithmOid = asn1Oid(values[0]);
    if (algorithmOid === PBES2_OID) {
      const pbes2Parameters = asn1Children(values[1]);
      const kdf = asn1Children(pbes2Parameters?.[0]);
      if (asn1Oid(kdf?.[0]) === PBKDF2_OID) {
        const pbkdf2Parameters = asn1Children(kdf?.[1]);
        const iterations = pbkdf2Parameters?.[1];
        if (iterations?.type === forge.asn1.Type.INTEGER && typeof iterations.value === "string") {
          assertIterationLimit(iterations.value, "PKCS#12 PBES2");
        }
      }
    } else if (algorithmOid?.startsWith(PKCS12_PBE_OID_PREFIX)) {
      const pbeParameters = asn1Children(values[1]);
      const iterations = pbeParameters?.[1];
      if (iterations?.type === forge.asn1.Type.INTEGER && typeof iterations.value === "string") {
        assertIterationLimit(iterations.value, "PKCS#12 PBE");
      }
    }

    pending.push(...values);
  }
}

function asn1Oid(node: forge.asn1.Asn1 | undefined): string | undefined {
  if (node?.type !== forge.asn1.Type.OID || typeof node.value !== "string") {
    return undefined;
  }
  try {
    return forge.asn1.derToOid(node.value);
  } catch {
    return undefined;
  }
}

function assertIterationLimit(encoded: string, label: string): void {
  if (encoded.length === 0 || (encoded.charCodeAt(0) & 0x80) !== 0) {
    throw new Pkcs12IterationError(`${label} iteration count must be a positive integer.`);
  }

  let firstSignificantByte = 0;
  while (firstSignificantByte < encoded.length && encoded.charCodeAt(firstSignificantByte) === 0) {
    firstSignificantByte += 1;
  }
  if (firstSignificantByte === encoded.length) {
    throw new Pkcs12IterationError(`${label} iteration count must be a positive integer.`);
  }

  const significantBytes = encoded.length - firstSignificantByte;
  const maximumBytes = Math.ceil(Math.log2(MAX_PKCS12_KDF_ITERATIONS + 1) / 8);
  if (significantBytes > maximumBytes) {
    throwIterationLimitError(label);
  }

  let value = 0;
  for (let index = firstSignificantByte; index < encoded.length; index += 1) {
    value = value * 256 + encoded.charCodeAt(index);
  }
  if (value > MAX_PKCS12_KDF_ITERATIONS) {
    throwIterationLimitError(label);
  }
}

function throwIterationLimitError(label: string): never {
  throw new Pkcs12IterationError(`${label} iteration count exceeds the maximum of ${MAX_PKCS12_KDF_ITERATIONS}.`);
}
