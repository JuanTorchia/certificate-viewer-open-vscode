import * as forge from "node-forge";
import { parseCertificateFile } from "./certParser";
import { CertificateInfo } from "../models/certificate";
import { assertWithinInputLimit, MAX_CERTIFICATES, MAX_PKCS12_KDF_ITERATIONS } from "./limits";

const CMS_DATA_OID = "1.2.840.113549.1.7.1";
const PBES2_OID = "1.2.840.113549.1.5.13";
const PBKDF2_OID = "1.2.840.113549.1.5.12";
const PKCS12_PBE_OID_PREFIX = "1.2.840.113549.1.12.1.";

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
};

/** Reads container algorithms without decrypting or exposing key material. */
export function inspectPkcs12Algorithms(raw: Uint8Array): Pkcs12Algorithms {
  const root = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(raw).toString("binary")));
  const pfx = asn1Children(root) ?? [];
  const digestAlgorithm = asn1Children(asn1Children(asn1Children(pfx[2])?.[0])?.[0])?.[0];
  const macOid = asn1Oid(digestAlgorithm);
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
  const mac = macOid ? (ALGORITHM_NAMES[macOid] ?? macOid) : undefined;
  return { encryption, mac, legacy: encryption.some(name => /RC2-40|3DES|SHA-1/i.test(name)) || mac === "SHA-1" };
}

export class Pkcs12PasswordError extends Error {
  constructor() {
    super("PKCS#12: invalid password or failed MAC verification");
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
  assertWithinInputLimit(raw.byteLength, "PKCS#12 file");
  let p12: forge.pkcs12.Pkcs12Pfx;
  try {
    const buf = forge.util.createBuffer(Buffer.from(raw).toString("binary"));
    const asn1 = forge.asn1.fromDer(buf);
    assertSafePkcs12Iterations(asn1);
    p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password);
  } catch (e) {
    if (e instanceof Pkcs12IterationError) {
      throw e;
    }
    const msg = e instanceof Error ? e.message : String(e);
    if (/mac|password|integrity|verify|invalid/i.test(msg)) {
      throw new Pkcs12PasswordError();
    }
    throw e;
  }

  const pems: string[] = [];
  for (const sc of p12.safeContents) {
    for (const bag of sc.safeBags) {
      if (bag.type !== forge.pki.oids.certBag) {
        continue;
      }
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
  return pems;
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
  assertWithinInputLimit(raw.byteLength, "PKCS#12 file");
  let p12: forge.pkcs12.Pkcs12Pfx;
  try {
    const asn1 = forge.asn1.fromDer(forge.util.createBuffer(Buffer.from(raw).toString("binary")));
    assertSafePkcs12Iterations(asn1);
    p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/mac|password|integrity|verify|decrypt/i.test(message)) throw new Pkcs12PasswordError();
    throw error;
  }

  interface BagShape {
    type: string;
    attributes?: Record<string, string[]>;
    key?: forge.pki.PrivateKey | null;
    cert?: forge.pki.Certificate | null;
    asn1?: forge.asn1.Asn1;
  }
  const keys: Array<{ alias?: string; id?: string; pkcs8: Buffer }> = [];
  const certificates: Array<{ alias?: string; id?: string; der: Buffer }> = [];
  for (const safe of p12.safeContents) {
    for (const rawBag of safe.safeBags) {
      const bag = rawBag as BagShape;
      const alias = bag.attributes?.friendlyName?.[0];
      const local = bag.attributes?.localKeyId?.[0];
      const id = local === undefined ? undefined : Buffer.from(local, "binary").toString("hex");
      if (bag.type === forge.pki.oids.certBag) {
        const certAsn1 = bag.cert ? forge.pki.certificateToAsn1(bag.cert) : bag.asn1;
        if (certAsn1) certificates.push({ alias, id, der: Buffer.from(forge.asn1.toDer(certAsn1).getBytes(), "binary") });
      } else if (bag.type === forge.pki.oids.pkcs8ShroudedKeyBag || bag.type === forge.pki.oids.keyBag) {
        const privateKeyInfo = bag.key ? forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(bag.key)) : bag.asn1;
        if (privateKeyInfo) keys.push({ alias, id, pkcs8: Buffer.from(forge.asn1.toDer(privateKeyInfo).getBytes(), "binary") });
      }
    }
  }

  const used = new Set<number>();
  const usedAliases = new Set<string>();
  const entries: ManagedPkcs12Entry[] = keys.map((key, keyIndex) => {
    const leafIndex = certificates.findIndex((certificate, index) => !used.has(index) && key.id !== undefined && certificate.id === key.id);
    const fallback = leafIndex >= 0 ? leafIndex : certificates.findIndex((_certificate, index) => !used.has(index));
    const certificateDers: Buffer[] = [];
    if (fallback >= 0) { used.add(fallback); certificateDers.push(certificates[fallback].der); }
    const baseAlias = key.alias || `key-${keyIndex + 1}`;
    // Unnamed bags in a single-key PKCS#12 are conventionally its intermediate/root chain.
    // Named unmatched bags are independent trusted-certificate entries and must not be swallowed.
    if (keys.length === 1) certificates.forEach((certificate, index) => {
      if (!used.has(index) && (certificate.alias === undefined || certificate.alias.startsWith(`${baseAlias}-chain-`))) {
        used.add(index); certificateDers.push(certificate.der);
      }
    });
    const alias = uniqueAlias(baseAlias, usedAliases); usedAliases.add(alias);
    return { alias, kind: "private-key", certificateDers, pkcs8: key.pkcs8 };
  });
  certificates.forEach((certificate, index) => {
    if (!used.has(index)) entries.push({
      alias: uniqueAlias(certificate.alias || `certificate-${index + 1}`, usedAliases),
      kind: "trusted-certificate",
      certificateDers: [certificate.der],
    }); usedAliases.add(entries[entries.length - 1].alias);
  });
  return entries;
}

function uniqueAlias(base: string, used: Set<string>): string {
  for (let suffix = 1; ; suffix += 1) { const candidate = suffix === 1 ? base : `${base}-${suffix}`; if (!used.has(candidate)) return candidate; }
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
