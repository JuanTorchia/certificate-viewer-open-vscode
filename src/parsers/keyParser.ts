import * as crypto from "crypto";
import * as forge from "node-forge";
import { splitPemBlocks } from "./pemParser";

export interface KeyInfo {
  kind: "public" | "private";
  algorithm: string;
  display: string;
  keySize?: number;
  curve?: string;
  publicExponent?: string;
  format: string;
  publicKeyPem?: string;
  spkiFingerprints?: {
    sha1: string;
    sha256: string;
  };
  encrypted?: boolean;
  /** How a PQC private key is stored in its PKCS#8, e.g. "seed (32 bytes)". */
  encoding?: string;
  /** OpenSSH-style key fingerprint, e.g. "SHA256:…" for SSH keys. */
  fingerprint?: string;
  note?: string;
}

interface PqcAlgorithm {
  name: string;
  family: "ML-DSA" | "ML-KEM" | "SLH-DSA";
  /** ML-DSA/ML-KEM seed and expanded private key sizes (FIPS 204/203). */
  seedBytes?: number;
  expandedBytes?: number;
  /** ML-KEM module rank k: the encapsulation key sits at offset 384k of the expanded key. */
  rank?: number;
  /** SLH-DSA security parameter n: the private key is SK.seed || SK.prf || PK.seed || PK.root. */
  n?: number;
}

const PQC_ALGORITHMS: Record<string, PqcAlgorithm> = {
  "2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44", family: "ML-DSA", seedBytes: 32, expandedBytes: 2560 },
  "2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65", family: "ML-DSA", seedBytes: 32, expandedBytes: 4032 },
  "2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87", family: "ML-DSA", seedBytes: 32, expandedBytes: 4896 },
  "2.16.840.1.101.3.4.4.1": { name: "ML-KEM-512", family: "ML-KEM", seedBytes: 64, expandedBytes: 1632, rank: 2 },
  "2.16.840.1.101.3.4.4.2": { name: "ML-KEM-768", family: "ML-KEM", seedBytes: 64, expandedBytes: 2400, rank: 3 },
  "2.16.840.1.101.3.4.4.3": { name: "ML-KEM-1024", family: "ML-KEM", seedBytes: 64, expandedBytes: 3168, rank: 4 },
  "2.16.840.1.101.3.4.3.20": { name: "SLH-DSA-SHA2-128S", family: "SLH-DSA", n: 16 },
  "2.16.840.1.101.3.4.3.21": { name: "SLH-DSA-SHA2-128F", family: "SLH-DSA", n: 16 },
  "2.16.840.1.101.3.4.3.22": { name: "SLH-DSA-SHA2-192S", family: "SLH-DSA", n: 24 },
  "2.16.840.1.101.3.4.3.23": { name: "SLH-DSA-SHA2-192F", family: "SLH-DSA", n: 24 },
  "2.16.840.1.101.3.4.3.24": { name: "SLH-DSA-SHA2-256S", family: "SLH-DSA", n: 32 },
  "2.16.840.1.101.3.4.3.25": { name: "SLH-DSA-SHA2-256F", family: "SLH-DSA", n: 32 },
  "2.16.840.1.101.3.4.3.26": { name: "SLH-DSA-SHAKE-128S", family: "SLH-DSA", n: 16 },
  "2.16.840.1.101.3.4.3.27": { name: "SLH-DSA-SHAKE-128F", family: "SLH-DSA", n: 16 },
  "2.16.840.1.101.3.4.3.28": { name: "SLH-DSA-SHAKE-192S", family: "SLH-DSA", n: 24 },
  "2.16.840.1.101.3.4.3.29": { name: "SLH-DSA-SHAKE-192F", family: "SLH-DSA", n: 24 },
  "2.16.840.1.101.3.4.3.30": { name: "SLH-DSA-SHAKE-256S", family: "SLH-DSA", n: 32 },
  "2.16.840.1.101.3.4.3.31": { name: "SLH-DSA-SHAKE-256F", family: "SLH-DSA", n: 32 },
};

interface PqcPrivateKey {
  oid: string;
  algorithm: PqcAlgorithm;
  encoding: string;
  seed?: Buffer;
  expanded?: Buffer;
  /** Raw private key octets (SLH-DSA, or an ML-DSA/ML-KEM key of unexpected shape). */
  raw: Buffer;
}

export function isEncryptedPrivateKey(raw: Uint8Array): boolean {
  const text = Buffer.from(raw).toString("utf8");
  return /-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(text) || /Proc-Type: 4,ENCRYPTED/.test(text);
}

export function parseKeyFile(raw: Uint8Array, filename: string): KeyInfo[] {
  const text = Buffer.from(raw).toString("utf8");
  const format = keyFileFormat(raw, filename, text);
  if (format === "PEM") {
    const keyBlocks = splitPemBlocks(text).filter(isKeyPemBlock);
    if (keyBlocks.length > 1) return keyBlocks.map(block => keyInfoFromPemBlock(block.pem));
  }
  if (isEncryptedPrivateKey(raw) || isEncryptedPkcs8Der(raw)) {
    return [{
      kind: "private",
      algorithm: "Encrypted private key",
      display: "Encrypted private key",
      format,
      encrypted: true,
      note: "CertView does not prompt for private key passwords or decrypt encrypted private keys.",
    }];
  }
  if (looksLikeJwk(text)) {
    return [keyInfoFromObject(crypto.createPublicKey({ key: JSON.parse(text), format: "jwk" }), "JWK")];
  }
  const isPrivate = /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/.test(text);
  const isPublic = /-----BEGIN (?:[A-Z ]+ )?PUBLIC KEY-----/.test(text);
  if (isPrivate) return [privateKeyInfo(pemBody(text, "PRIVATE KEY"), format, () => crypto.createPrivateKey(text))];
  if (isPublic) return [publicKeyInfo(pemBody(text, "PUBLIC KEY"), format, () => crypto.createPublicKey(text))];
  return [parseDerKey(raw, filename)];
}

export function parseKeyPemBlocks(text: string): KeyInfo[] {
  return splitPemBlocks(text).filter(isKeyPemBlock).map(block => keyInfoFromPemBlock(block.pem, true));
}

function keyFileFormat(raw: Uint8Array, filename: string, text: string): string {
  if (filename.toLowerCase().endsWith(".jwk") || looksLikeJwk(text)) return "JWK";
  if (/-----BEGIN [^-]+-----/.test(text)) return "PEM";
  return "DER";
}

function isKeyPemBlock(block: { type: string }): boolean {
  return /(?:^| )PRIVATE KEY$/.test(block.type) || /(?:^| )PUBLIC KEY$/.test(block.type);
}

function keyInfoFromPemBlock(pem: string, tolerateErrors = false): KeyInfo {
  if (/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(pem) || /Proc-Type: 4,ENCRYPTED/.test(pem)) {
    return {
      kind: "private",
      algorithm: "Encrypted private key",
      display: "Encrypted private key",
      format: "PEM",
      encrypted: true,
      note: "CertView does not prompt for private key passwords or decrypt encrypted private keys.",
    };
  }
  const isPrivate = /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/.test(pem);
  try {
    return isPrivate
      ? privateKeyInfo(pemBody(pem, "PRIVATE KEY"), "PEM", () => crypto.createPrivateKey(pem))
      : publicKeyInfo(pemBody(pem, "PUBLIC KEY"), "PEM", () => crypto.createPublicKey(pem));
  } catch (error) {
    if (!tolerateErrors) throw error;
    return {
      kind: isPrivate ? "private" : "public",
      algorithm: `Unsupported ${isPrivate ? "private" : "public"} key`,
      display: `Unsupported ${isPrivate ? "private" : "public"} key`,
      format: "PEM",
      note: error instanceof Error ? error.message : String(error),
    };
  }
}

function isEncryptedPkcs8Der(raw: Uint8Array): boolean {
  try {
    const root = forge.asn1.fromDer(Buffer.from(raw).toString("binary"));
    if (!Array.isArray(root.value) || root.value.length < 2) return false;
    const algorithmIdentifier = root.value[0] as forge.asn1.Asn1;
    const encryptedData = root.value[1] as forge.asn1.Asn1;
    return root.type === forge.asn1.Type.SEQUENCE &&
      Array.isArray(algorithmIdentifier.value) &&
      algorithmIdentifier.type === forge.asn1.Type.SEQUENCE &&
      encryptedData.type === forge.asn1.Type.OCTETSTRING;
  } catch {
    return false;
  }
}

function keyInfoFromObject(key: crypto.KeyObject, format: string): KeyInfo {
  const details = key.asymmetricKeyDetails ?? {};
  const publicKeyPem = key.type === "private"
    ? crypto.createPublicKey(key).export({ type: "spki", format: "pem" }).toString()
    : key.export({ type: "spki", format: "pem" }).toString();
  const spkiDer = key.type === "private"
    ? crypto.createPublicKey(key).export({ type: "spki", format: "der" }) as Buffer
    : key.export({ type: "spki", format: "der" }) as Buffer;
  return {
    kind: key.type === "private" ? "private" : "public",
    algorithm: (key.asymmetricKeyType ?? "unknown").toUpperCase(),
    display: keyDisplay((key.asymmetricKeyType ?? "unknown").toUpperCase(), "modulusLength" in details ? details.modulusLength : undefined, "namedCurve" in details && typeof details.namedCurve === "string" ? friendlyCurveName(details.namedCurve) : undefined),
    keySize: "modulusLength" in details ? details.modulusLength : undefined,
    curve: "namedCurve" in details && typeof details.namedCurve === "string" ? friendlyCurveName(details.namedCurve) : undefined,
    publicExponent: "publicExponent" in details && details.publicExponent !== undefined ? details.publicExponent.toString() : undefined,
    format,
    publicKeyPem,
    spkiFingerprints: {
      sha1: fingerprint(spkiDer, "sha1"),
      sha256: fingerprint(spkiDer, "sha256"),
    },
  };
}

function keyDisplay(type: string, keySize?: number, curve?: string): string {
  if (keySize) return `${type}-${keySize}`;
  if (curve) return `${type}-${shortCurveName(curve)}`;
  return type;
}

function shortCurveName(curve: string): string {
  const match = curve.match(/P-\d+/);
  return match ? match[0] : curve.split("/")[0].trim();
}

function friendlyCurveName(curve: string): string {
  const normalized = curve.toLowerCase();
  if (normalized === "prime256v1" || normalized === "secp256r1") return "secp256r1 / prime256v1 / P-256";
  if (normalized === "secp384r1") return "secp384r1 / P-384";
  if (normalized === "secp521r1") return "secp521r1 / P-521";
  return curve;
}

export function spkiSha256Fingerprint(key: crypto.KeyObject): string {
  const publicKey = key.type === "private" ? crypto.createPublicKey(key) : key;
  return fingerprint(publicKey.export({ type: "spki", format: "der" }) as Buffer, "sha256");
}

function fingerprint(bytes: Buffer, algorithm: "sha1" | "sha256"): string {
  return crypto.createHash(algorithm).update(bytes).digest("hex").toUpperCase().match(/.{2}/g)?.join(":") ?? "";
}

function looksLikeJwk(text: string): boolean {
  try {
    const parsed = JSON.parse(text) as { kty?: string };
    return typeof parsed.kty === "string";
  } catch {
    return false;
  }
}

function parseDerKey(raw: Uint8Array, filename: string): KeyInfo {
  const bytes = Buffer.from(raw);
  const asPrivate = (): KeyInfo => privateKeyInfo(bytes, "DER", () => crypto.createPrivateKey({ key: bytes, format: "der", type: "pkcs8" }));
  if (/\.key$/i.test(filename)) {
    try { return asPrivate(); } catch { /* try public */ }
  }
  try { return publicKeyInfo(bytes, "DER", () => crypto.createPublicKey({ key: bytes, format: "der", type: "spki" })); } catch { /* try private */ }
  return asPrivate();
}

function pemBody(text: string, label: string): Buffer | undefined {
  const match = new RegExp(`-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+)-----END ${label}-----`).exec(text);
  return match ? Buffer.from(match[1].replace(/\s+/g, ""), "base64") : undefined;
}

/**
 * Loads a private key, and when the runtime cannot (VS Code's Electron uses BoringSSL, which only
 * takes seed-only ML-DSA/ML-KEM and has no SLH-DSA) describes a PQC key from its PKCS#8 instead.
 */
function privateKeyInfo(pkcs8: Buffer | undefined, format: string, load: () => crypto.KeyObject): KeyInfo {
  const pqc = pkcs8 ? readPqcPrivateKey(pkcs8) : undefined;
  try {
    const info = keyInfoFromObject(load(), format);
    return pqc ? { ...info, ...pqcName(info, pqc.algorithm), encoding: pqc.encoding } : info;
  } catch (error) {
    if (!pqc) throw error;
    return pqcPrivateKeyInfo(pqc, format, error);
  }
}

function publicKeyInfo(spki: Buffer | undefined, format: string, load: () => crypto.KeyObject): KeyInfo {
  const algorithm = spki ? readPqcPublicKey(spki) : undefined;
  try {
    const info = keyInfoFromObject(load(), format);
    return algorithm ? { ...info, ...pqcName(info, algorithm) } : info;
  } catch (error) {
    if (!algorithm || !spki) throw error;
    return { kind: "public", algorithm: algorithm.name, display: algorithm.name, format, ...spkiDetails(spki) };
  }
}

/** Node 22 with OpenSSL 3.5 loads PQC keys but cannot name them (asymmetricKeyType is undefined). */
function pqcName(info: KeyInfo, algorithm: PqcAlgorithm): Partial<KeyInfo> {
  return info.algorithm === "UNKNOWN" ? { algorithm: algorithm.name, display: algorithm.name } : {};
}

// The @peculiar ASN.1 packages are ESM-only and the unbundled parsers must still load on Node 18.
function readPqcPrivateKey(der: Buffer): PqcPrivateKey | undefined {
  // PrivateKeyInfo ::= SEQUENCE { version, privateKeyAlgorithm AlgorithmIdentifier, privateKey OCTET STRING, ... }
  const [version, keyAlgorithm, privateKey] = asn1Children(readDer(der));
  const oid = asn1Oid(asn1Children(keyAlgorithm)[0]);
  const algorithm = oid ? PQC_ALGORITHMS[oid] : undefined;
  if (!oid || !algorithm || version?.type !== forge.asn1.Type.INTEGER || privateKey?.type !== forge.asn1.Type.OCTETSTRING || typeof privateKey.value !== "string") return undefined;
  const raw = Buffer.from(privateKey.value, "binary");
  if (algorithm.family === "SLH-DSA") return { oid, algorithm, raw, encoding: `SK.seed + SK.prf + PK.seed + PK.root (${raw.length} bytes)` };

  // ML-DSA-PrivateKey / ML-KEM-PrivateKey ::= CHOICE { seed [0] OCTET STRING, expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }
  const choice = readDer(raw);
  if (choice?.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC && choice.type === 0 && typeof choice.value === "string") {
    const seed = Buffer.from(choice.value, "binary");
    return { oid, algorithm, raw, seed, encoding: `seed (${seed.length} bytes)` };
  }
  const universal = choice?.tagClass === forge.asn1.Class.UNIVERSAL;
  if (universal && choice?.type === forge.asn1.Type.OCTETSTRING && typeof choice.value === "string") {
    const expanded = Buffer.from(choice.value, "binary");
    return { oid, algorithm, raw, expanded, encoding: `expanded (${expanded.length} bytes)` };
  }
  const [seedNode, expandedNode] = universal && choice?.type === forge.asn1.Type.SEQUENCE && Array.isArray(choice.value) ? choice.value as forge.asn1.Asn1[] : [];
  if (typeof seedNode?.value === "string" && typeof expandedNode?.value === "string") {
    const seed = Buffer.from(seedNode.value, "binary");
    const expanded = Buffer.from(expandedNode.value, "binary");
    return { oid, algorithm, raw, seed, expanded, encoding: `seed + expanded (${seed.length} + ${expanded.length} bytes)` };
  }
  return { oid, algorithm, raw, encoding: `unrecognised (${raw.length} bytes)` };
}

function readDer(bytes: Buffer): forge.asn1.Asn1 | undefined {
  try {
    return forge.asn1.fromDer(forge.util.createBuffer(bytes.toString("binary")), true);
  } catch {
    return undefined;
  }
}

function readPqcPublicKey(der: Buffer): PqcAlgorithm | undefined {
  // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
  const oid = asn1Oid(asn1Children(asn1Children(readDer(der))[0])[0]);
  return oid ? PQC_ALGORITHMS[oid] : undefined;
}

function asn1Children(node: forge.asn1.Asn1 | undefined): forge.asn1.Asn1[] {
  return node?.tagClass === forge.asn1.Class.UNIVERSAL && node.type === forge.asn1.Type.SEQUENCE && Array.isArray(node.value) ? node.value as forge.asn1.Asn1[] : [];
}

function asn1Oid(node: forge.asn1.Asn1 | undefined): string | undefined {
  return node?.type === forge.asn1.Type.OID && typeof node.value === "string" ? forge.asn1.derToOid(node.value) : undefined;
}

function algorithmIdentifier(oid: string): forge.asn1.Asn1 {
  return forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.SEQUENCE, true, [
    forge.asn1.create(forge.asn1.Class.UNIVERSAL, forge.asn1.Type.OID, false, forge.asn1.oidToDer(oid).getBytes()),
  ]);
}

function toDer(node: forge.asn1.Asn1): Buffer {
  return Buffer.from(forge.asn1.toDer(node).getBytes(), "binary");
}

function pqcPrivateKeyInfo(key: PqcPrivateKey, format: string, error: unknown): KeyInfo {
  const base = { kind: "private" as const, algorithm: key.algorithm.name, display: key.algorithm.name, format, encoding: key.encoding };
  const reason = error instanceof Error ? error.message : String(error);
  if (key.seed && key.expanded && key.seed.length === key.algorithm.seedBytes) {
    try {
      return { ...keyInfoFromObject(crypto.createPrivateKey({ key: seedOnlyPkcs8(key), format: "der", type: "pkcs8" }), format), ...base };
    } catch { /* describe it below */ }
  }
  const publicKey = embeddedPublicKey(key);
  return {
    ...base,
    ...(publicKey ? spkiDetails(spki(key.oid, publicKey)) : {}),
    note: publicKey
      ? `Read from the PKCS#8 structure because this runtime cannot load the key (${reason}).`
      : `Public key and fingerprint unavailable: ${missingPublicKeyReason(key)} (${reason}).`,
  };
}

/** The public key carried inside the private key, where the format has one. */
function embeddedPublicKey(key: PqcPrivateKey): Buffer | undefined {
  const { family, n, rank, expandedBytes } = key.algorithm;
  if (family === "SLH-DSA" && key.raw.length === 4 * n!) return key.raw.subarray(2 * n!);
  // ML-KEM dk = dk_pke (384k) || ek (384k + 32) || H(ek) || z
  if (family === "ML-KEM" && key.expanded && key.expanded.length === expandedBytes) return key.expanded.subarray(384 * rank!, 768 * rank! + 32);
  return undefined;
}

function missingPublicKeyReason(key: PqcPrivateKey): string {
  if (key.algorithm.family === "SLH-DSA") return `the key is ${key.raw.length} bytes instead of ${4 * key.algorithm.n!}`;
  if (key.expanded && !key.seed) return "this runtime derives the public key only from the seed";
  return key.seed ? "this runtime cannot expand the seed" : "the private key encoding is not recognised";
}

function seedOnlyPkcs8(key: PqcPrivateKey): Buffer {
  const { asn1 } = forge;
  const seed = asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, false, key.seed!.toString("binary"));
  return toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, "\x00"),
    algorithmIdentifier(key.oid),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(seed).getBytes()),
  ]));
}

function spki(oid: string, publicKey: Buffer): Buffer {
  const { asn1 } = forge;
  return toDer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    algorithmIdentifier(oid),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BITSTRING, false, "\x00" + publicKey.toString("binary")),
  ]));
}

function spkiDetails(der: Buffer): Pick<KeyInfo, "publicKeyPem" | "spkiFingerprints"> {
  const body = der.toString("base64").match(/.{1,64}/g)!.join("\n");
  return {
    publicKeyPem: `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`,
    spkiFingerprints: { sha1: fingerprint(der, "sha1"), sha256: fingerprint(der, "sha256") },
  };
}
