import * as crypto from "crypto";
import * as forge from "node-forge";

export type SelfSignedKeyType = "RSA-2048" | "RSA-3072" | "EC-P256" | "EC-P384";

export interface SelfSignedOptions {
  commonName: string;
  dnsNames: string[];
  validityDays: number;
  keyType: SelfSignedKeyType;
  /** PKCS#12 password; the private key exists only inside the PKCS#12, encrypted with it. */
  password: string;
  friendlyName?: string;
  now?: Date;
}

export interface SelfSignedResult {
  pkcs12: Buffer;
  /** The certificate only; no key material. */
  certificatePem: string;
}

export interface CsrKeystoreResult extends SelfSignedResult { csrPem: string; }

const asn1 = forge.asn1;
const { Class, Type } = asn1;
type Node = forge.asn1.Asn1;

const OID = {
  commonName: "2.5.4.3",
  rsaSha256: "1.2.840.113549.1.1.11",
  ecdsaSha256: "1.2.840.10045.4.3.2",
  ecdsaSha384: "1.2.840.10045.4.3.3",
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  extKeyUsage: "2.5.29.37",
  serverAuth: "1.3.6.1.5.5.7.3.1",
  subjectAltName: "2.5.29.17",
  subjectKeyIdentifier: "2.5.29.14",
  data: "1.2.840.113549.1.7.1",
  certBag: "1.2.840.113549.1.12.10.1.3",
  x509Certificate: "1.2.840.113549.1.9.22.1",
  shroudedKeyBag: "1.2.840.113549.1.12.10.1.2",
  friendlyName: "1.2.840.113549.1.9.20",
  localKeyId: "1.2.840.113549.1.9.21",
  trustedKeyUsage: "2.16.840.1.113894.746875.1.1",
  anyExtendedKeyUsage: "2.5.29.37.0",
  sha256: "2.16.840.1.101.3.4.2.1",
  extensionRequest: "1.2.840.113549.1.9.14",
};

const PKCS12_MAC_ITERATIONS = 10_000;
const DNS_NAME_RE = /^(\*\.)?(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

export function isValidDnsName(name: string): boolean {
  return DNS_NAME_RE.test(name);
}

/** Splits "a.example, b.example c.example" into names; throws on the first invalid one. */
export function parseDnsNames(input: string): string[] {
  const names = input.split(/[\s,;]+/).map(name => name.trim()).filter(Boolean);
  const invalid = names.find(name => !isValidDnsName(name));
  if (invalid) throw new Error(`"${invalid}" is not a valid DNS name.`);
  return Array.from(new Set(names.map(name => name.toLowerCase())));
}

/**
 * Creates a v3 self-signed TLS server certificate and a PKCS#12 holding it with its private key.
 * The key is generated here, written only into the password-protected PKCS#12, and never returned.
 */
export function generateSelfSigned(options: SelfSignedOptions): SelfSignedResult {
  const result = generateMaterial(options, false);
  return { pkcs12: result.pkcs12, certificatePem: result.certificatePem };
}

/** Generates one key pair, stores it in PKCS#12 with a placeholder self-signed cert, and signs a CSR with that same key. */
export function generateCsrWithKeystore(options: SelfSignedOptions): CsrKeystoreResult {
  const result = generateMaterial(options, true);
  return { ...result, csrPem: result.csrPem! };
}

function generateMaterial(options: SelfSignedOptions, includeCsr: boolean): SelfSignedResult & { csrPem?: string } {
  if (options.dnsNames.length === 0) throw new Error("At least one DNS name is required.");
  if (!Number.isInteger(options.validityDays) || options.validityDays < 1 || options.validityDays > 3650) {
    throw new Error("Validity must be between 1 and 3650 days.");
  }
  const { privateKey, publicKey } = generateKey(options.keyType);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const now = options.now ?? new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + options.validityDays * 24 * 60 * 60 * 1000);
  const { signatureOid, hash } = signatureAlgorithm(options.keyType);
  const name = seq([set([seq([oid(OID.commonName), utf8(options.commonName)])])]);
  const algorithm = seq(options.keyType.startsWith("RSA") ? [oid(signatureOid), asn1.create(Class.UNIVERSAL, Type.NULL, false, "")] : [oid(signatureOid)]);

  const tbs = seq([
    asn1.create(Class.CONTEXT_SPECIFIC, 0, true, [integer(Buffer.from([2]))]),
    integer(serialNumber()),
    algorithm,
    name,
    seq([time(notBefore), time(notAfter)]),
    name,
    fromDer(spki),
    asn1.create(Class.CONTEXT_SPECIFIC, 3, true, [seq(extensions(options, spki))]),
  ]);
  const tbsDer = toDer(tbs);
  const signature = crypto.sign(hash, tbsDer, privateKey);
  const certDer = toDer(seq([fromDer(tbsDer), algorithm, bitString(signature)]));

  const result: SelfSignedResult & { csrPem?: string } = {
    pkcs12: buildPkcs12Entries([{ alias: options.friendlyName ?? options.commonName, certificateDers: [certDer], privateKey }], options.password),
    certificatePem: pem("CERTIFICATE", certDer),
  };
  if (includeCsr) {
    const requestedExtensions = seq([extension(OID.subjectAltName, false, seq(options.dnsNames.map(dns => asn1.create(Class.CONTEXT_SPECIFIC, 2, false, Buffer.from(dns, "ascii").toString("binary"))))) ]);
    const attribute = seq([oid(OID.extensionRequest), set([requestedExtensions])]);
    const info = seq([integer(Buffer.from([0])), name, fromDer(spki), asn1.create(Class.CONTEXT_SPECIFIC, 0, true, [attribute])]);
    const infoDer = toDer(info);
    result.csrPem = pem("CERTIFICATE REQUEST", toDer(seq([fromDer(infoDer), algorithm, bitString(crypto.sign(hash, infoDer, privateKey))])));
  }
  return result;
}

function generateKey(keyType: SelfSignedKeyType): crypto.KeyPairKeyObjectResult {
  switch (keyType) {
    case "RSA-2048": return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    case "RSA-3072": return crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
    case "EC-P256": return crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    case "EC-P384": return crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  }
}

function signatureAlgorithm(keyType: SelfSignedKeyType): { signatureOid: string; hash: string } {
  if (keyType === "EC-P384") return { signatureOid: OID.ecdsaSha384, hash: "sha384" };
  if (keyType === "EC-P256") return { signatureOid: OID.ecdsaSha256, hash: "sha256" };
  return { signatureOid: OID.rsaSha256, hash: "sha256" };
}

function extensions(options: SelfSignedOptions, spki: Buffer): Node[] {
  const isRsa = options.keyType.startsWith("RSA");
  // keyUsage bits: digitalSignature (0) and, for RSA key transport, keyEncipherment (2).
  const keyUsage = Buffer.from([isRsa ? 5 : 7, isRsa ? 0xa0 : 0x80]);
  const subjectPublicKey = (fromDer(spki).value as Node[])[1].value as string;
  const keyIdentifier = crypto.createHash("sha1").update(Buffer.from(subjectPublicKey, "binary").subarray(1)).digest();
  return [
    extension(OID.basicConstraints, true, seq([])),
    extension(OID.keyUsage, true, asn1.create(Class.UNIVERSAL, Type.BITSTRING, false, keyUsage.toString("binary"))),
    extension(OID.extKeyUsage, false, seq([oid(OID.serverAuth)])),
    extension(OID.subjectAltName, false, seq(options.dnsNames.map(dns => asn1.create(Class.CONTEXT_SPECIFIC, 2, false, Buffer.from(dns, "ascii").toString("binary"))))),
    extension(OID.subjectKeyIdentifier, false, octetString(keyIdentifier)),
  ];
}

function extension(id: string, critical: boolean, value: Node): Node {
  return seq([
    oid(id),
    ...(critical ? [asn1.create(Class.UNIVERSAL, Type.BOOLEAN, false, String.fromCharCode(0xff))] : []),
    octetString(Buffer.from(toDer(value))),
  ]);
}

// ── PKCS#12 ───────────────────────────────────────────────────────────────────
// The key bag is Node's encrypted PKCS#8 (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC); the MAC is
// HMAC-SHA256 with the RFC 7292 key derivation. Built by hand because node-forge only writes RSA keys.

export interface Pkcs12WriteEntry {
  alias: string;
  certificateDers: Buffer[];
  privateKey?: crypto.KeyObject;
}

/** Writes certificate and private-key entries without invoking OpenSSL or any network service. */
export function buildPkcs12Entries(entries: Pkcs12WriteEntry[], password: string): Buffer {
  const certBags: Node[] = [];
  const keyBags: Node[] = [];
  for (const entry of entries) {
    if (!entry.alias.trim()) throw new Error("Alias cannot be blank.");
    if (entry.certificateDers.length === 0) throw new Error(`Entry ${entry.alias} needs a certificate.`);
    const localKeyId = crypto.createHash("sha256").update(entry.certificateDers[0]).digest();
    entry.certificateDers.forEach((certificate, index) => {
      const attributes = bagAttributes(index === 0 ? entry.alias : `${entry.alias}-chain-${index}`, index === 0 && entry.privateKey ? localKeyId : undefined, !entry.privateKey);
      certBags.push(seq([oid(OID.certBag), explicit(0, seq([oid(OID.x509Certificate), explicit(0, octetString(certificate))])), attributes]));
    });
    if (entry.privateKey) {
      const encryptedKey = entry.privateKey.export({ type: "pkcs8", format: "der", cipher: "aes-256-cbc", passphrase: password });
      keyBags.push(seq([oid(OID.shroudedKeyBag), explicit(0, fromDer(encryptedKey)), bagAttributes(entry.alias, localKeyId)]));
    }
  }

  const safeContents = [dataContentInfo(toDer(seq(certBags))), ...(keyBags.length ? [dataContentInfo(toDer(seq(keyBags)))] : [])];
  const authenticatedSafe = toDer(seq(safeContents));
  const macSalt = crypto.randomBytes(16);
  const macKey = forge.pkcs12.generateKey(password, forge.util.createBuffer(macSalt.toString("binary")), 3, PKCS12_MAC_ITERATIONS, 32, forge.md.sha256.create());
  const mac = crypto.createHmac("sha256", Buffer.from(macKey.getBytes(), "binary")).update(authenticatedSafe).digest();

  return toDer(seq([
    integer(Buffer.from([3])),
    dataContentInfo(authenticatedSafe),
    seq([
      seq([seq([oid(OID.sha256), asn1.create(Class.UNIVERSAL, Type.NULL, false, "")]), octetString(mac)]),
      octetString(macSalt),
      integer(Buffer.from([PKCS12_MAC_ITERATIONS >> 8, PKCS12_MAC_ITERATIONS & 0xff])),
    ]),
  ]));
}

/** The JDK only lists a certificate without a private key when its bag carries Oracle's trustedKeyUsage attribute. */
function bagAttributes(friendlyName: string, localKeyId?: Buffer, trusted = false): Node {
  return set([
    seq([oid(OID.friendlyName), set([asn1.create(Class.UNIVERSAL, Type.BMPSTRING, false, friendlyName)])]),
    ...(localKeyId ? [seq([oid(OID.localKeyId), set([octetString(localKeyId)])])] : []),
    ...(trusted ? [seq([oid(OID.trustedKeyUsage), set([oid(OID.anyExtendedKeyUsage)])])] : []),
  ]);
}

function dataContentInfo(content: Buffer): Node {
  return seq([oid(OID.data), explicit(0, octetString(content))]);
}

// ── DER helpers ───────────────────────────────────────────────────────────────

function seq(values: Node[]): Node { return asn1.create(Class.UNIVERSAL, Type.SEQUENCE, true, values); }
function set(values: Node[]): Node { return asn1.create(Class.UNIVERSAL, Type.SET, true, values); }
function explicit(tag: number, value: Node): Node { return asn1.create(Class.CONTEXT_SPECIFIC, tag, true, [value]); }
function oid(id: string): Node { return asn1.create(Class.UNIVERSAL, Type.OID, false, asn1.oidToDer(id).getBytes()); }
function utf8(value: string): Node { return asn1.create(Class.UNIVERSAL, Type.UTF8, false, forge.util.encodeUtf8(value)); }
function octetString(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.OCTETSTRING, false, value.toString("binary")); }
function bitString(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.BITSTRING, false, "\x00" + value.toString("binary")); }
function integer(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.INTEGER, false, value.toString("binary")); }
function toDer(node: Node): Buffer { return Buffer.from(asn1.toDer(node).getBytes(), "binary"); }
function fromDer(der: Buffer): Node { return asn1.fromDer(forge.util.createBuffer(der.toString("binary"))); }

/** RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050. */
function time(date: Date): Node {
  if (date.getUTCFullYear() < 2050) return asn1.create(Class.UNIVERSAL, Type.UTCTIME, false, asn1.dateToUtcTime(date));
  return asn1.create(Class.UNIVERSAL, Type.GENERALIZEDTIME, false, asn1.dateToGeneralizedTime(date));
}

/** 16 random bytes with the top bit clear, so the INTEGER is positive and at most 20 octets. */
function serialNumber(): Buffer {
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x01;
  return serial;
}

function pem(label: string, der: Buffer): string {
  const body = der.toString("base64").match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}
