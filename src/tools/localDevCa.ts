import * as crypto from "crypto";
import * as fs from "fs";
import * as net from "net";
import * as os from "os";
import * as path from "path";
import * as forge from "node-forge";
import { ManagedKeystore } from "./keystoreManagement";
import { buildPkcs12Entries } from "./selfSigned";

export const MAX_LEAF_VALIDITY_DAYS = 825;
export const DEFAULT_LEAF_VALIDITY_DAYS = 397;
export const LOCAL_CA_ALIAS = "certview-local-dev-ca";

export interface LocalCaInfo {
  name: string;
  createdAt: string;
}

export interface LocalCaPaths {
  directory: string;
  certificate: string;
  privateKey: string;
  metadata: string;
}

export interface IssuedCertificate {
  certificatePem: string;
  privateKeyPem: string;
  pkcs12: Buffer;
  jks: Buffer;
  commonName: string;
}

export type TrustStoreKind = "os" | "jdk";
export type TrustOperation = "install" | "uninstall";

const asn1 = forge.asn1;
const { Class, Type } = asn1;
type Node = forge.asn1.Asn1;

const OID = {
  commonName: "2.5.4.3",
  rsaSha256: "1.2.840.113549.1.1.11",
  ecdsaSha256: "1.2.840.10045.4.3.2",
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  extKeyUsage: "2.5.29.37",
  serverAuth: "1.3.6.1.5.5.7.3.1",
  clientAuth: "1.3.6.1.5.5.7.3.2",
  subjectAltName: "2.5.29.17",
  subjectKeyIdentifier: "2.5.29.14",
  authorityKeyIdentifier: "2.5.29.35",
};

export function localCaPaths(directory: string): LocalCaPaths {
  return {
    directory,
    certificate: path.join(directory, "certview-local-dev-ca.pem"),
    privateKey: path.join(directory, "certview-local-dev-ca-key.pem"),
    metadata: path.join(directory, "certview-local-dev-ca.json"),
  };
}

export function defaultLocalCaName(): string {
  return `CertView Local Dev CA ${os.userInfo().username}@${os.hostname()}`;
}

export function parseIdentifiers(input: string): string[] {
  const values = Array.from(new Set(input.split(/[\s,;]+/).map(value => value.trim().toLowerCase()).filter(Boolean)));
  if (values.length === 0) throw new Error("Enter at least one DNS name, wildcard, or IP address.");
  const invalid = values.find(value => net.isIP(value) === 0 && !isValidDnsName(value));
  if (invalid) throw new Error(`"${invalid}" is not a valid DNS name, wildcard, or IP address.`);
  return values;
}

export function createLocalCa(directory: string, password: string, name = defaultLocalCaName(), now = new Date()): LocalCaInfo {
  assertPassword(password);
  const paths = localCaPaths(directory);
  if ([paths.certificate, paths.privateKey, paths.metadata].some(file => fs.existsSync(file))) {
    throw new Error(`A CertView local CA already exists in ${directory}.`);
  }
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
  const nameDer = distinguishedName(name);
  const spki = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const keyId = subjectKeyIdentifier(spki);
  const algorithm = algorithmIdentifier(OID.rsaSha256, true);
  const tbs = certificateTbs({
    issuer: nameDer,
    subject: nameDer,
    spki,
    notBefore: new Date(now.getTime() - 5 * 60_000),
    notAfter: addDays(now, 3650),
    signatureAlgorithm: algorithm,
    extensions: [
      extension(OID.basicConstraints, true, seq([bool(true)])),
      extension(OID.keyUsage, true, bitStringValue(Buffer.from([0x06]), 1)),
      extension(OID.subjectKeyIdentifier, false, octetString(keyId)),
    ],
  });
  const certificateDer = signedCertificate(tbs, algorithm, privateKey, "sha256");
  const encryptedKey = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: password }).toString();
  const info: LocalCaInfo = { name, createdAt: now.toISOString() };
  writeExclusive(paths.certificate, pem("CERTIFICATE", certificateDer), 0o644);
  writeExclusive(paths.privateKey, encryptedKey, 0o600);
  writeExclusive(paths.metadata, JSON.stringify(info, null, 2) + "\n", 0o600);
  return info;
}

export function readLocalCaInfo(directory: string): LocalCaInfo {
  const parsed = JSON.parse(fs.readFileSync(localCaPaths(directory).metadata, "utf8")) as Partial<LocalCaInfo>;
  if (typeof parsed.name !== "string" || typeof parsed.createdAt !== "string") throw new Error("The CertView local CA metadata is invalid.");
  return parsed as LocalCaInfo;
}

export function issueLocalCertificate(
  directory: string,
  caPassword: string,
  identifiers: string[],
  validityDays: number,
  outputPassword: string,
  now = new Date(),
): IssuedCertificate {
  assertValidity(validityDays);
  assertPassword(outputPassword);
  const names = parseIdentifiers(identifiers.join(","));
  const paths = localCaPaths(directory);
  const info = readLocalCaInfo(directory);
  const caCertificatePem = fs.readFileSync(paths.certificate, "utf8");
  const caCertificate = new crypto.X509Certificate(caCertificatePem);
  const caPrivateKey = crypto.createPrivateKey({ key: fs.readFileSync(paths.privateKey), format: "pem", passphrase: caPassword });
  const expectedSpki = caCertificate.publicKey.export({ type: "spki", format: "der" });
  const actualSpki = crypto.createPublicKey(caPrivateKey).export({ type: "spki", format: "der" });
  if (!Buffer.from(expectedSpki).equals(Buffer.from(actualSpki))) throw new Error("The local CA private key does not match its certificate.");

  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const leafKeyId = subjectKeyIdentifier(spki);
  const caKeyId = subjectKeyIdentifier(Buffer.from(expectedSpki));
  const commonName = names[0];
  const signatureAlgorithm = algorithmIdentifier(OID.rsaSha256, true);
  const tbs = certificateTbs({
    issuer: distinguishedName(info.name),
    subject: distinguishedName(commonName),
    spki,
    notBefore: new Date(now.getTime() - 5 * 60_000),
    notAfter: addDays(now, validityDays),
    signatureAlgorithm,
    extensions: [
      extension(OID.basicConstraints, true, seq([])),
      extension(OID.keyUsage, true, bitStringValue(Buffer.from([0x80]), 7)),
      extension(OID.extKeyUsage, false, seq([oid(OID.serverAuth), oid(OID.clientAuth)])),
      extension(OID.subjectAltName, false, seq(names.map(generalName))),
      extension(OID.subjectKeyIdentifier, false, octetString(leafKeyId)),
      extension(OID.authorityKeyIdentifier, false, seq([context(0, caKeyId)])),
    ],
  });
  const certificateDer = signedCertificate(tbs, signatureAlgorithm, caPrivateKey, "sha256");
  const certificatePem = pem("CERTIFICATE", certificateDer);
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: outputPassword }).toString();
  const chain = [certificateDer, caCertificate.raw];
  const pkcs12 = buildPkcs12Entries([{ alias: commonName, certificateDers: chain, privateKey }], outputPassword);
  const jks = ManagedKeystore.create("JKS");
  jks.importPrivateKey(commonName, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), Buffer.from(certificatePem + caCertificatePem), outputPassword);
  return { certificatePem, privateKeyPem, pkcs12, jks: jks.bytes(outputPassword), commonName };
}

/** Returns the exact command the UI must display before asking for confirmation. */
export function trustStoreCommand(
  kind: TrustStoreKind,
  operation: TrustOperation,
  caCertificate: string,
  platform: NodeJS.Platform = process.platform,
  javaHome = process.env.JAVA_HOME,
  linuxTool: "update-ca-certificates" | "update-ca-trust" = "update-ca-certificates",
): string {
  if (kind === "jdk") {
    if (!javaHome) throw new Error("Set JAVA_HOME or choose a JDK before modifying its cacerts store.");
    const keytool = path.join(javaHome, "bin", platform === "win32" ? "keytool.exe" : "keytool");
    const cacerts = path.join(javaHome, "lib", "security", "cacerts");
    const action = operation === "install"
      ? ["-importcert", "-noprompt", "-trustcacerts", "-alias", LOCAL_CA_ALIAS, "-file", caCertificate]
      : ["-delete", "-alias", LOCAL_CA_ALIAS];
    return [keytool, ...action, "-keystore", cacerts, "-storepass", "changeit"].map(value => shellQuote(value, platform)).join(" ");
  }
  if (platform === "darwin") {
    return operation === "install"
      ? `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${shellQuote(caCertificate, platform)}`
      : `sudo security delete-certificate -c ${shellQuote(readCertificateCommonName(caCertificate), platform)} /Library/Keychains/System.keychain`;
  }
  if (platform === "win32") {
    return operation === "install"
      ? `certutil -addstore -user Root ${shellQuote(caCertificate, platform)}`
      : `certutil -delstore -user Root ${shellQuote(readCertificateCommonName(caCertificate), platform)}`;
  }
  const target = linuxTool === "update-ca-trust"
    ? "/etc/pki/ca-trust/source/anchors/certview-local-dev-ca.pem"
    : "/usr/local/share/ca-certificates/certview-local-dev-ca.crt";
  const refresh = linuxTool;
  return operation === "install"
    ? `sudo cp ${shellQuote(caCertificate, platform)} ${shellQuote(target, platform)} && sudo ${refresh}`
    : `sudo rm -f ${shellQuote(target, platform)} && sudo ${refresh}`;
}

function assertPassword(password: string): void {
  if (password.length < 8) throw new Error("Use a password of at least 8 characters.");
}

function assertValidity(days: number): void {
  if (!Number.isInteger(days) || days < 1 || days > MAX_LEAF_VALIDITY_DAYS) {
    throw new Error(`Validity must be between 1 and ${MAX_LEAF_VALIDITY_DAYS} days.`);
  }
}

function isValidDnsName(value: string): boolean {
  return /^(\*\.)?(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(value);
}

function generalName(value: string): Node {
  const version = net.isIP(value);
  if (version === 4) return context(7, Buffer.from(value.split(".").map(Number)));
  if (version === 6) return context(7, ipv6Bytes(value));
  return context(2, Buffer.from(value, "ascii"));
}

function ipv6Bytes(value: string): Buffer {
  const halves = value.split("::");
  if (halves.length > 2) throw new Error(`Invalid IPv6 address: ${value}`);
  const parse = (part: string): number[] => part ? part.split(":").map(word => Number.parseInt(word, 16)) : [];
  const left = parse(halves[0]);
  const right = parse(halves[1] ?? "");
  const words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill(0), ...right] : left;
  if (words.length !== 8 || words.some(word => !Number.isInteger(word) || word < 0 || word > 0xffff)) throw new Error(`Invalid IPv6 address: ${value}`);
  const result = Buffer.alloc(16); words.forEach((word, index) => result.writeUInt16BE(word, index * 2)); return result;
}

function readCertificateCommonName(certificate: string): string {
  const subject = new crypto.X509Certificate(fs.readFileSync(certificate)).subject;
  return subject.split(/\n|,/).map(value => value.trim()).find(value => value.startsWith("CN="))?.slice(3) ?? defaultLocalCaName();
}

function shellQuote(value: string, platform: NodeJS.Platform): string {
  if (platform === "win32") return `"${value.replace(/"/g, '""')}"`;
  return `'${value.replace(/'/g, "'\"'\"'")}'`;
}

function writeExclusive(file: string, data: string, mode: number): void {
  fs.writeFileSync(file, data, { flag: "wx", mode });
}

interface TbsOptions {
  issuer: Node;
  subject: Node;
  spki: Buffer;
  notBefore: Date;
  notAfter: Date;
  signatureAlgorithm: Node;
  extensions: Node[];
}

function certificateTbs(options: TbsOptions): Node {
  return seq([
    explicit(0, integer(Buffer.from([2]))),
    integer(serialNumber()),
    options.signatureAlgorithm,
    options.issuer,
    seq([time(options.notBefore), time(options.notAfter)]),
    options.subject,
    fromDer(options.spki),
    explicit(3, seq(options.extensions)),
  ]);
}

function signedCertificate(tbs: Node, algorithm: Node, privateKey: crypto.KeyObject, hash: string): Buffer {
  const encoded = toDer(tbs);
  return toDer(seq([fromDer(encoded), algorithm, bitString(crypto.sign(hash, encoded, privateKey))]));
}

function distinguishedName(commonName: string): Node { return seq([set([seq([oid(OID.commonName), utf8(commonName)])])]); }
function algorithmIdentifier(id: string, nullParameters: boolean): Node { return seq([oid(id), ...(nullParameters ? [asn1.create(Class.UNIVERSAL, Type.NULL, false, "")] : [])]); }
function extension(id: string, critical: boolean, value: Node): Node { return seq([oid(id), ...(critical ? [bool(true)] : []), octetString(toDer(value))]); }
function subjectKeyIdentifier(spki: Buffer): Buffer { const publicBits = (fromDer(spki).value as Node[])[1].value as string; return crypto.createHash("sha1").update(Buffer.from(publicBits, "binary").subarray(1)).digest(); }
function addDays(date: Date, days: number): Date { return new Date(date.getTime() + days * 86_400_000); }
function serialNumber(): Buffer { const value = crypto.randomBytes(16); value[0] = (value[0] & 0x7f) | 1; return value; }
function pem(label: string, der: Buffer): string { return `-----BEGIN ${label}-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`; }
function seq(values: Node[]): Node { return asn1.create(Class.UNIVERSAL, Type.SEQUENCE, true, values); }
function set(values: Node[]): Node { return asn1.create(Class.UNIVERSAL, Type.SET, true, values); }
function explicit(tag: number, value: Node): Node { return asn1.create(Class.CONTEXT_SPECIFIC, tag, true, [value]); }
function context(tag: number, value: Buffer): Node { return asn1.create(Class.CONTEXT_SPECIFIC, tag, false, value.toString("binary")); }
function oid(value: string): Node { return asn1.create(Class.UNIVERSAL, Type.OID, false, asn1.oidToDer(value).getBytes()); }
function integer(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.INTEGER, false, value.toString("binary")); }
function utf8(value: string): Node { return asn1.create(Class.UNIVERSAL, Type.UTF8, false, forge.util.encodeUtf8(value)); }
function bool(value: boolean): Node { return asn1.create(Class.UNIVERSAL, Type.BOOLEAN, false, value ? "\xff" : "\x00"); }
function octetString(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.OCTETSTRING, false, value.toString("binary")); }
function bitString(value: Buffer): Node { return asn1.create(Class.UNIVERSAL, Type.BITSTRING, false, "\x00" + value.toString("binary")); }
function bitStringValue(value: Buffer, unused: number): Node { return asn1.create(Class.UNIVERSAL, Type.BITSTRING, false, String.fromCharCode(unused) + value.toString("binary")); }
function toDer(value: Node): Buffer { return Buffer.from(asn1.toDer(value).getBytes(), "binary"); }
function fromDer(value: Buffer): Node { return asn1.fromDer(forge.util.createBuffer(value.toString("binary"))); }
function time(value: Date): Node { return value.getUTCFullYear() < 2050 ? asn1.create(Class.UNIVERSAL, Type.UTCTIME, false, asn1.dateToUtcTime(value)) : asn1.create(Class.UNIVERSAL, Type.GENERALIZEDTIME, false, asn1.dateToGeneralizedTime(value)); }
