import * as crypto from "crypto";
import type { KeyInfo } from "./keyParser";

const NOT_X509_NOTE = "Not an X.509 key; CertView shows its type and fingerprint only.";
const OPENSSH_CERT_SUFFIX = "-cert-v01@openssh.com";
const OPENSSH_PRIVATE_KEY_MAGIC = Buffer.from("openssh-key-v1\0", "latin1");
/** Public key fields that follow the nonce in an OpenSSH certificate (PROTOCOL.certkeys). */
const CERT_KEY_FIELDS: Record<string, number> = {
  "ssh-rsa": 2,
  "ssh-dss": 4,
  "ecdsa-sha2-nistp256": 2,
  "ecdsa-sha2-nistp384": 2,
  "ecdsa-sha2-nistp521": 2,
  "ssh-ed25519": 1,
  "sk-ecdsa-sha2-nistp256@openssh.com": 3,
  "sk-ssh-ed25519@openssh.com": 2,
};

/**
 * Recognises key files that are not X.509/PKCS: OpenSSH public keys and certificates, RFC 4716 public keys,
 * OpenSSH private keys, minisign/signify keys, WireGuard keys and OpenPGP key blocks.
 * Returns undefined when the text is none of them.
 */
export function parseNonX509Keys(text: string, filename: string): KeyInfo[] | undefined {
  const normalized = text.replace(/\r\n?/g, "\n").trim();
  try {
    return openSshPrivateKey(normalized)
      ?? rfc4716PublicKeys(normalized)
      ?? openSshPublicKeys(normalized)
      ?? minisignKey(normalized)
      ?? openPgpKey(normalized)
      ?? wireGuardKey(normalized, filename);
  } catch {
    return undefined;
  }
}

class SshReader {
  private offset = 0;
  constructor(private readonly buffer: Buffer) {}

  uint32(): number {
    if (this.offset + 4 > this.buffer.length) throw new Error("Truncated SSH data.");
    const value = this.buffer.readUInt32BE(this.offset);
    this.offset += 4;
    return value;
  }

  /** Reads a length-prefixed string; `raw` keeps the length prefix. */
  string(): { value: Buffer; raw: Buffer } {
    const start = this.offset;
    const length = this.uint32();
    if (this.offset + length > this.buffer.length) throw new Error("Truncated SSH data.");
    this.offset += length;
    return { value: this.buffer.subarray(start + 4, this.offset), raw: this.buffer.subarray(start, this.offset) };
  }

  bytes(length: number): Buffer {
    if (this.offset + length > this.buffer.length) throw new Error("Truncated SSH data.");
    const value = this.buffer.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }
}

function sshString(value: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(value.length);
  return Buffer.concat([length, value]);
}

function sshKeyInfo(blob: Buffer, kind: KeyInfo["kind"], format: string, encrypted?: boolean): KeyInfo {
  const reader = new SshReader(blob);
  let type = reader.string().value.toString("latin1");
  let keyBlob = blob;
  if (type.endsWith(OPENSSH_CERT_SUFFIX)) {
    type = type.slice(0, -OPENSSH_CERT_SUFFIX.length);
    const fields = CERT_KEY_FIELDS[type];
    if (fields === undefined) throw new Error(`Unsupported OpenSSH certificate type ${type}.`);
    reader.string(); // nonce
    const raw = Array.from({ length: fields }, () => reader.string().raw);
    keyBlob = Buffer.concat([sshString(Buffer.from(type, "latin1")), ...raw]);
  }
  const { algorithm, keySize, curve } = describeSshKey(type, keyBlob);
  const fingerprint = `SHA256:${crypto.createHash("sha256").update(keyBlob).digest("base64").replace(/=+$/, "")}`;
  return {
    kind,
    algorithm,
    display: `${algorithm}${keySize ? ` ${keySize} bit` : ""}${curve ? ` ${curve}` : ""} (SSH)`,
    ...(keySize ? { keySize } : {}),
    ...(curve ? { curve } : {}),
    format,
    fingerprint,
    ...(encrypted ? { encrypted } : {}),
    note: NOT_X509_NOTE,
  };
}

function describeSshKey(type: string, keyBlob: Buffer): { algorithm: string; keySize?: number; curve?: string } {
  const reader = new SshReader(keyBlob);
  reader.string();
  switch (type) {
    case "ssh-rsa": {
      reader.string(); // e
      return { algorithm: "RSA", keySize: bitLength(reader.string().value) };
    }
    case "ssh-dss": return { algorithm: "DSA", keySize: bitLength(reader.string().value) };
    case "ecdsa-sha2-nistp256": return { algorithm: "ECDSA", keySize: 256, curve: "P-256" };
    case "ecdsa-sha2-nistp384": return { algorithm: "ECDSA", keySize: 384, curve: "P-384" };
    case "ecdsa-sha2-nistp521": return { algorithm: "ECDSA", keySize: 521, curve: "P-521" };
    case "ssh-ed25519": return { algorithm: "Ed25519", keySize: 256 };
    case "ssh-ed448": return { algorithm: "Ed448", keySize: 456 };
    case "sk-ecdsa-sha2-nistp256@openssh.com": return { algorithm: "ECDSA-SK (FIDO)", keySize: 256, curve: "P-256" };
    case "sk-ssh-ed25519@openssh.com": return { algorithm: "Ed25519-SK (FIDO)", keySize: 256 };
    default: return { algorithm: type };
  }
}

function bitLength(mpint: Buffer): number {
  let index = 0;
  while (index < mpint.length && mpint[index] === 0) index++;
  if (index === mpint.length) return 0;
  return (mpint.length - index - 1) * 8 + mpint[index].toString(2).length;
}

function decodeBase64(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, "");
  if (!compact || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return undefined;
  return Buffer.from(compact, "base64");
}

function openSshPrivateKey(text: string): KeyInfo[] | undefined {
  const match = /^-----BEGIN OPENSSH PRIVATE KEY-----\n([\s\S]*?)\n-----END OPENSSH PRIVATE KEY-----$/.exec(text);
  const body = match && decodeBase64(match[1]);
  if (!body || !body.subarray(0, OPENSSH_PRIVATE_KEY_MAGIC.length).equals(OPENSSH_PRIVATE_KEY_MAGIC)) return undefined;
  const reader = new SshReader(body);
  reader.bytes(OPENSSH_PRIVATE_KEY_MAGIC.length);
  const cipher = reader.string().value.toString("latin1");
  reader.string(); // kdfname
  reader.string(); // kdfoptions
  const count = reader.uint32();
  if (count < 1) return undefined;
  return [sshKeyInfo(reader.string().value, "private", "OpenSSH", cipher !== "none")];
}

function rfc4716PublicKeys(text: string): KeyInfo[] | undefined {
  const blocks = [...text.matchAll(/---- BEGIN SSH2 PUBLIC KEY ----\n([\s\S]*?)\n?---- END SSH2 PUBLIC KEY ----/g)];
  if (blocks.length === 0) return undefined;
  return blocks.map(block => {
    const lines: string[] = [];
    let continued = false;
    for (const line of block[1].split("\n")) {
      const isHeader: boolean = continued || /^[\x21-\x39\x3b-\x7e]{1,64}:/.test(line);
      continued = isHeader && line.endsWith("\\");
      if (!isHeader) lines.push(line);
    }
    const blob = decodeBase64(lines.join(""));
    if (!blob) throw new Error("RFC 4716 key body is not base64.");
    return sshKeyInfo(blob, "public", "RFC 4716 (SSH2)");
  });
}

/** One key per line, as in id_*.pub, authorized_keys (with options) and *-cert.pub files. */
function openSshPublicKeys(text: string): KeyInfo[] | undefined {
  const lines = text.split("\n").map(line => line.trim()).filter(line => line && !line.startsWith("#"));
  if (lines.length === 0) return undefined;
  const keys: KeyInfo[] = [];
  for (const line of lines) {
    const match = /(?:^|\s)((?:ssh|ecdsa|sk)-[\w.@-]+)\s+([A-Za-z0-9+/]+={0,2})(?:\s|$)/.exec(line);
    const blob = match && decodeBase64(match[2]);
    if (!match || !blob) return undefined;
    if (new SshReader(blob).string().value.toString("latin1") !== match[1]) return undefined;
    keys.push(sshKeyInfo(blob, "public", match[1].endsWith(OPENSSH_CERT_SUFFIX) ? "OpenSSH certificate" : "OpenSSH"));
  }
  return keys;
}

/** minisign and OpenBSD signify keys: an "untrusted comment:" line followed by base64 starting with "Ed". */
function minisignKey(text: string): KeyInfo[] | undefined {
  const match = /^untrusted comment: (.*)\n([A-Za-z0-9+/=]+)$/.exec(text);
  const body = match && decodeBase64(match[2]);
  if (!match || !body || body.subarray(0, 2).toString("latin1") !== "Ed") return undefined;
  const format = /minisign/i.test(match[1]) ? "minisign" : "signify";
  if (body.length === 42) {
    const keyId = Buffer.from(body.subarray(2, 10)).reverse().toString("hex").toUpperCase();
    return [{ kind: "public", algorithm: "Ed25519", display: `Ed25519 (${format})`, keySize: 256, format, fingerprint: `Key ID ${keyId}`, note: NOT_X509_NOTE }];
  }
  if (body.length === 158 || body.length === 104) {
    const encrypted = format === "minisign" ? body.subarray(2, 4).toString("latin1") !== "\0\0" : body.readUInt32BE(4) > 0;
    return [{ kind: "private", algorithm: "Ed25519", display: `Ed25519 (${format})`, keySize: 256, format, ...(encrypted ? { encrypted } : {}), note: NOT_X509_NOTE }];
  }
  return undefined;
}

function openPgpKey(text: string): KeyInfo[] | undefined {
  const match = /^-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----\n[\s\S]*\n-----END PGP \1 KEY BLOCK-----$/.exec(text);
  if (!match) return undefined;
  const kind = match[1] === "PUBLIC" ? "public" : "private";
  return [{ kind, algorithm: "OpenPGP", display: `OpenPGP ${kind} key block`, format: "OpenPGP", note: "Not an X.509 key; CertView does not decode OpenPGP packets." }];
}

/** WireGuard keys are 32 bytes in base64; public and private keys look alike, so the extension decides. */
function wireGuardKey(text: string, filename: string): KeyInfo[] | undefined {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(text)) return undefined;
  const kind = filename.toLowerCase().endsWith(".pub") ? "public" : "private";
  return [{ kind, algorithm: "Curve25519", display: "Curve25519 (WireGuard)", keySize: 256, format: "WireGuard", note: NOT_X509_NOTE }];
}
