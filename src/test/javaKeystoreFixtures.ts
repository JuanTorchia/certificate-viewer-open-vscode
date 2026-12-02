import * as crypto from "crypto";

/**
 * Writes JKS/JCEKS keystores at test time. Key entries hold random bytes in place of protected
 * keys: the parser skips them, and no key material is ever committed.
 */
export type FixtureEntry =
  | { kind: "private-key"; alias: string; chain: string[] }
  | { kind: "trusted-certificate"; alias: string; cert: string }
  | { kind: "secret-key"; alias: string };

export function buildJavaKeystore(type: "JKS" | "JCEKS", password: string, entries: FixtureEntry[]): Buffer {
  const parts: Buffer[] = [u32(type === "JKS" ? 0xfeedfeed : 0xcececece), u32(2), u32(entries.length)];
  for (const entry of entries) {
    const tag = entry.kind === "private-key" ? 1 : entry.kind === "trusted-certificate" ? 2 : 3;
    parts.push(u32(tag), utf(entry.alias), u64(Date.UTC(2026, 0, 1)));
    if (entry.kind === "private-key") {
      const protectedKey = crypto.randomBytes(64);
      parts.push(u32(protectedKey.length), protectedKey, u32(entry.chain.length), ...entry.chain.map(certificate));
    } else if (entry.kind === "trusted-certificate") {
      parts.push(certificate(entry.cert));
    } else {
      parts.push(sealedObject());
    }
  }
  const body = Buffer.concat(parts);
  const passwordBytes = Buffer.alloc(password.length * 2);
  for (let i = 0; i < password.length; i++) passwordBytes.writeUInt16BE(password.charCodeAt(i), i * 2);
  const digest = crypto.createHash("sha1").update(passwordBytes).update("Mighty Aphrodite").update(body).digest();
  return Buffer.concat([body, digest]);
}

function certificate(pem: string): Buffer {
  const der = Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
  return Buffer.concat([utf("X.509"), u32(der.length), der]);
}

/** Same layout as the JDK's serialized SealedObjectForKeyProtector, with random content. */
function sealedObject(): Buffer {
  const params = crypto.randomBytes(17);
  const content = crypto.randomBytes(32);
  return Buffer.concat([
    Buffer.from([0xac, 0xed, 0x00, 0x05, 0x73, 0x72]), utf("com.sun.crypto.provider.SealedObjectForKeyProtector"),
    crypto.randomBytes(8), Buffer.from([0x02, 0x00, 0x00, 0x78, 0x72]), utf("javax.crypto.SealedObject"),
    crypto.randomBytes(8), Buffer.from([0x02, 0x00, 0x04]),
    Buffer.from("["), utf("encodedParams"), Buffer.from([0x74]), utf("[B"),
    Buffer.from("["), utf("encryptedContent"), Buffer.from([0x71]), u32(0x7e0002),
    Buffer.from("L"), utf("paramsAlg"), Buffer.from([0x74]), utf("Ljava/lang/String;"),
    Buffer.from("L"), utf("sealAlg"), Buffer.from([0x71]), u32(0x7e0003),
    Buffer.from([0x78, 0x70]),
    Buffer.from([0x75, 0x72]), utf("[B"), crypto.randomBytes(8), Buffer.from([0x02, 0x00, 0x00, 0x78, 0x70]), u32(params.length), params,
    Buffer.from([0x75, 0x71]), u32(0x7e0005), u32(content.length), content,
    Buffer.from([0x74]), utf("PBEWithMD5AndTripleDES"),
    Buffer.from([0x74]), utf("PBEWithMD5AndTripleDES"),
  ]);
}

function u32(value: number): Buffer {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value >>> 0);
  return buffer;
}

function u64(value: number): Buffer {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(value));
  return buffer;
}

function utf(value: string): Buffer {
  const bytes = Buffer.from(value, "utf8");
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return Buffer.concat([length, bytes]);
}
