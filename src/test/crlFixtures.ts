function der(tag: number, content: Buffer): Buffer {
  const length = content.length;
  if (length < 0x80) return Buffer.concat([Buffer.from([tag, length]), content]);
  const lengthBytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) lengthBytes.unshift(rest % 256);
  return Buffer.concat([Buffer.from([tag, 0x80 | lengthBytes.length, ...lengthBytes]), content]);
}

const seq = (...items: Buffer[]): Buffer => der(0x30, Buffer.concat(items));
const utcTime = (value: string): Buffer => der(0x17, Buffer.from(value, "ascii"));
const SHA256_WITH_RSA = seq(Buffer.from("06092a864886f70d01010b", "hex"), Buffer.from("0500", "hex"));

const generalizedTime = (date: Date): Buffer => der(0x18, Buffer.from(`${date.toISOString().replace(/[-:T]|\..*/g, "")}Z`, "ascii"));

export interface LargeCrlSignature {
  sign: (tbs: Buffer) => Buffer;
  thisUpdate: Date;
  nextUpdate: Date;
}

/** Serial of the entry at `index` in `largeCrl`, as hex. */
export function largeCrlSerial(index: number): string {
  return `01${index.toString(16).padStart(30, "0")}`;
}

/** A DER CRL shaped like a large CA's: one issuer, many revoked serials. Without `signature` it is not validly signed. */
export function largeCrl(entries: number, signature?: LargeCrlSignature): Buffer {
  const issuer = seq(der(0x31, seq(Buffer.from("0603550403", "hex"), der(0x0c, Buffer.from("Large CRL Test CA")))));
  const revokedAt = utcTime("261201000000Z");
  const revoked: Buffer[] = [];
  for (let i = 0; i < entries; i++) revoked.push(seq(der(0x02, Buffer.from(largeCrlSerial(i), "hex")), revokedAt));
  const thisUpdate = signature ? generalizedTime(signature.thisUpdate) : utcTime("261220000000Z");
  const nextUpdate = signature ? generalizedTime(signature.nextUpdate) : utcTime("261227000000Z");
  const tbs = seq(der(0x02, Buffer.from([1])), SHA256_WITH_RSA, issuer, thisUpdate, nextUpdate, der(0x30, Buffer.concat(revoked)));
  const bits = signature ? Buffer.concat([Buffer.from([0]), signature.sign(tbs)]) : Buffer.alloc(257);
  return seq(tbs, SHA256_WITH_RSA, der(0x03, bits));
}
