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

/** A DER CRL shaped like a large CA's: one issuer, many revoked serials. The signature is not checked. */
export function largeCrl(entries: number): Buffer {
  const issuer = seq(der(0x31, seq(Buffer.from("0603550403", "hex"), der(0x0c, Buffer.from("Large CRL Test CA")))));
  const revokedAt = utcTime("261201000000Z");
  const revoked: Buffer[] = [];
  for (let i = 0; i < entries; i++) {
    const serial = Buffer.alloc(16);
    serial.writeUInt32BE(i, 12);
    serial[0] = 0x01;
    revoked.push(seq(der(0x02, serial), revokedAt));
  }
  const tbs = seq(der(0x02, Buffer.from([1])), SHA256_WITH_RSA, issuer, utcTime("261220000000Z"), utcTime("261227000000Z"), der(0x30, Buffer.concat(revoked)));
  return seq(tbs, SHA256_WITH_RSA, der(0x03, Buffer.alloc(257)));
}
