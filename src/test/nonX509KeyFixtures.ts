import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

function sshString(value: Buffer | string): Buffer {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value, "latin1");
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

function wrap(base64: string, width: number): string {
  return base64.match(new RegExp(`.{1,${width}}`, "g"))?.join("\n") ?? "";
}

/** An openssh-key-v1 container around a real public key and random bytes in place of the private section. */
function openSshPrivateKey(publicKeyLine: string, encrypted: boolean): string {
  const publicBlob = Buffer.from(publicKeyLine.split(/\s+/)[1], "base64");
  const kdfOptions = encrypted ? Buffer.concat([sshString(crypto.randomBytes(16)), Buffer.from([0, 0, 0, 24])]) : Buffer.alloc(0);
  const body = Buffer.concat([
    Buffer.from("openssh-key-v1\0", "latin1"),
    sshString(encrypted ? "aes256-ctr" : "none"),
    sshString(encrypted ? "bcrypt" : "none"),
    sshString(kdfOptions),
    Buffer.from([0, 0, 0, 1]),
    sshString(publicBlob),
    sshString(crypto.randomBytes(144)),
  ]);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrap(body.toString("base64"), 70)}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

/**
 * Private-key files are generated at test time from random bytes so no private key is committed.
 * Returns a directory with the generated files; the Ed25519 ones wrap `id_ed25519.pub` from `publicKeyFixtures`.
 */
export function writePrivateKeyFixtures(publicKeyFixtures: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-non-x509-"));
  const ed25519 = fs.readFileSync(path.join(publicKeyFixtures, "id_ed25519.pub"), "utf8");
  const minisignSecret = Buffer.concat([Buffer.from("EdScB2", "latin1"), crypto.randomBytes(152)]);
  const files: Record<string, string> = {
    "id_ed25519.key": openSshPrivateKey(ed25519, false),
    "id_ed25519.pem": openSshPrivateKey(ed25519, false),
    "id_ed25519-encrypted.key": openSshPrivateKey(ed25519, true),
    "minisign.key": `untrusted comment: minisign encrypted secret key\n${minisignSecret.toString("base64")}\n`,
    "wireguard.key": `${crypto.randomBytes(32).toString("base64")}\n`,
    "pgp-private.key": `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${wrap(crypto.randomBytes(300).toString("base64"), 64)}\n=AbCd\n-----END PGP PRIVATE KEY BLOCK-----\n`,
  };
  for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
  return dir;
}
