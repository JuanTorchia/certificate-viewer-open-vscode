import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import {
  certificateDerToPem, detectJavaKeystore, KeystoreEntry, parseJavaKeystore, privateKeyEntry,
  recoverJksPrivateKey, trustedCertificateEntry, writeJks,
} from "../parsers/javaKeystoreParser";
import { ManagedPkcs12Entry, readPkcs12Entries } from "../parsers/pkcs12Parser";
import { buildPkcs12Entries } from "./selfSigned";

export type WritableKeystoreType = "JKS" | "PKCS12";
export type ManagedEntryKind = "private-key" | "trusted-certificate";

export interface ManagedEntry {
  alias: string;
  kind: ManagedEntryKind;
  created: Date;
  certificateDers: Buffer[];
  protectedKey?: Buffer;
  /** Decrypted PKCS#8 bytes exist only after the user supplied the entry/store password. */
  pkcs8?: Buffer;
}

/** Offline, mutable in-memory model shared by the command UI and unit tests. */
export class ManagedKeystore {
  private constructor(public readonly type: WritableKeystoreType, private readonly values: ManagedEntry[]) {}

  static create(type: WritableKeystoreType): ManagedKeystore { return new ManagedKeystore(type, []); }

  static open(raw: Uint8Array, password: string): ManagedKeystore {
    const javaType = detectJavaKeystore(raw);
    if (javaType) {
      if (javaType !== "JKS") throw new Error("JCEKS is read-only. Convert supported certificate and private-key entries from JKS or PKCS#12.");
      const parsed = parseJavaKeystore(raw, password);
      const values = parsed.entries.filter(entry => entry.kind !== "secret-key").map(entry => ({
        alias: entry.alias,
        kind: entry.kind as ManagedEntryKind,
        created: entry.created,
        certificateDers: entry.certificateDers.map(Buffer.from),
        protectedKey: entry.protectedKey && Buffer.from(entry.protectedKey),
      }));
      return new ManagedKeystore("JKS", values);
    }
    const entries = readPkcs12Entries(raw, password).map(fromPkcs12Entry);
    return new ManagedKeystore("PKCS12", entries);
  }

  entries(): ReadonlyArray<Readonly<ManagedEntry>> { return this.values; }

  importCertificate(alias: string, input: Uint8Array): void {
    this.requireNewAlias(alias);
    this.values.push({ alias, kind: "trusted-certificate", created: new Date(), certificateDers: [certificateDers(input)[0]] });
  }

  importPrivateKey(alias: string, privateKey: string | Uint8Array, chain: Uint8Array, entryPassword: string): void {
    this.requireNewAlias(alias);
    const key = crypto.createPrivateKey(typeof privateKey === "string" ? privateKey : Buffer.from(privateKey));
    const pkcs8 = Buffer.from(key.export({ type: "pkcs8", format: "der" }));
    const certificateChain = certificateDers(chain);
    if (certificateChain.length === 0) throw new Error("A private-key entry needs a certificate chain.");
    assertKeyMatches(key, certificateChain[0]);
    const entry: ManagedEntry = { alias, kind: "private-key", created: new Date(), certificateDers: certificateChain, pkcs8 };
    if (this.type === "JKS") entry.protectedKey = privateKeyEntry(alias, pkcs8, certificateChain, entryPassword).protectedKey;
    this.values.push(entry);
  }

  importPkcs12(input: Uint8Array, password: string, targetEntryPassword: string): void {
    for (const source of ManagedKeystore.open(input, password).values) {
      this.requireNewAlias(source.alias);
      const entry = cloneEntry(source);
      if (this.type === "JKS" && entry.pkcs8) entry.protectedKey = privateKeyEntry(entry.alias, entry.pkcs8, entry.certificateDers, targetEntryPassword, entry.created).protectedKey;
      this.values.push(entry);
    }
  }

  rename(oldAlias: string, newAlias: string): void {
    const entry = this.entry(oldAlias); this.requireNewAlias(newAlias, entry); entry.alias = newAlias;
  }

  delete(alias: string): void { this.values.splice(this.values.indexOf(this.entry(alias)), 1); }

  unlockEntry(alias: string, password: string): Buffer {
    const entry = this.entry(alias);
    if (entry.kind !== "private-key") throw new Error(`Alias is not a private-key entry: ${alias}`);
    if (!entry.pkcs8) entry.pkcs8 = recoverJksPrivateKey(entry.protectedKey!, password);
    return entry.pkcs8;
  }

  changeEntryPassword(alias: string, oldPassword: string, newPassword: string): void {
    const entry = this.entry(alias); const pkcs8 = this.unlockEntry(alias, oldPassword);
    if (this.type === "JKS") entry.protectedKey = privateKeyEntry(alias, pkcs8, entry.certificateDers, newPassword, entry.created).protectedKey;
  }

  exportCertificate(alias: string): string { return certificateDerToPem(this.entry(alias).certificateDers[0]); }
  exportChain(alias: string): string { return this.entry(alias).certificateDers.map(certificateDerToPem).join(""); }

  exportPrivateKey(alias: string, password: string): string {
    const key = crypto.createPrivateKey({ key: this.unlockEntry(alias, password), type: "pkcs8", format: "der" });
    return key.export({ type: "pkcs8", format: "pem" }).toString();
  }

  exportPkcs12(alias: string, entryPassword: string, outputPassword: string): Buffer {
    const entry = cloneEntry(this.entry(alias));
    if (entry.kind === "private-key") entry.pkcs8 = this.unlockEntry(alias, entryPassword);
    return pkcs12Bytes([entry], outputPassword);
  }

  convert(target: WritableKeystoreType, entryPasswords: ReadonlyMap<string, string>, targetPassword: string): ManagedKeystore {
    const output = ManagedKeystore.create(target);
    for (const original of this.values) {
      const entry = cloneEntry(original);
      if (entry.kind === "private-key") {
        entry.pkcs8 = this.unlockEntry(entry.alias, entryPasswords.get(entry.alias) ?? targetPassword);
        if (target === "JKS") entry.protectedKey = privateKeyEntry(entry.alias, entry.pkcs8, entry.certificateDers, targetPassword, entry.created).protectedKey;
      }
      output.values.push(entry);
    }
    return output;
  }

  pemBundle(entryPasswords: ReadonlyMap<string, string>, includePrivateKeys: boolean): string {
    return this.values.map(entry => {
      const key = includePrivateKeys && entry.kind === "private-key" ? this.exportPrivateKey(entry.alias, entryPasswords.get(entry.alias) ?? "") : "";
      return key + entry.certificateDers.map(certificateDerToPem).join("");
    }).join("");
  }

  bytes(password: string): Buffer {
    if (this.type === "PKCS12") return pkcs12Bytes(this.values, password);
    const entries: KeystoreEntry[] = this.values.map(entry => entry.kind === "private-key"
      ? { alias: entry.alias, kind: "private-key", created: entry.created, certificateIndexes: [], certificateDers: entry.certificateDers, protectedKey: entry.protectedKey }
      : trustedCertificateEntry(entry.alias, entry.certificateDers[0], entry.created));
    return writeJks(entries, password);
  }

  private entry(alias: string): ManagedEntry {
    const entry = this.values.find(value => value.alias === alias); if (!entry) throw new Error(`Alias not found: ${alias}`); return entry;
  }
  /** Java keystores compare aliases without case, so two that differ only in case would collapse into one. */
  private requireNewAlias(alias: string, renamed?: ManagedEntry): void {
    if (!alias.trim()) throw new Error("Alias cannot be blank.");
    if (this.values.some(entry => entry !== renamed && entry.alias.toLowerCase() === alias.toLowerCase())) throw new Error(`Alias already exists: ${alias}`);
  }
}

/**
 * Refuses silent replacement and makes a unique sibling .bak before an atomic best-effort rename.
 * An existing file keeps its mode, owner and symbolic link; a new one is owner-only unless `newFileMode` says otherwise.
 */
export async function writeKeystoreSafely(target: string, data: Uint8Array, overwriteConfirmed: boolean, newFileMode = 0o600): Promise<string | undefined> {
  const existing = await statOpened(target);
  let backup: string | undefined;
  if (existing) {
    if (!overwriteConfirmed) throw new Error(`Refusing to overwrite without explicit confirmation: ${target}`);
    backup = await uniqueBackup(target); await fs.promises.copyFile(target, backup, fs.constants.COPYFILE_EXCL);
  }
  const destination = existing ? await fs.promises.realpath(target) : target;
  await fs.promises.mkdir(path.dirname(path.resolve(destination)), { recursive: true });
  const temporary = path.join(path.dirname(destination), `.${path.basename(destination)}.${crypto.randomBytes(8).toString("hex")}.tmp`);
  try {
    await fs.promises.writeFile(temporary, data, { flag: "wx", mode: existing ? 0o600 : newFileMode });
    if (existing && !await copyOwnerAndMode(existing, temporary)) {
      // Only a privileged user can give a file away, so a file owned by someone else is rewritten in place.
      await fs.promises.rm(temporary);
      const handle = await fs.promises.open(destination, "r+");
      try { await handle.writeFile(data); await handle.truncate(data.length); }
      catch (writeError) { await fs.promises.copyFile(backup!, destination); throw writeError; }
      finally { await handle.close(); }
      return backup;
    }
    try { await fs.promises.rename(temporary, destination); }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (!existing || (code !== "EEXIST" && code !== "EPERM")) throw error;
      await fs.promises.rm(destination);
      try { await fs.promises.rename(temporary, destination); }
      catch (replaceError) { await fs.promises.copyFile(backup!, destination); throw replaceError; }
    }
  } catch (error) { await fs.promises.rm(temporary, { force: true }); throw error; }
  return backup;
}

/** Reads the metadata from an open file, not from a path that can change between the check and its use. */
async function statOpened(file: string): Promise<fs.Stats | undefined> {
  const handle = await fs.promises.open(file, "r").catch(error => error?.code === "ENOENT" ? undefined : Promise.reject(error));
  try { return await handle?.stat(); }
  finally { await handle?.close(); }
}

/** Returns false when the current user may not assign the owner or group. */
async function copyOwnerAndMode(from: fs.Stats, file: string): Promise<boolean> {
  const own = await fs.promises.stat(file);
  if (own.uid !== from.uid || own.gid !== from.gid) {
    try { await fs.promises.chown(file, from.uid, from.gid); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "EPERM") return false; throw error; }
  }
  await fs.promises.chmod(file, from.mode & 0o777);
  return true;
}

async function uniqueBackup(target: string): Promise<string> {
  for (let suffix = 1; ; suffix += 1) { const candidate = `${target}.bak${suffix === 1 ? "" : `-${suffix}`}`; if (!await fs.promises.stat(candidate).then(() => true, () => false)) return candidate; }
}
function fromPkcs12Entry(entry: ManagedPkcs12Entry): ManagedEntry { return { ...entry, created: new Date(), certificateDers: entry.certificateDers.map(Buffer.from), pkcs8: entry.pkcs8 && Buffer.from(entry.pkcs8) }; }
function cloneEntry(entry: ManagedEntry): ManagedEntry { return { ...entry, certificateDers: entry.certificateDers.map(Buffer.from), protectedKey: entry.protectedKey && Buffer.from(entry.protectedKey), pkcs8: entry.pkcs8 && Buffer.from(entry.pkcs8) }; }
function pkcs12Bytes(entries: ManagedEntry[], password: string): Buffer {
  return buildPkcs12Entries(entries.map(entry => ({ alias: entry.alias, certificateDers: entry.certificateDers, privateKey: entry.kind === "private-key" ? crypto.createPrivateKey({ key: entry.pkcs8!, type: "pkcs8", format: "der" }) : undefined })), password);
}
function certificateDers(input: Uint8Array): Buffer[] {
  const data = Buffer.from(input); const text = data.toString("utf8"); const blocks = [...text.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)];
  const certificates = blocks.length ? blocks.map(match => Buffer.from(match[1].replace(/\s+/g, ""), "base64")) : data[0] === 0x30 ? [data] : [];
  if (!certificates.length) throw new Error("Expected PEM or DER X.509 certificate data.");
  for (const certificate of certificates) new crypto.X509Certificate(certificate);
  return certificates;
}
function assertKeyMatches(key: crypto.KeyObject, certificateDer: Buffer): void {
  const certificate = new crypto.X509Certificate(certificateDer); const keySpki = crypto.createPublicKey(key).export({ type: "spki", format: "der" });
  const certSpki = certificate.publicKey.export({ type: "spki", format: "der" }); if (!Buffer.from(keySpki).equals(Buffer.from(certSpki))) throw new Error("Private key does not match the leaf certificate.");
}
