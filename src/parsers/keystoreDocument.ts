import * as path from "path";
import { KeystoreSummary } from "../models/parsedDocument";
import { detectJavaKeystore, KeystorePasswordError, parseJavaKeystore } from "./javaKeystoreParser";
import { inspectPkcs12Algorithms, Pkcs12PasswordError, readPkcs12Certificates } from "./pkcs12Parser";

export const KEYSTORE_EXTENSIONS = [".p12", ".pfx", ".jks", ".jceks", ".keystore"];

export interface KeystoreContents {
  pems: string[];
  keystore: KeystoreSummary;
}

export function isKeystoreFile(filename: string): boolean {
  return KEYSTORE_EXTENSIONS.includes(path.extname(filename).toLowerCase());
}

export function isKeystorePasswordError(error: unknown): boolean {
  return error instanceof KeystorePasswordError || error instanceof Pkcs12PasswordError;
}

/**
 * Unlocks a JKS, JCEKS or PKCS#12 keystore, chosen by its bytes rather than its extension, and
 * returns its public certificates as PEM with a summary of its entries. Key material is never read.
 */
export function openKeystore(raw: Uint8Array, password: string): KeystoreContents {
  if (!detectJavaKeystore(raw)) {
    const { pems, ignoredByJava } = readPkcs12Certificates(raw, password);
    return { pems, keystore: { type: "PKCS#12", algorithms: inspectPkcs12Algorithms(raw), ...javaNotice(pems.length, ignoredByJava) } };
  }
  const store = parseJavaKeystore(raw, password);
  return {
    pems: store.certificatePems,
    keystore: {
      type: store.type,
      entries: store.entries.map(entry => ({ alias: entry.alias, kind: entry.kind, certificates: entry.certificateIndexes.length })),
      ...javaNotice(store.certificatePems.length, 0),
    },
  };
}

function javaNotice(certificates: number, ignoredByJava: number): { notice?: string } {
  if (certificates === 0) {
    return { notice: "The keystore opened, but it holds no certificates. Java trusts no certificate when it uses this file as a truststore." };
  }
  if (ignoredByJava === 0) return {};
  const ignored = ignoredByJava === certificates ? "the certificates in this file" : `${ignoredByJava} of the ${certificates} certificates in this file`;
  return {
    notice: `Java ignores ${ignored}, so it does not trust them when it uses the file as a truststore. They lack the attribute that marks a trusted certificate, which openssl pkcs12 -export -nokeys leaves out. ` +
      "Changing the password in CertView: Create or Manage Keystore... rewrites the file with it, and OpenSSL 3.2 or later adds it with -jdktrust anyExtendedKeyUsage.",
  };
}
