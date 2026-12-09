import * as path from "path";
import { KeystoreSummary } from "../models/parsedDocument";
import { detectJavaKeystore, KeystorePasswordError, parseJavaKeystore } from "./javaKeystoreParser";
import { extractPkcs12CertPems, inspectPkcs12Algorithms, Pkcs12PasswordError } from "./pkcs12Parser";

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
    return { pems: extractPkcs12CertPems(raw, password), keystore: { type: "PKCS#12", algorithms: inspectPkcs12Algorithms(raw) } };
  }
  const store = parseJavaKeystore(raw, password);
  return {
    pems: store.certificatePems,
    keystore: {
      type: store.type,
      entries: store.entries.map(entry => ({ alias: entry.alias, kind: entry.kind, certificates: entry.certificateIndexes.length })),
    },
  };
}
