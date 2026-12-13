import { CertificateInfo } from "./certificate";
import { CsrInfo } from "../parsers/csrParser";
import { KeyInfo } from "../parsers/keyParser";

export interface KeystoreSummary {
  type: "JKS" | "JCEKS" | "PKCS#12";
  entries?: Array<{ alias: string; kind: "private-key" | "trusted-certificate" | "secret-key"; certificates: number }>;
  /** Set by the editor when the password came from VS Code's secret storage. */
  passwordRemembered?: boolean;
  algorithms?: {
    encryption: string[];
    mac?: string;
    legacy: boolean;
  };
}

export interface CertificateDocument {
  type: "certificates";
  items: CertificateInfo[];
  /** Certificates in the file that could not be parsed and are not shown. */
  unreadable?: string[];
  keystore?: KeystoreSummary;
}

export interface CsrDocument {
  type: "csr";
  items: CsrInfo[];
}

export interface CrlDocument {
  type: "crl";
  issuer: string;
  thisUpdate: string;
  nextUpdate: string;
  revokedCount: number;
  signatureAlgorithm?: string;
  crlNumber?: string;
  authorityKeyIdentifier?: string;
  fingerprints?: {
    sha1: string;
    sha256: string;
  };
  rawPem: string;
}

export interface ErrorDocument {
  type: "error";
  message: string;
  detail?: string;
}

export interface KeyDocument {
  type: "keys";
  items: KeyInfo[];
}

export interface BundleDocument {
  type: "bundle";
  certificates: CertificateInfo[];
  keys: KeyInfo[];
  unreadable?: string[];
}

export type ParsedDocument =
  | CertificateDocument
  | BundleDocument
  | CsrDocument
  | CrlDocument
  | KeyDocument
  | ErrorDocument;
