import { ParsedDocument } from "../models/parsedDocument";

export interface ParseRequest {
  id: number;
  kind: "parse";
  filename: string;
  raw: Uint8Array;
}

export interface CertificateRequest {
  id: number;
  kind: "certificates";
  filename: string;
  pems: string[];
}

export type LintRequest = ParseRequest | CertificateRequest;

export interface LintResponse {
  id: number;
  document: ParsedDocument;
}
