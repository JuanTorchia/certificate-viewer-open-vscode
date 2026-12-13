import * as crypto from "crypto";
import { certificatePemBlocks, LocatedPemBlock, locatePemBlocks } from "./pemParser";
import { KeyInfo, parseKeyPemBlocks, spkiSha256Fingerprint } from "./keyParser";
import { MAX_CERTIFICATES } from "./limits";
import { safeCA } from "./certLinter";
import { certificatePublicKey } from "./certParser";

export type BundleFindingCode = "key-mismatch" | "key-encrypted" | "chain-order" | "missing-issuer";

export interface BundleFinding {
  code: BundleFindingCode;
  severity: "error" | "warning" | "info";
  message: string;
  /** Location of the PEM block the finding refers to, in the reviewed file. */
  location: { line: number; startCharacter: number; endCharacter: number };
}

export interface BundleReview {
  findings: BundleFinding[];
  /** Full file text with certificate blocks rewritten leaf → intermediates → root; set only when the order is wrong. */
  reorderedText?: string;
}

/** PEM text from a sibling file with the same base name (e.g. server.crt ↔ server.key). */
export interface CompanionFile {
  fileName: string;
  text: string;
}

interface ReviewCert {
  block: LocatedPemBlock;
  x509: crypto.X509Certificate;
  label: string;
  spkiSha256: string;
  isCA: boolean;
  selfSigned: boolean;
}

interface ReviewKey {
  block: LocatedPemBlock;
  info: KeyInfo;
}

/**
 * Reviews a PEM file that holds a certificate chain and/or private keys.
 * Pure function: callers provide the companion file, nothing is read from disk.
 */
export function reviewPemBundle(text: string, companion?: CompanionFile): BundleReview {
  const blocks = locatePemBlocks(text);
  const certs = certificatesFrom(blocks);
  const keys = privateKeysFrom(blocks);
  const findings: BundleFinding[] = [];

  const companionBlocks = companion ? locatePemBlocks(companion.text) : [];
  const chainCerts = certs.length > 0 ? certs : certificatesFrom(companionBlocks);
  const chain = buildChain(chainCerts);

  if (certs.length > 0 && keys.length === 0 && companion) {
    const companionKeys = privateKeysFrom(companionBlocks);
    const anchor = chain.leaf ?? certs[0];
    findings.push(...keyFindings(companionKeys, chainCerts, chain.leaf, { keyFile: companion.fileName, locate: () => locationOf(text, anchor.block) }));
  } else if (keys.length > 0 && chainCerts.length > 0) {
    const certFile = certs.length > 0 ? undefined : companion?.fileName;
    findings.push(...keyFindings(keys, chainCerts, chain.leaf, { certFile, locate: key => locationOf(text, key.block) }));
  }

  if (certs.length === 0) return { findings };

  let reorderedText: string | undefined;
  if (chain.ordered && chain.ordered.some((cert, index) => cert !== certs[index])) {
    const misplaced = certs.find((cert, index) => cert !== chain.ordered?.[index]) ?? certs[0];
    findings.push({
      code: "chain-order",
      severity: "warning",
      message: `Certificate chain is out of order: expected leaf → intermediates → root (${chain.ordered.map(cert => cert.label).join(" → ")}). Each certificate must be followed by the certificate that signed it.`,
      location: locationOf(text, misplaced.block),
    });
    reorderedText = rewriteCertificateOrder(text, blocks, certs, chain.ordered);
  }

  // Only an end-entity at the top of the path means an intermediate is missing. An intermediate CA whose
  // root is absent is the normal server configuration (roots come from the client's trust store).
  const top = chain.path[chain.path.length - 1];
  if (top && !top.isCA && !top.selfSigned && blocks.length > 1) {
    findings.push({
      code: "missing-issuer",
      severity: "info",
      message: `No issuer certificate for "${top.label}" in this file (issuer: ${top.x509.issuer.replace(/\n/g, ", ")}). Servers usually need to send the intermediate certificate after the leaf; ignore this if it lives in another file.`,
      location: locationOf(text, top.block),
    });
  }

  return { findings, reorderedText };
}

function certificatesFrom(blocks: LocatedPemBlock[]): ReviewCert[] {
  const certBlocks = certificatePemBlocks(blocks).slice(0, MAX_CERTIFICATES);
  return certBlocks.flatMap(block => {
    try {
      const x509 = new crypto.X509Certificate(block.pem);
      return [{
        block,
        x509,
        label: commonName(x509.subject) ?? x509.serialNumber,
        spkiSha256: spkiSha256Fingerprint(certificatePublicKey(x509)),
        isCA: safeCA(x509),
        selfSigned: issuedBy(x509, x509),
      }];
    } catch {
      // Parse errors are already reported by the certificate parser.
      return [];
    }
  });
}

function privateKeysFrom(blocks: LocatedPemBlock[]): ReviewKey[] {
  return blocks
    .filter(block => /(?:^| )PRIVATE KEY$/.test(block.type))
    .map(block => ({ block, info: parseKeyPemBlocks(block.pem)[0] }))
    .filter(key => key.info?.kind === "private");
}

interface Chain {
  leaf?: ReviewCert;
  /** Path from the leaf following "signed by" links inside the file. */
  path: ReviewCert[];
  /** Expected order of every certificate, set only when all of them form a single path. */
  ordered?: ReviewCert[];
}

function buildChain(certs: ReviewCert[]): Chain {
  if (certs.length === 0) return { path: [] };
  const issuerOf = new Map<ReviewCert, ReviewCert>();
  for (const child of certs) {
    const issuer = certs.find(candidate => candidate !== child && issuedBy(child.x509, candidate.x509));
    if (issuer) issuerOf.set(child, issuer);
  }
  const issuers = new Set(issuerOf.values());
  const notIssuers = certs.filter(cert => !issuers.has(cert));
  const endEntities = notIssuers.filter(cert => !cert.isCA);
  const candidates = endEntities.length > 0 ? endEntities : notIssuers;
  if (candidates.length !== 1) return { path: [] };

  const leaf = candidates[0];
  const path: ReviewCert[] = [];
  for (let cert: ReviewCert | undefined = leaf; cert && !path.includes(cert); cert = issuerOf.get(cert)) {
    path.push(cert);
  }
  return { leaf, path, ordered: path.length === certs.length ? path : undefined };
}

interface KeyFindingContext {
  /** Set when the keys come from a companion file. */
  keyFile?: string;
  /** Set when the certificates come from a companion file. */
  certFile?: string;
  locate(key: ReviewKey): BundleFinding["location"];
}

function keyFindings(keys: ReviewKey[], certs: ReviewCert[], leaf: ReviewCert | undefined, context: KeyFindingContext): BundleFinding[] {
  const target = leaf ?? (certs.length === 1 ? certs[0] : undefined);
  const keyLabel = `Private key${context.keyFile ? ` in ${context.keyFile}` : ""}`;
  const certSuffix = context.certFile ? ` in ${context.certFile}` : "";
  return keys.flatMap((key): BundleFinding[] => {
    if (key.info.encrypted) {
      return [{
        code: "key-encrypted",
        severity: "info",
        message: `${keyLabel} is encrypted; CertView cannot verify that it matches the certificate without decrypting it and does not ask for key passwords.`,
        location: context.locate(key),
      }];
    }
    const fingerprint = key.info.spkiFingerprints?.sha256;
    if (!fingerprint) return [];
    const matched = certs.find(cert => cert.spkiSha256 === fingerprint);
    if (target ? target === matched : matched) return [];
    const expected = target ? `certificate "${target.label}"${certSuffix}` : `any certificate${certSuffix}`;
    const hint = matched ? ` It matches "${matched.label}" instead.` : "";
    return [{
      code: "key-mismatch",
      severity: "error",
      message: `${keyLabel} does not match ${expected}: the public keys (SPKI) differ. Servers reject this pair with "key values mismatch".${hint}`,
      location: context.locate(key),
    }];
  });
}

/**
 * Rewrites only the certificate segments. A segment is a certificate block plus any explanatory text
 * between the previous block and it (for example `openssl s_client -showcerts` headers), so that text
 * travels with its certificate. Key blocks, separators and trailing text stay where they are.
 */
function rewriteCertificateOrder(text: string, blocks: LocatedPemBlock[], fileOrder: ReviewCert[], expected: ReviewCert[]): string {
  const bodyStart = text.startsWith("﻿") ? 1 : 0;
  const segments = blocks.map((block, index) => {
    const start = index === 0 ? bodyStart : afterLineBreak(text, blocks[index - 1].end);
    return { block, start: Math.min(start, block.start), end: block.end };
  });
  const segmentOf = (cert: ReviewCert): { start: number; end: number } => segments.find(segment => segment.block === cert.block) ?? cert.block;
  const replacements = new Map(fileOrder.map((cert, index) => [cert.block, expected[index]]));

  let result = text.slice(0, bodyStart);
  let cursor = bodyStart;
  for (const segment of segments) {
    result += text.slice(cursor, segment.start);
    const replacement = replacements.get(segment.block);
    const source = replacement ? segmentOf(replacement) : segment;
    result += text.slice(source.start, source.end);
    cursor = segment.end;
  }
  return result + text.slice(cursor);
}

function afterLineBreak(text: string, offset: number): number {
  if (text.startsWith("\r\n", offset)) return offset + 2;
  if (text[offset] === "\n") return offset + 1;
  return offset;
}

function locationOf(text: string, block: LocatedPemBlock): BundleFinding["location"] {
  const lineStart = text.lastIndexOf("\n", block.start - 1) + 1;
  const startCharacter = block.start - lineStart;
  const headerEnd = text.indexOf("-----", text.indexOf("-----", block.start) + 5) + 5;
  return { line: block.line, startCharacter, endCharacter: startCharacter + (headerEnd - block.start) };
}

/** Issuer name matches the child's issuer field and the issuer's public key verifies the child's signature. */
function issuedBy(child: crypto.X509Certificate, issuer: crypto.X509Certificate): boolean {
  try {
    return child.issuer === issuer.subject && child.verify(certificatePublicKey(issuer));
  } catch {
    return false;
  }
}

function commonName(distinguishedName: string): string | undefined {
  return distinguishedName.split("\n").find(part => part.startsWith("CN="))?.slice(3);
}
