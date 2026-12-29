import "reflect-metadata";
import * as crypto from "crypto";
import * as http from "http";
import * as https from "https";
import * as forge from "node-forge";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { BasicOCSPResponse, CertID, OCSPRequest, OCSPResponse, OCSPResponseStatus, Request, TBSRequest, id_pkix_ocsp_basic } from "@peculiar/asn1-ocsp";
import { AlgorithmIdentifier } from "@peculiar/asn1-x509";
import { X509Certificate as PeculiarCertificate, type X509Crl } from "@peculiar/x509";
import { CertificateInfo } from "../models/certificate";
import { isShortLivedSubscriber } from "../models/publicTlsLifetime";
import { certificatePublicKey } from "../parsers/certParser";
import { readCrl } from "./crlReader";

export type RevocationStatus = "good" | "revoked" | "unknown";
export interface RevocationResult {
  status: RevocationStatus;
  method: "OCSP" | "CRL" | "none";
  detail: string;
  checkedAt: string;
  source?: string;
}

const TIMEOUT_MS = 7_000;
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const CACHE_MS = 15 * 60 * 1000;
const cache = new Map<string, { expires: number; result: RevocationResult }>();
type PeculiarCrypto = NonNullable<Parameters<X509Crl["verify"]>[1]>;
const webcrypto = crypto.webcrypto as unknown as PeculiarCrypto;

export async function checkChainRevocation(certificates: CertificateInfo[]): Promise<RevocationResult[]> {
  return Promise.all(certificates.map(async (certificate, index) => {
    if (certificate.isSelfSigned) return result("unknown", "none", "Self-signed root: no issuer revocation check is applicable.");
    const next = certificates[index + 1];
    const issuer = next && sameName(certificate.issuer, next.subject)
      ? next
      : certificates.find(candidate => sameName(certificate.issuer, candidate.subject));
    if (!issuer) return result("unknown", "none", "Issuer certificate is required to authenticate an OCSP response or CRL.");
    return checkRevocation(certificate, issuer);
  }));
}

export async function checkRevocation(certificate: CertificateInfo, issuer: CertificateInfo): Promise<RevocationResult> {
  const key = certificate.fingerprints.sha256.replace(/:/g, "");
  const cached = cache.get(key);
  if (cached && cached.expires > Date.now()) return { ...cached.result, detail: `${cached.result.detail} (cached)` };
  const ocspUrl = urls(certificate, "1.3.6.1.5.5.7.1.1", /OCSP[^\n,]*?(https?:\/\/[^\s,]+)/i)[0];
  const crlUrl = urls(certificate, "2.5.29.31", /(https?:\/\/[^\s,]+)/i)[0];
  const checked = await checkSources(certificate, issuer, ocspUrl, crlUrl);
  cache.set(key, { expires: Date.now() + (checked.status === "unknown" ? 2 * 60 * 1000 : CACHE_MS), result: checked });
  while (cache.size > 256) cache.delete(cache.keys().next().value as string);
  return checked;
}

async function checkSources(certificate: CertificateInfo, issuer: CertificateInfo, ocspUrl: string | undefined, crlUrl: string | undefined): Promise<RevocationResult> {
  if (ocspUrl) {
    const ocsp = await attempt(() => checkOcsp(certificate, issuer, ocspUrl), "OCSP", ocspUrl);
    if (ocsp.status !== "unknown" || !crlUrl) return ocsp;
    // Responders go away (Let's Encrypt ended OCSP in 2025) or time out: the CRL still answers.
    const crl = await attempt(() => checkCrl(certificate, issuer, crlUrl), "CRL", crlUrl);
    return { ...crl, detail: `OCSP unavailable (${ocsp.detail}); CRL fallback: ${crl.detail}` };
  }
  if (crlUrl) return attempt(() => checkCrl(certificate, issuer, crlUrl), "CRL", crlUrl);
  return result("unknown", "none", isShortLivedSubscriber(certificate)
    ? "Short-lived certificate: the CA/Browser Forum Baseline Requirements exempt it from OCSP and CRL publication; it expires before a revocation would matter."
    : "Certificate has neither an OCSP AIA URL nor an HTTP(S) CRL distribution point.");
}

async function attempt(check: () => Promise<RevocationResult>, method: RevocationResult["method"], url: string): Promise<RevocationResult> {
  try {
    return await check();
  } catch (error) {
    return result("unknown", method, error instanceof Error ? error.message : String(error), url);
  }
}

async function checkCrl(certificate: CertificateInfo, issuer: CertificateInfo, url: string): Promise<RevocationResult> {
  const body = await download(url, { Accept: "application/pkix-crl, application/x-pkcs7-crl" });
  const { crl, entry } = readCrl(body, certificateParts(certificate.pem).serial);
  // Pass the key, not the certificate: with a certificate the library assumes the CRL uses the hash that signed it.
  const issuerKey = new PeculiarCertificate(issuer.pem).publicKey;
  if (!await crl.verify({ publicKey: issuerKey }, webcrypto)) throw new Error("CRL signature does not validate with the issuer certificate.");
  if (crl.thisUpdate.getTime() > Date.now() + 5 * 60 * 1000) throw new Error("CRL thisUpdate is in the future.");
  if (crl.nextUpdate && crl.nextUpdate.getTime() < Date.now()) throw new Error(`CRL is stale (nextUpdate ${crl.nextUpdate.toISOString()}).`);
  return entry
    ? result("revoked", "CRL", `Revoked on ${entry.revocationDate.toISOString()}${entry.reason === undefined ? "" : ` (reason ${entry.reason})`}.`, url)
    : result("good", "CRL", `Serial is not present in the issuer CRL${crl.nextUpdate ? `; next update ${crl.nextUpdate.toISOString()}` : ""}.`, url);
}

/** The responder answered without a status for the certificate, so another request may still get one. */
class RequestRejected extends Error {}

/**
 * The CertID hash only identifies the issuer; the response signature authenticates the answer. Most public
 * responders index certificates by SHA-1 and reject SHA-256 (RFC 9919), which is kept for those that dropped SHA-1.
 */
async function checkOcsp(certificate: CertificateInfo, issuer: CertificateInfo, url: string): Promise<RevocationResult> {
  try {
    return await requestOcsp(certificate, issuer, url, "sha1");
  } catch (rejection) {
    if (!(rejection instanceof RequestRejected)) throw rejection;
    try {
      return await requestOcsp(certificate, issuer, url, "sha256");
    } catch (error) {
      throw error instanceof RequestRejected ? rejection : error;
    }
  }
}

async function requestOcsp(certificate: CertificateInfo, issuer: CertificateInfo, url: string, hash: CertIdHash): Promise<RevocationResult> {
  const id = certificateId(certificate.pem, issuer.pem, hash);
  const request = new OCSPRequest({ tbsRequest: new TBSRequest({ requestList: [new Request({ reqCert: id })] }) });
  const encoded = Buffer.from(AsnSerializer.serialize(request));
  const body = await download(url, { "Content-Type": "application/ocsp-request", Accept: "application/ocsp-response" }, encoded);
  const response = AsnParser.parse(body, OCSPResponse);
  if (response.responseStatus !== OCSPResponseStatus.successful || !response.responseBytes) {
    throw new RequestRejected(`OCSP responder returned status ${response.responseStatus}.`);
  }
  if (response.responseBytes.responseType !== id_pkix_ocsp_basic) throw new Error(`Unsupported OCSP response type ${response.responseBytes.responseType}.`);
  const basic = AsnParser.parse(response.responseBytes.response.buffer, BasicOCSPResponse);
  const single = basic.tbsResponseData.responses.find(item => sameCertId(item.certID, id));
  if (!single) throw new RequestRejected("OCSP response does not contain the requested certificate ID.");
  const now = Date.now();
  if (basic.tbsResponseData.producedAt.getTime() > now + 5 * 60 * 1000) throw new Error("OCSP producedAt is in the future.");
  if (single.thisUpdate.getTime() > now + 5 * 60 * 1000) throw new Error("OCSP thisUpdate is in the future.");
  if (single.nextUpdate && single.nextUpdate.getTime() < now) throw new Error("OCSP response is stale.");

  const issuerNode = new crypto.X509Certificate(issuer.pem);
  let signer = issuerNode;
  if (basic.certs?.length) {
    const candidate = new crypto.X509Certificate(Buffer.from(AsnSerializer.serialize(basic.certs[0])));
    const authorized = candidate.raw.equals(issuerNode.raw) || (candidate.verify(certificatePublicKey(issuerNode)) && (candidate.keyUsage ?? []).includes("1.3.6.1.5.5.7.3.9"));
    if (!authorized) throw new Error("OCSP responder certificate is not authorized by the issuer.");
    if (Date.parse(candidate.validFrom) > now || Date.parse(candidate.validTo) < now) throw new Error("OCSP responder certificate is not currently valid.");
    signer = candidate;
  }
  const digest = signatureDigest(basic.signatureAlgorithm.algorithm);
  const tbs = basic.tbsResponseDataRaw ?? AsnSerializer.serialize(basic.tbsResponseData);
  if (!crypto.verify(digest, Buffer.from(tbs), certificatePublicKey(signer), Buffer.from(basic.signature))) throw new Error("OCSP response signature is invalid.");

  if (single.certStatus.revoked) {
    return result("revoked", "OCSP", `Revoked on ${single.certStatus.revoked.revocationTime.toISOString()}.`, url);
  }
  if (single.certStatus.good === null) return result("good", "OCSP", `Responder reports good${single.nextUpdate ? `; next update ${single.nextUpdate.toISOString()}` : ""}.`, url);
  return result("unknown", "OCSP", "Responder returned unknown status.", url);
}

const CERT_ID_HASH_OIDS = { sha1: "1.3.14.3.2.26", sha256: "2.16.840.1.101.3.4.2.1" };
type CertIdHash = keyof typeof CERT_ID_HASH_OIDS;

function certificateId(certificatePem: string, issuerPem: string, hash: CertIdHash): CertID {
  const certificate = certificateParts(certificatePem);
  const issuer = certificateParts(issuerPem);
  return new CertID({
    hashAlgorithm: new AlgorithmIdentifier({ algorithm: CERT_ID_HASH_OIDS[hash], parameters: null }),
    issuerNameHash: new OctetString(crypto.createHash(hash).update(issuer.subject).digest()),
    issuerKeyHash: new OctetString(crypto.createHash(hash).update(issuer.subjectPublicKey).digest()),
    serialNumber: Uint8Array.from(certificate.serial).buffer,
  });
}

function certificateParts(pem: string): { serial: Buffer; subject: Buffer; subjectPublicKey: Buffer } {
  const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64").toString("binary");
  // Decoded bit strings turn an RSA public key into a node tree instead of the bytes that issuerKeyHash covers.
  const root = forge.asn1.fromDer(forge.util.createBuffer(der), { decodeBitStrings: false } as unknown as boolean);
  const tbs = (root.value as forge.asn1.Asn1[])[0];
  const values = tbs.value as forge.asn1.Asn1[];
  const offset = values[0].tagClass === forge.asn1.Class.CONTEXT_SPECIFIC ? 1 : 0;
  const serial = Buffer.from(values[offset].value as string, "binary");
  const subject = Buffer.from(forge.asn1.toDer(values[offset + 4]).getBytes(), "binary");
  const spki = values[offset + 5].value as forge.asn1.Asn1[];
  const bitString = spki[1].value as string;
  return { serial, subject, subjectPublicKey: Buffer.from(bitString.slice(1), "binary") };
}

function sameCertId(left: CertID, right: CertID): boolean {
  return Buffer.from(left.serialNumber).equals(Buffer.from(right.serialNumber))
    && Buffer.from(left.issuerNameHash.buffer).equals(Buffer.from(right.issuerNameHash.buffer))
    && Buffer.from(left.issuerKeyHash.buffer).equals(Buffer.from(right.issuerKeyHash.buffer));
}

function signatureDigest(oid: string): string {
  const digest = ({
    "1.2.840.113549.1.1.5": "sha1", "1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512",
    "1.2.840.10045.4.1": "sha1", "1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512",
  } as Record<string, string>)[oid];
  if (!digest) throw new Error(`Unsupported OCSP signature algorithm ${oid}.`);
  return digest;
}

function urls(certificate: CertificateInfo, oid: string, pattern: RegExp): string[] {
  const value = certificate.extensions.find(extension => extension.oid === oid)?.value ?? "";
  const found: string[] = [];
  for (const part of value.split(/[\n;]/)) {
    const match = part.match(pattern);
    if (match) found.push(match[1].replace(/[)>.,]+$/, ""));
  }
  return found;
}

function download(urlText: string, headers: Record<string, string>, body?: Buffer, redirects = 0): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const url = new URL(urlText);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return reject(new Error("Revocation URL must be HTTP(S) without credentials."));
    const transport = url.protocol === "https:" ? https : http;
    const request = transport.request(url, { method: body ? "POST" : "GET", headers: { ...headers, ...(body ? { "Content-Length": String(body.length) } : {}) } }, response => {
      if (response.statusCode && response.statusCode >= 300 && response.statusCode < 400 && response.headers.location && redirects < 3) {
        response.resume();
        void download(new URL(response.headers.location, url).toString(), headers, body, redirects + 1).then(resolve, reject);
        return;
      }
      if (response.statusCode !== 200) {
        response.resume();
        const message = `Revocation endpoint returned HTTP ${response.statusCode}.`;
        reject(response.statusCode && response.statusCode >= 400 && response.statusCode < 500 ? new RequestRejected(message) : new Error(message));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (chunk: Buffer) => { size += chunk.length; if (size > MAX_RESPONSE_BYTES) request.destroy(new Error("Revocation response exceeds 10 MiB.")); else chunks.push(chunk); });
      response.on("end", () => resolve(Buffer.concat(chunks)));
    });
    request.setTimeout(TIMEOUT_MS, () => request.destroy(new Error("Revocation request timed out after 7 seconds.")));
    request.on("error", reject);
    if (body) request.write(body);
    request.end();
  });
}

function sameName(left: CertificateInfo["issuer"], right: CertificateInfo["subject"]): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function result(status: RevocationStatus, method: RevocationResult["method"], detail: string, source?: string): RevocationResult {
  return { status, method, detail, checkedAt: new Date().toISOString(), source };
}
