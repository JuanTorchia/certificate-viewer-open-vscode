import "reflect-metadata";
import * as crypto from "crypto";
import * as http from "http";
import * as https from "https";
import * as forge from "node-forge";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { BasicOCSPResponse, CertID, OCSPRequest, OCSPResponse, OCSPResponseStatus, Request, TBSRequest, id_pkix_ocsp_basic } from "@peculiar/asn1-ocsp";
import { AlgorithmIdentifier } from "@peculiar/asn1-x509";
import { X509Certificate as PeculiarCertificate, X509Crl } from "@peculiar/x509";
import { CertificateInfo } from "../models/certificate";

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
  let checked: RevocationResult;
  const ocspUrl = urls(certificate, "1.3.6.1.5.5.7.1.1", /OCSP[^\n,]*?(https?:\/\/[^\s,]+)/i)[0];
  const crlUrl = urls(certificate, "2.5.29.31", /(https?:\/\/[^\s,]+)/i)[0];
  try {
    checked = ocspUrl ? await checkOcsp(certificate, issuer, ocspUrl)
      : crlUrl ? await checkCrl(certificate, issuer, crlUrl)
        : result("unknown", "none", "Certificate has neither an OCSP AIA URL nor an HTTP(S) CRL distribution point.");
  } catch (error) {
    checked = result("unknown", ocspUrl ? "OCSP" : crlUrl ? "CRL" : "none", error instanceof Error ? error.message : String(error), ocspUrl ?? crlUrl);
  }
  cache.set(key, { expires: Date.now() + (checked.status === "unknown" ? 2 * 60 * 1000 : CACHE_MS), result: checked });
  while (cache.size > 256) cache.delete(cache.keys().next().value as string);
  return checked;
}

async function checkCrl(certificate: CertificateInfo, issuer: CertificateInfo, url: string): Promise<RevocationResult> {
  const body = await download(url, { Accept: "application/pkix-crl, application/x-pkcs7-crl" });
  const crl = new X509Crl(body);
  const issuerCertificate = new PeculiarCertificate(issuer.pem);
  if (!await crl.verify({ publicKey: issuerCertificate }, webcrypto)) throw new Error("CRL signature does not validate with the issuer certificate.");
  if (crl.thisUpdate.getTime() > Date.now() + 5 * 60 * 1000) throw new Error("CRL thisUpdate is in the future.");
  if (crl.nextUpdate && crl.nextUpdate.getTime() < Date.now()) throw new Error(`CRL is stale (nextUpdate ${crl.nextUpdate.toISOString()}).`);
  const entry = crl.findRevoked(new PeculiarCertificate(certificate.pem));
  return entry
    ? result("revoked", "CRL", `Revoked on ${entry.revocationDate.toISOString()}${entry.reason === undefined ? "" : ` (reason ${entry.reason})`}.`, url)
    : result("good", "CRL", `Serial is not present in the issuer CRL${crl.nextUpdate ? `; next update ${crl.nextUpdate.toISOString()}` : ""}.`, url);
}

async function checkOcsp(certificate: CertificateInfo, issuer: CertificateInfo, url: string): Promise<RevocationResult> {
  const id = certificateId(certificate.pem, issuer.pem);
  const request = new OCSPRequest({ tbsRequest: new TBSRequest({ requestList: [new Request({ reqCert: id })] }) });
  const encoded = Buffer.from(AsnSerializer.serialize(request));
  const body = await download(url, { "Content-Type": "application/ocsp-request", Accept: "application/ocsp-response" }, encoded);
  const response = AsnParser.parse(body, OCSPResponse);
  if (response.responseStatus !== OCSPResponseStatus.successful || !response.responseBytes) {
    throw new Error(`OCSP responder returned status ${response.responseStatus}.`);
  }
  if (response.responseBytes.responseType !== id_pkix_ocsp_basic) throw new Error(`Unsupported OCSP response type ${response.responseBytes.responseType}.`);
  const basic = AsnParser.parse(response.responseBytes.response.buffer, BasicOCSPResponse);
  const single = basic.tbsResponseData.responses.find(item => sameCertId(item.certID, id));
  if (!single) throw new Error("OCSP response does not contain the requested certificate ID.");
  const now = Date.now();
  if (basic.tbsResponseData.producedAt.getTime() > now + 5 * 60 * 1000) throw new Error("OCSP producedAt is in the future.");
  if (single.thisUpdate.getTime() > now + 5 * 60 * 1000) throw new Error("OCSP thisUpdate is in the future.");
  if (single.nextUpdate && single.nextUpdate.getTime() < now) throw new Error("OCSP response is stale.");

  const issuerNode = new crypto.X509Certificate(issuer.pem);
  let signer = issuerNode;
  if (basic.certs?.length) {
    const candidate = new crypto.X509Certificate(Buffer.from(AsnSerializer.serialize(basic.certs[0])));
    const authorized = candidate.raw.equals(issuerNode.raw) || (candidate.verify(issuerNode.publicKey) && (candidate.keyUsage ?? []).includes("1.3.6.1.5.5.7.3.9"));
    if (!authorized) throw new Error("OCSP responder certificate is not authorized by the issuer.");
    if (Date.parse(candidate.validFrom) > now || Date.parse(candidate.validTo) < now) throw new Error("OCSP responder certificate is not currently valid.");
    signer = candidate;
  }
  const digest = signatureDigest(basic.signatureAlgorithm.algorithm);
  const tbs = basic.tbsResponseDataRaw ?? AsnSerializer.serialize(basic.tbsResponseData);
  if (!crypto.verify(digest, Buffer.from(tbs), signer.publicKey, Buffer.from(basic.signature))) throw new Error("OCSP response signature is invalid.");

  if (single.certStatus.revoked) {
    return result("revoked", "OCSP", `Revoked on ${single.certStatus.revoked.revocationTime.toISOString()}.`, url);
  }
  if (single.certStatus.good === null) return result("good", "OCSP", `Responder reports good${single.nextUpdate ? `; next update ${single.nextUpdate.toISOString()}` : ""}.`, url);
  return result("unknown", "OCSP", "Responder returned unknown status.", url);
}

function certificateId(certificatePem: string, issuerPem: string): CertID {
  const certificate = certificateParts(certificatePem);
  const issuer = certificateParts(issuerPem);
  // RFC 6960 CertificateID requires SHA-1 issuer hashes. They identify the issuer and do not authenticate the response.
  return new CertID({
    hashAlgorithm: new AlgorithmIdentifier({ algorithm: "1.3.14.3.2.26", parameters: null }),
    issuerNameHash: new OctetString(crypto.createHash("sha1").update(issuer.subject).digest()), // lgtm[js/weak-cryptographic-algorithm]
    issuerKeyHash: new OctetString(crypto.createHash("sha1").update(issuer.subjectPublicKey).digest()), // lgtm[js/weak-cryptographic-algorithm]
    serialNumber: Uint8Array.from(certificate.serial).buffer,
  });
}

function certificateParts(pem: string): { serial: Buffer; subject: Buffer; subjectPublicKey: Buffer } {
  const root = forge.asn1.fromDer(Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64").toString("binary"));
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
      if (response.statusCode !== 200) { response.resume(); reject(new Error(`Revocation endpoint returned HTTP ${response.statusCode}.`)); return; }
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
