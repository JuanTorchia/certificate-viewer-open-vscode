import "reflect-metadata";
import * as assert from "assert";
import * as crypto from "crypto";
import * as http from "http";
import type { AddressInfo } from "net";
import * as forge from "node-forge";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { AlgorithmIdentifier } from "@peculiar/asn1-x509";
import { BasicOCSPResponse, CertID, CertStatus, KeyHash, OCSPRequest, OCSPResponse, OCSPResponseStatus, ResponderID, ResponseBytes, ResponseData, SingleResponse, id_pkix_ocsp_basic } from "@peculiar/asn1-ocsp";
import { X509CrlGenerator } from "@peculiar/x509";
import type { CertificateInfo } from "../../models/certificate";
import { parseCertificateFile } from "../../parsers/certParser";
import { largeCrl, largeCrlSerial } from "../crlFixtures";
import { RevocationResult, checkChainRevocation } from "../../revocation/revocationChecker";

suite("revocation checker", function () {
  this.timeout(20_000);

  test("prefers authenticated OCSP and falls back to a signed CRL", async () => {
    const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    const issuer = certificate("Revocation Root", keys, keys, "01", true);
    const leaf = certificate("leaf.example", forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }), keys, "07", false);
    const issuerInfo = parseCertificateFile(forge.pki.certificateToPem(issuer))[0];
    const leafInfo = parseCertificateFile(forge.pki.certificateToPem(leaf))[0];
    const issuerPrivatePem = forge.pki.privateKeyToPem(keys.privateKey);
    const issuerPrivate = crypto.createPrivateKey(issuerPrivatePem);
    const pkcs8 = issuerPrivate.export({ type: "pkcs8", format: "der" });
    const webcrypto = crypto.webcrypto;
    const signingKey = await webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const crl = await X509CrlGenerator.create({
      issuer: "CN=Revocation Root",
      thisUpdate: new Date(Date.now() - 60_000),
      nextUpdate: new Date(Date.now() + 600_000),
      signingAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      signingKey,
      entries: [{ serialNumber: "07", revocationDate: new Date(Date.now() - 30_000), reason: 1 }],
    }, webcrypto as never);

    const server = http.createServer((request, response) => {
      if (request.url === "/crl") {
        const body = Buffer.from(crl.rawData);
        response.writeHead(200, { "Content-Type": "application/pkix-crl" }); response.end(body); return;
      }
      const chunks: Buffer[] = [];
      request.on("data", chunk => chunks.push(Buffer.from(chunk)));
      request.on("end", () => {
        const parsed = AsnParser.parse(Buffer.concat(chunks), OCSPRequest);
        const certID = parsed.tbsRequest.requestList[0].reqCert;
        assert.strictEqual(certID.hashAlgorithm.algorithm, "1.3.14.3.2.26");
        assert.strictEqual(Buffer.from(certID.issuerKeyHash.buffer).toString("hex"), forge.pki.getPublicKeyFingerprint(keys.publicKey, { type: "RSAPublicKey", encoding: "hex" }));
        const encoded = ocspGood(certID, issuerPrivate);
        response.writeHead(200, { "Content-Type": "application/ocsp-response" }); response.end(encoded);
      });
    });
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const base = `http://127.0.0.1:${address.port}`;
    try {
      leafInfo.extensions.push({ oid: "1.3.6.1.5.5.7.1.1", name: "Authority Information Access", critical: false, value: `OCSP:URI:${base}/ocsp` });
      leafInfo.extensions.push({ oid: "2.5.29.31", name: "CRL Distribution Points", critical: false, value: `URI:${base}/crl` });
      const ocsp = (await checkChainRevocation([leafInfo, issuerInfo]))[0];
      assert.strictEqual(ocsp.status, "good"); assert.strictEqual(ocsp.method, "OCSP");

      leafInfo.extensions.splice(leafInfo.extensions.findIndex(item => item.oid === "1.3.6.1.5.5.7.1.1"), 1);
      const replacement = leafInfo.fingerprints.sha256.endsWith("0") ? "1" : "0";
      const revoked = (await checkChainRevocation([{ ...leafInfo, fingerprints: { ...leafInfo.fingerprints, sha256: leafInfo.fingerprints.sha256.replace(/.$/, replacement) } }, issuerInfo]))[0];
      assert.strictEqual(revoked.status, "revoked"); assert.strictEqual(revoked.method, "CRL");
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
  });

  const ocspDown = (response: http.ServerResponse): void => { response.writeHead(503); response.end(); };
  const ocspHangs = (): void => undefined;
  for (const [scenario, ocsp] of [["is down", ocspDown], ["times out", ocspHangs]] as const) {
    test(`falls back to the CRL when the OCSP responder ${scenario}`, async function () {
      this.timeout(30_000);
      const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
      const issuerInfo = parseCertificateFile(forge.pki.certificateToPem(certificate("Revocation Root", keys, keys, "01", true)))[0];
      const serial = scenario === "is down" ? "09" : "0A";
      const leafInfo = parseCertificateFile(forge.pki.certificateToPem(certificate("leaf.example", forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }), keys, serial, false)))[0];
      const crl = await signedCrl(keys, serial);
      const server = http.createServer((request, response) => {
        if (request.url === "/crl") { response.writeHead(200, { "Content-Type": "application/pkix-crl" }); response.end(crl); return; }
        ocsp(response);
      });
      await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
      const address = server.address();
      assert.ok(address && typeof address !== "string");
      const base = `http://127.0.0.1:${address.port}`;
      try {
        leafInfo.extensions.push({ oid: "1.3.6.1.5.5.7.1.1", name: "Authority Information Access", critical: false, value: `OCSP:URI:${base}/ocsp` });
        leafInfo.extensions.push({ oid: "2.5.29.31", name: "CRL Distribution Points", critical: false, value: `URI:${base}/crl` });
        const checked = (await checkChainRevocation([leafInfo, issuerInfo]))[0];
        assert.strictEqual(checked.status, "revoked");
        assert.strictEqual(checked.method, "CRL");
        assert.strictEqual(checked.source, `${base}/crl`);
        assert.match(checked.detail, scenario === "is down" ? /^OCSP unavailable \(Revocation endpoint returned HTTP 503\.\); CRL fallback: Revoked on / : /^OCSP unavailable \(Revocation request timed out after 7 seconds\.\); CRL fallback: Revoked on /);
      } finally {
        server.closeAllConnections();
        await new Promise<void>(resolve => server.close(() => resolve()));
      }
    });
  }

  const SHA1 = "1.3.14.3.2.26";
  const SHA256 = "2.16.840.1.101.3.4.2.1";
  const unauthorized = (): Reply => ({ status: 200, body: Buffer.from(AsnSerializer.serialize(new OCSPResponse({ responseStatus: OCSPResponseStatus.unauthorized }))) });
  for (const [scenario, reject] of [
    ["an OCSP error", unauthorized],
    ["HTTP 400", (): Reply => ({ status: 400 })],
    ["a response for another CertID", (key: crypto.KeyObject, id: CertID): Reply => ({ status: 200, body: ocspGood(new CertID({ ...id, serialNumber: Uint8Array.from([0x55]).buffer }), key) })],
  ] as const) {
    test(`asks again with a SHA-256 CertID when SHA-1 gets ${scenario}`, async () => {
      const ca = authority();
      const hashes: string[] = [];
      const checked = await checkWith(ca, leafOf(ca, "21"), { ocsp: id => {
        hashes.push(id.hashAlgorithm.algorithm);
        return id.hashAlgorithm.algorithm === SHA1 ? reject(ca.privateKey, id) : { status: 200, body: ocspGood(id, ca.privateKey) };
      } });
      assert.deepStrictEqual(hashes, [SHA1, SHA256]);
      assert.strictEqual(checked.status, "good", checked.detail);
      assert.strictEqual(checked.method, "OCSP");
    });
  }

  test("a rejected or badly signed OCSP answer is never good", async () => {
    const ca = authority();
    const other = authority();
    const rejected = await checkWith(ca, leafOf(ca, "22"), { ocsp: unauthorized });
    assert.strictEqual(rejected.status, "unknown");
    assert.match(rejected.detail, /status 6/);

    let requests = 0;
    const forged = await checkWith(ca, leafOf(ca, "23"), { ocsp: id => { requests++; return { status: 200, body: ocspGood(id, other.privateKey) }; } });
    assert.strictEqual(forged.status, "unknown");
    assert.match(forged.detail, /signature is invalid/);
    assert.strictEqual(requests, 1);
  });

  for (const entries of [5_000, 50_000]) {
    test(`finds a revoked certificate in a signed CRL of ${entries} entries`, async () => {
      const ca = authority();
      const crl = signedLargeCrl(entries, ca);
      for (const index of [0, entries - 1]) {
        const revoked = await checkWith(ca, leafOf(ca, largeCrlSerial(index)), { crl });
        assert.strictEqual(revoked.status, "revoked", revoked.detail);
        assert.match(revoked.detail, /^Revoked on 2026-12-01T00:00:00\.000Z/);
      }
      const good = await checkWith(ca, leafOf(ca, largeCrlSerial(entries)), { crl });
      assert.strictEqual(good.status, "good", good.detail);
    });
  }

  test("a large CRL that is altered, truncated, malformed, stale or signed by another CA is never good", async () => {
    const ca = authority();
    const crl = signedLargeCrl(5_000, ca);
    const altered = Buffer.from(crl);
    altered[altered.indexOf(Buffer.from(largeCrlSerial(4_000), "hex")) + 15] ^= 0xff;
    const malformed = largeCrl(5_000, { ...validity(), sign: tbs => {
      tbs[tbs.indexOf(Buffer.from(largeCrlSerial(4_000), "hex")) - 2] = 0x04;
      return crypto.sign("sha256", tbs, ca.privateKey);
    } });
    const stale = largeCrl(5_000, { thisUpdate: new Date(Date.now() - 120_000), nextUpdate: new Date(Date.now() - 60_000), sign: tbs => crypto.sign("sha256", tbs, ca.privateKey) });
    // Results are cached per certificate, so each case needs its own.
    let serial = 9_000;
    for (const [name, body, detail] of [
      ["altered", altered, /signature does not validate/],
      ["truncated", crl.subarray(0, crl.length - 1_000), /truncated/],
      ["malformed", malformed, /malformed/],
      ["stale", stale, /stale/],
      ["another CA", signedLargeCrl(5_000, authority()), /signature does not validate/],
      ["not a CRL", Buffer.from("<html></html>"), /neither DER nor PEM/],
      ["over the download limit", Buffer.alloc(10 * 1024 * 1024 + 1, 0x30), /exceeds 10 MiB/],
    ] as const) {
      const checked = await checkWith(ca, leafOf(ca, largeCrlSerial(serial++)), { crl: body });
      assert.strictEqual(checked.status, "unknown", name);
      assert.match(checked.detail, detail, name);
    }
  });

  test("reads PEM CRLs and CRLs without entries", async () => {
    const ca = authority();
    const pem = `-----BEGIN X509 CRL-----\n${signedLargeCrl(3, ca).toString("base64").replace(/(.{64})/g, "$1\n")}\n-----END X509 CRL-----\n`;
    assert.strictEqual((await checkWith(ca, leafOf(ca, largeCrlSerial(1)), { crl: Buffer.from(pem) })).status, "revoked");
    const empty = await signedCrl(ca.keys);
    assert.strictEqual((await checkWith(ca, leafOf(ca, "24"), { crl: empty })).status, "good");
  });

  test("verifies a CRL whose hash differs from the one that signed the issuer certificate", async () => {
    const ca = authority(forge.md.sha384.create());
    const checked = await checkWith(ca, leafOf(ca, "25"), { crl: await signedCrl(ca.keys, "25") });
    assert.strictEqual(checked.status, "revoked", checked.detail);
  });

  test("explains that short-lived certificates are exempt from publishing revocation", async () => {
    const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    const issuerInfo = parseCertificateFile(forge.pki.certificateToPem(certificate("Revocation Root", keys, keys, "01", true)))[0];
    const leaf = certificate("short.example", forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }), keys, "0B", false, 6);
    const checked = (await checkChainRevocation([parseCertificateFile(forge.pki.certificateToPem(leaf))[0], issuerInfo]))[0];
    assert.strictEqual(checked.status, "unknown");
    assert.strictEqual(checked.method, "none");
    assert.match(checked.detail, /Short-lived certificate: the CA\/Browser Forum Baseline Requirements exempt it from OCSP and CRL publication/);

    const longer = certificate("long.example", forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }), keys, "0C", false, 8);
    assert.match((await checkChainRevocation([parseCertificateFile(forge.pki.certificateToPem(longer))[0], issuerInfo]))[0].detail, /^Certificate has neither/);
  });
});

interface Reply { status: number; body?: Buffer }
interface Authority { keys: forge.pki.rsa.KeyPair; privateKey: crypto.KeyObject; info: CertificateInfo }

function authority(digest?: forge.md.MessageDigest): Authority {
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  return {
    keys,
    privateKey: crypto.createPrivateKey(forge.pki.privateKeyToPem(keys.privateKey)),
    info: parseCertificateFile(forge.pki.certificateToPem(certificate("Revocation Root", keys, keys, "01", true, undefined, digest)))[0],
  };
}

function leafOf(ca: Authority, serial: string): CertificateInfo {
  return parseCertificateFile(forge.pki.certificateToPem(certificate("leaf.example", ca.keys, ca.keys, serial, false)))[0];
}

const validity = (): { thisUpdate: Date; nextUpdate: Date } => ({ thisUpdate: new Date(Date.now() - 60_000), nextUpdate: new Date(Date.now() + 600_000) });

function signedLargeCrl(entries: number, ca: Authority): Buffer {
  return largeCrl(entries, { ...validity(), sign: tbs => crypto.sign("sha256", tbs, ca.privateKey) });
}

/** Checks `leaf` against a local server that offers only the given sources. */
async function checkWith(ca: Authority, leaf: CertificateInfo, sources: { ocsp?: (id: CertID) => Reply; crl?: Buffer }): Promise<RevocationResult> {
  const server = http.createServer((request, response) => {
    if (request.url === "/crl") { response.writeHead(200); response.end(sources.crl); return; }
    const chunks: Buffer[] = [];
    request.on("data", chunk => chunks.push(Buffer.from(chunk)));
    request.on("end", () => {
      const reply = sources.ocsp!(AsnParser.parse(Buffer.concat(chunks), OCSPRequest).tbsRequest.requestList[0].reqCert);
      response.writeHead(reply.status); response.end(reply.body);
    });
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  try {
    if (sources.ocsp) leaf.extensions.push({ oid: "1.3.6.1.5.5.7.1.1", name: "Authority Information Access", critical: false, value: `OCSP:URI:http://127.0.0.1:${port}/ocsp` });
    if (sources.crl) leaf.extensions.push({ oid: "2.5.29.31", name: "CRL Distribution Points", critical: false, value: `URI:http://127.0.0.1:${port}/crl` });
    return (await checkChainRevocation([leaf, ca.info]))[0];
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
}

function ocspGood(certID: CertID, signer: crypto.KeyObject): Buffer {
  const responseData = new ResponseData({
    responderID: new ResponderID({ byKey: new KeyHash(new Uint8Array(20)) }),
    producedAt: new Date(),
    responses: [new SingleResponse({ certID, certStatus: new CertStatus({ good: null }), ...validity() })],
  });
  const tbs = Buffer.from(AsnSerializer.serialize(responseData));
  const basic = new BasicOCSPResponse({
    tbsResponseData: responseData,
    tbsResponseDataRaw: Uint8Array.from(tbs).buffer,
    signatureAlgorithm: new AlgorithmIdentifier({ algorithm: "1.2.840.113549.1.1.11", parameters: null }),
    signature: Uint8Array.from(crypto.sign("sha256", tbs, signer)).buffer,
  });
  return Buffer.from(AsnSerializer.serialize(new OCSPResponse({
    responseStatus: OCSPResponseStatus.successful,
    responseBytes: new ResponseBytes({ responseType: id_pkix_ocsp_basic, response: new OctetString(AsnSerializer.serialize(basic)) }),
  })));
}

async function signedCrl(keys: forge.pki.rsa.KeyPair, revokedSerial?: string): Promise<Buffer> {
  const pkcs8 = crypto.createPrivateKey(forge.pki.privateKeyToPem(keys.privateKey)).export({ type: "pkcs8", format: "der" });
  const signingKey = await crypto.webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const crl = await X509CrlGenerator.create({
    issuer: "CN=Revocation Root",
    thisUpdate: new Date(Date.now() - 60_000),
    nextUpdate: new Date(Date.now() + 600_000),
    signingAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signingKey,
    entries: revokedSerial ? [{ serialNumber: revokedSerial, revocationDate: new Date(Date.now() - 30_000), reason: 1 }] : [],
  }, crypto.webcrypto as never);
  return Buffer.from(crl.rawData);
}

function certificate(cn: string, subjectKeys: forge.pki.rsa.KeyPair, issuerKeys: forge.pki.rsa.KeyPair, serial: string, ca: boolean, lifetimeDays?: number, digest: forge.md.MessageDigest = forge.md.sha256.create()): forge.pki.Certificate {
  const cert = forge.pki.createCertificate();
  cert.publicKey = subjectKeys.publicKey; cert.serialNumber = serial;
  cert.validity.notBefore = new Date(Date.now() - 86_400_000);
  cert.validity.notAfter = new Date(cert.validity.notBefore.getTime() + (lifetimeDays ?? 31) * 86_400_000);
  cert.setSubject([{ name: "commonName", value: cn }]); cert.setIssuer([{ name: "commonName", value: "Revocation Root" }]);
  cert.setExtensions([{ name: "basicConstraints", cA: ca, critical: true }]);
  cert.sign(issuerKeys.privateKey, digest);
  return cert;
}
