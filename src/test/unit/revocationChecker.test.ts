import "reflect-metadata";
import * as assert from "assert";
import * as crypto from "crypto";
import * as http from "http";
import * as forge from "node-forge";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import { AlgorithmIdentifier } from "@peculiar/asn1-x509";
import { BasicOCSPResponse, CertStatus, KeyHash, OCSPRequest, OCSPResponse, OCSPResponseStatus, ResponderID, ResponseBytes, ResponseData, SingleResponse, id_pkix_ocsp_basic } from "@peculiar/asn1-ocsp";
import { X509CrlGenerator } from "@peculiar/x509";
import { parseCertificateFile } from "../../parsers/certParser";
import { checkChainRevocation } from "../../revocation/revocationChecker";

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
        assert.strictEqual(certID.hashAlgorithm.algorithm, "2.16.840.1.101.3.4.2.1");
        const responseData = new ResponseData({
          responderID: new ResponderID({ byKey: new KeyHash(new Uint8Array(20)) }),
          producedAt: new Date(),
          responses: [new SingleResponse({ certID, certStatus: new CertStatus({ good: null }), thisUpdate: new Date(Date.now() - 60_000), nextUpdate: new Date(Date.now() + 600_000) })],
        });
        const tbs = Buffer.from(AsnSerializer.serialize(responseData));
        const basic = new BasicOCSPResponse({
          tbsResponseData: responseData,
          tbsResponseDataRaw: Uint8Array.from(tbs).buffer,
          signatureAlgorithm: new AlgorithmIdentifier({ algorithm: "1.2.840.113549.1.1.11", parameters: null }),
          signature: Uint8Array.from(crypto.sign("sha256", tbs, issuerPrivate)).buffer,
        });
        const encoded = AsnSerializer.serialize(new OCSPResponse({
          responseStatus: OCSPResponseStatus.successful,
          responseBytes: new ResponseBytes({ responseType: id_pkix_ocsp_basic, response: new OctetString(AsnSerializer.serialize(basic)) }),
        }));
        response.writeHead(200, { "Content-Type": "application/ocsp-response" }); response.end(Buffer.from(encoded));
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

async function signedCrl(keys: forge.pki.rsa.KeyPair, revokedSerial: string): Promise<Buffer> {
  const pkcs8 = crypto.createPrivateKey(forge.pki.privateKeyToPem(keys.privateKey)).export({ type: "pkcs8", format: "der" });
  const signingKey = await crypto.webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const crl = await X509CrlGenerator.create({
    issuer: "CN=Revocation Root",
    thisUpdate: new Date(Date.now() - 60_000),
    nextUpdate: new Date(Date.now() + 600_000),
    signingAlgorithm: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    signingKey,
    entries: [{ serialNumber: revokedSerial, revocationDate: new Date(Date.now() - 30_000), reason: 1 }],
  }, crypto.webcrypto as never);
  return Buffer.from(crl.rawData);
}

function certificate(cn: string, subjectKeys: forge.pki.rsa.KeyPair, issuerKeys: forge.pki.rsa.KeyPair, serial: string, ca: boolean, lifetimeDays?: number): forge.pki.Certificate {
  const cert = forge.pki.createCertificate();
  cert.publicKey = subjectKeys.publicKey; cert.serialNumber = serial;
  cert.validity.notBefore = new Date(Date.now() - 86_400_000);
  cert.validity.notAfter = new Date(cert.validity.notBefore.getTime() + (lifetimeDays ?? 31) * 86_400_000);
  cert.setSubject([{ name: "commonName", value: cn }]); cert.setIssuer([{ name: "commonName", value: "Revocation Root" }]);
  cert.setExtensions([{ name: "basicConstraints", cA: ca, critical: true }]);
  cert.sign(issuerKeys.privateKey, forge.md.sha256.create());
  return cert;
}
