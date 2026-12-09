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
});

function certificate(cn: string, subjectKeys: forge.pki.rsa.KeyPair, issuerKeys: forge.pki.rsa.KeyPair, serial: string, ca: boolean): forge.pki.Certificate {
  const cert = forge.pki.createCertificate();
  cert.publicKey = subjectKeys.publicKey; cert.serialNumber = serial;
  cert.validity.notBefore = new Date(Date.now() - 86_400_000); cert.validity.notAfter = new Date(Date.now() + 30 * 86_400_000);
  cert.setSubject([{ name: "commonName", value: cn }]); cert.setIssuer([{ name: "commonName", value: "Revocation Root" }]);
  cert.setExtensions([{ name: "basicConstraints", cA: ca, critical: true }]);
  cert.sign(issuerKeys.privateKey, forge.md.sha256.create());
  return cert;
}
