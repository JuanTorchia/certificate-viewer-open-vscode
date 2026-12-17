import * as crypto from "crypto";
import * as forge from "node-forge";

/**
 * Certificate chain plus private keys generated at test time, so no private key is committed.
 * Keys come from Node's crypto; certificates are real X.509 signed with node-forge.
 */
export interface KeyFixtures {
  root: string;
  intermediate: string;
  leaf: string;
  leafKey: string;
  intermediateKey: string;
  otherKey: string;
  encryptedLeafKey: string;
}

let cached: KeyFixtures | undefined;

export function keyFixtures(): KeyFixtures {
  if (cached) return cached;
  const rootKey = rsaKey();
  const intermediateKey = rsaKey();
  const leafKey = rsaKey();
  const root = certificate("CertView Key Test Root CA", "CertView Key Test Root CA", rootKey, rootKey, true, "01");
  const intermediate = certificate("CertView Key Test Intermediate CA", "CertView Key Test Root CA", intermediateKey, rootKey, true, "02");
  const leaf = certificate("keys.example.test", "CertView Key Test Intermediate CA", leafKey, intermediateKey, false, "03");
  cached = {
    root,
    intermediate,
    leaf,
    leafKey: leafKey.export({ type: "pkcs8", format: "pem" }).toString(),
    intermediateKey: intermediateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    otherKey: rsaKey().export({ type: "pkcs8", format: "pem" }).toString(),
    encryptedLeafKey: leafKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "certview-test" }).toString(),
  };
  return cached;
}

/** Self-signed server certificate for one DNS name, usable as its own trust anchor. */
export function selfSignedServer(dnsName: string): { cert: string; key: string } {
  const key = rsaKey();
  return {
    cert: certificate(dnsName, dnsName, key, key, false, "04"),
    key: key.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function rsaKey(): crypto.KeyObject {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
}

function certificate(subjectCn: string, issuerCn: string, subjectKey: crypto.KeyObject, signingKey: crypto.KeyObject, ca: boolean, serial: string): string {
  const cert = forge.pki.createCertificate();
  cert.publicKey = forge.pki.publicKeyFromPem(crypto.createPublicKey(subjectKey).export({ type: "spki", format: "pem" }).toString());
  cert.serialNumber = serial;
  cert.validity.notBefore = new Date(Date.now() - 24 * 60 * 60 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
  cert.setSubject([{ name: "commonName", value: subjectCn }]);
  cert.setIssuer([{ name: "commonName", value: issuerCn }]);
  cert.setExtensions([
    { name: "basicConstraints", cA: ca, critical: true },
    ca
      ? { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true }
      : { name: "keyUsage", digitalSignature: true, keyEncipherment: true, critical: true },
    ...(ca ? [] : [{ name: "subjectAltName", altNames: [{ type: 2, value: subjectCn }] }]),
  ]);
  const signer = forge.pki.privateKeyFromPem(signingKey.export({ type: "pkcs1", format: "pem" }).toString()) as forge.pki.rsa.PrivateKey;
  cert.sign(signer, forge.md.sha256.create());
  return forge.pki.certificateToPem(cert).replace(/\r\n/g, "\n");
}
