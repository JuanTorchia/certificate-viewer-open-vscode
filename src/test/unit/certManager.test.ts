import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { certManagerHover, parseCertManagerResources, parseManifestResources, validateCertManagerResources } from "../../parsers/certManager";

suite("cert-manager", (): void => {
  test("bundles the versioned official CRD catalog", (): void => {
    const schema = JSON.parse(fs.readFileSync(path.join(__dirname, "../../../catalog/cert-manager/v1.21.3/schema.json"), "utf8")) as {
      allOf: Array<{ then?: { properties?: { spec?: { properties?: Record<string, unknown> } } } }>;
      "x-certview-catalog": { certManagerVersion: string; sha256: Record<string, string> };
    };
    assert.strictEqual(schema["x-certview-catalog"].certManagerVersion, "v1.21.3");
    assert.strictEqual(Object.keys(schema["x-certview-catalog"].sha256).length, 4);
    assert.strictEqual(schema.allOf.length, 4);
    assert.ok(schema.allOf[0].then?.properties?.spec?.properties?.secretName);
  });

  test("official cert-manager tutorial examples produce no findings", (): void => {
    for (const fixture of ["official-examples.yaml", "upstream-resources.yaml"]) {
      const text = fs.readFileSync(path.join(__dirname, `../fixtures/cert-manager/${fixture}`), "utf8");
      const resources = parseManifestResources(text);
      assert.deepStrictEqual(validateCertManagerResources(text, { resources, complete: true }), [], fixture);
    }
  });

  test("validates issuer references, ingress hosts, renewal, keys and rotation", (): void => {
    const text = `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api
  namespace: apps
spec:
  secretName: api-tls
  duration: 30m
  renewBefore: 30m
  dnsNames: [other.example.com]
  issuerRef:
    name: missing
  privateKey:
    algorithm: RSA
    size: 1024
    rotationPolicy: Never
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: apps
spec:
  tls:
    - secretName: api-tls
      hosts: [api.example.com]
`;
    const findings = validateCertManagerResources(text, { resources: parseManifestResources(text), complete: true });
    assert.deepStrictEqual(new Set(findings.map(finding => finding.code)), new Set([
      "duration-too-short",
      "renew-before-duration",
      "weak-rsa-key",
      "rotation-policy-never",
      "issuer-not-found",
      "secret-host-mismatch",
    ]));
  });

  test("validates ACME credential refs and CA Secrets conservatively", (): void => {
    const text = `apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: broken-acme }
spec:
  acme:
    solvers:
      - http01:
          ingress: {}
      - dns01:
          cloudflare:
            email: user@example.com
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: local-ca, namespace: pki }
spec:
  ca:
    secretName: root-ca
`;
    const findings = validateCertManagerResources(text, { resources: parseManifestResources(text), complete: true });
    assert.deepStrictEqual(new Set(findings.map(finding => finding.code)), new Set(["http01-ingress-class", "dns01-secret-ref", "ca-secret-not-found"]));
  });

  test("CertificateRequest is read-only and hover describes requested output", (): void => {
    const text = `apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata:
  name: api
spec:
  duration: 24h
  dnsNames: [api.example.com]
  issuerRef: { name: internal }
`;
    const resource = parseCertManagerResources(text)[0];
    const hover = certManagerHover(resource);
    assert.strictEqual(hover.split("\n\n")[1], "Will request a certificate for: `api.example.com`");
    assert.ok(hover.includes("Read-only request preview"));
    assert.deepStrictEqual(validateCertManagerResources(text, { resources: [resource], complete: true }), []);
  });

  test("Helm values are recognized without missing-reference false positives", (): void => {
    const text = `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: {{ .Values.name }}
spec:
  secretName: {{ .Values.secretName }}
  dnsNames:
    - {{ .Values.host }}
  issuerRef:
    name: {{ .Values.issuer }}
`;
    const resources = parseCertManagerResources(text);
    assert.strictEqual(resources.length, 1);
    assert.ok(certManagerHover(resources[0]).includes("<Helm value>"));
    assert.deepStrictEqual(validateCertManagerResources(text, { resources, complete: true }), []);
  });

  test("valid Certificate, Issuer, Secret and Gateway workspace has no findings", (): void => {
    const text = `apiVersion: v1
kind: Secret
metadata: { name: root-ca, namespace: pki }
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: local-ca, namespace: pki }
spec:
  ca: { secretName: root-ca }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: site, namespace: pki }
spec:
  secretName: site-tls
  dnsNames: [site.example.com]
  issuerRef: { name: local-ca }
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: site, namespace: pki }
spec:
  listeners:
    - hostname: site.example.com
      tls:
        certificateRefs:
          - name: site-tls
`;
    const resources = parseManifestResources(text);
    assert.deepStrictEqual(validateCertManagerResources(text, { resources, complete: true }), []);
  });
});
