import { parseAllDocuments } from "yaml";

export const CERT_MANAGER_API_VERSION = "cert-manager.io/v1";
const CERT_MANAGER_KINDS = new Set(["Certificate", "CertificateRequest", "Issuer", "ClusterIssuer"]);
const HELM_VALUE = "CVM";

export interface ManifestResource {
  apiVersion: string;
  kind: string;
  metadata: Record<string, unknown>;
  spec: Record<string, unknown>;
  start: number;
  end: number;
  text: string;
}

export interface CertManagerFinding {
  code: string;
  message: string;
  severity: "warning" | "info";
  start: number;
  end: number;
}

export interface CertManagerWorkspace {
  resources: ManifestResource[];
  complete: boolean;
}

export function parseManifestResources(text: string): ManifestResource[] {
  if (text.length > 5 * 1024 * 1024) return [];
  const sanitized = sanitizeHelm(text);
  return parseAllDocuments(sanitized, { prettyErrors: false, strict: false }).flatMap(document => {
    if (document.errors.length > 0 || !document.contents) return [];
    let value: unknown;
    try {
      value = document.toJS({ maxAliasCount: 50 });
    } catch {
      return [];
    }
    if (!isRecord(value)) return [];
    const apiVersion = string(value.apiVersion);
    const kind = string(value.kind);
    if (!apiVersion || !kind) return [];
    const range = document.contents.range;
    const start = range?.[0] ?? 0;
    const end = range?.[2] ?? range?.[1] ?? text.length;
    return [{
      apiVersion,
      kind,
      metadata: record(value.metadata),
      spec: record(value.spec),
      start,
      end,
      text: text.slice(start, end),
    }];
  });
}

export function parseCertManagerResources(text: string): ManifestResource[] {
  return parseManifestResources(text).filter(resource => resource.apiVersion === CERT_MANAGER_API_VERSION && CERT_MANAGER_KINDS.has(resource.kind));
}

export function validateCertManagerResources(text: string, workspace: CertManagerWorkspace): CertManagerFinding[] {
  return parseCertManagerResources(text).flatMap(resource => resource.kind === "Certificate"
    ? validateCertificate(resource, workspace)
    : resource.kind === "Issuer" || resource.kind === "ClusterIssuer"
      ? validateIssuer(resource, workspace)
      : []);
}

export function certManagerHover(resource: ManifestResource): string {
  const name = display(string(resource.metadata.name) ?? "unnamed");
  if (resource.kind === "Certificate" || resource.kind === "CertificateRequest") {
    const sans = strings(resource.spec.dnsNames).map(display);
    const commonName = string(resource.spec.commonName);
    const names = sans.length > 0 ? sans : commonName ? [display(commonName)] : ["(none)"];
    const duration = display(string(resource.spec.duration) ?? "2160h (90 days, cert-manager default)");
    const privateKey = record(resource.spec.privateKey);
    const algorithm = display(string(privateKey.algorithm) ?? "RSA");
    const size = number(privateKey.size) ?? (algorithm === "RSA" ? 2048 : undefined);
    const rotation = display(string(privateKey.rotationPolicy) ?? "Always (cert-manager default)");
    const issuer = record(resource.spec.issuerRef);
    const issuerName = display(string(issuer.name) ?? "(not set)");
    const requestNote = resource.kind === "CertificateRequest" ? "\n\n_Read-only request preview; CertView does not modify CertificateRequests._" : "";
    return `**${resource.kind} ${name}**\n\nWill request a certificate for: ${names.map(value => `\`${value}\``).join(", ")}\n\nValidity: \`${duration}\`\n\nKey: \`${algorithm}${size ? ` ${size}` : ""}\`, rotation \`${rotation}\`\n\nIssuer: \`${issuerName}\`${requestNote}`;
  }

  const type = issuerType(resource.spec);
  if (type === "ACME") {
    const acme = record(resource.spec.acme);
    return `**${resource.kind} ${name}**\n\nType: **ACME**\n\nServer: \`${display(string(acme.server) ?? "(not set)")}\`\n\nContact: \`${display(string(acme.email) ?? "(not set)")}\`\n\nSolvers: ${array(acme.solvers).length}`;
  }
  if (type === "CA") {
    return `**${resource.kind} ${name}**\n\nType: **CA**\n\nSigning Secret: \`${display(string(record(resource.spec.ca).secretName) ?? "(not set)")}\``;
  }
  return `**${resource.kind} ${name}**\n\nType: **${type}**${type === "SelfSigned" ? "\n\nCertificates are signed by their own private key." : "\n\nSchema help is available; semantic diagnostics for this issuer type are not enabled yet."}`;
}

function validateCertificate(resource: ManifestResource, workspace: CertManagerWorkspace): CertManagerFinding[] {
  const findings: CertManagerFinding[] = [];
  const dnsNames = strings(resource.spec.dnsNames);
  const commonName = string(resource.spec.commonName);
  const isCA = resource.spec.isCA === true;
  if (!isCA && dnsNames.length === 0 && !commonName && !hasDynamic(resource.text)) {
    findings.push(finding(resource, "empty-names", "Certificate has no dnsNames or commonName; the issued certificate will not identify a host.", "warning", "dnsNames"));
  }

  const repeated = [...new Set(dnsNames.filter((name, index) => !isDynamic(name) && dnsNames.indexOf(name) !== index))];
  if (repeated.length > 0) {
    findings.push(finding(resource, "duplicate-dns-names", `dnsNames repeats ${repeated.join(", ")}; cert-manager 1.22 and later reject duplicate names.`, "warning", "dnsNames"));
  }

  const duration = durationMs(string(resource.spec.duration) ?? "2160h");
  const renewBeforeText = string(resource.spec.renewBefore);
  const renewBefore = renewBeforeText ? durationMs(renewBeforeText) : undefined;
  if (duration !== undefined && duration < 60 * 60 * 1000) {
    findings.push(finding(resource, "duration-too-short", "Certificate duration is shorter than cert-manager's one-hour minimum.", "warning", "duration"));
  }
  if (renewBefore !== undefined && renewBefore < 5 * 60 * 1000) {
    findings.push(finding(resource, "renew-before-too-short", "renewBefore is shorter than cert-manager's five-minute minimum.", "warning", "renewBefore"));
  }
  if (duration !== undefined && renewBefore !== undefined && renewBefore >= duration) {
    findings.push(finding(resource, "renew-before-duration", "renewBefore must be shorter than duration.", "warning", "renewBefore"));
  }
  const explicitDuration = string(resource.spec.duration);
  if (explicitDuration && duration !== undefined && duration > 200 * 24 * 60 * 60 * 1000) {
    findings.push(finding(resource, "sc081-lifetime-limit", "Public TLS certificates issued since 15 March 2026 must not exceed 200 days under CA/B Forum SC-081.", "warning", "duration"));
  } else if (explicitDuration && duration !== undefined && duration > 47 * 24 * 60 * 60 * 1000) {
    findings.push(finding(resource, "sc081-automation", "SC-081 reduces the public TLS maximum to 100 days on 15 March 2027 and 47 days on 15 March 2029; ensure automated renewal and an appropriate renewBefore.", "info", "duration"));
  }

  const privateKey = record(resource.spec.privateKey);
  const algorithm = string(privateKey.algorithm) ?? "RSA";
  const size = number(privateKey.size);
  if (!isDynamic(algorithm) && !["RSA", "ECDSA", "Ed25519", "MLDSA"].includes(algorithm)) {
    findings.push(finding(resource, "unsupported-key-algorithm", `Private-key algorithm ${algorithm} is not supported by cert-manager.`, "warning", "algorithm"));
  } else if (algorithm === "RSA" && size !== undefined && size < 2048) {
    findings.push(finding(resource, "weak-rsa-key", `RSA private key size ${size} is weak; use at least 2048 bits.`, "warning", "size"));
  } else if (algorithm === "ECDSA" && size !== undefined && ![256, 384, 521].includes(size)) {
    findings.push(finding(resource, "unsupported-ecdsa-size", "ECDSA key size must be 256, 384, or 521 bits.", "warning", "size"));
  } else if (algorithm === "MLDSA" && size !== undefined && ![44, 65, 87].includes(size)) {
    findings.push(finding(resource, "unsupported-mldsa-size", "ML-DSA key size must be 44, 65, or 87 (the ML-DSA parameter set).", "warning", "size"));
  }
  if (string(privateKey.rotationPolicy) === "Never") {
    findings.push(finding(resource, "rotation-policy-never", "rotationPolicy: Never reuses the private key; Always is safer and is the current cert-manager default.", "info", "rotationPolicy"));
  }

  if (workspace.complete) {
    validateIssuerReference(resource, workspace.resources, findings);
    validateIngressNames(resource, workspace.resources, findings, dnsNames, commonName);
  }
  return findings;
}

function validateIssuer(resource: ManifestResource, workspace: CertManagerWorkspace): CertManagerFinding[] {
  const findings: CertManagerFinding[] = [];
  if (record(resource.spec.acme) !== EMPTY) validateAcme(resource, findings);
  const ca = record(resource.spec.ca);
  const secretName = string(ca.secretName);
  if (workspace.complete && secretName && !isDynamic(secretName)) {
    const namespace = namespaceOf(resource);
    const found = workspace.resources.some(item => namespaceOf(item) === namespace && (
      item.kind === "Secret" && string(item.metadata.name) === secretName
      // cert-manager itself creates the Secret of a CA bootstrapped with a Certificate.
      || item.apiVersion === CERT_MANAGER_API_VERSION && item.kind === "Certificate" && string(item.spec.secretName) === secretName));
    if (!found) findings.push(finding(resource, "ca-secret-not-found", `CA signing Secret ${secretName} was not found in namespace ${namespace}.`, "warning", "secretName"));
  }
  return findings;
}

function validateIssuerReference(resource: ManifestResource, resources: ManifestResource[], findings: CertManagerFinding[]): void {
  const ref = record(resource.spec.issuerRef);
  const name = string(ref.name);
  const kind = string(ref.kind) ?? "Issuer";
  const group = string(ref.group) ?? "cert-manager.io";
  if (!name || isDynamic(name) || group !== "cert-manager.io" || !["Issuer", "ClusterIssuer"].includes(kind)) return;
  const namespace = namespaceOf(resource);
  const found = resources.some(item => item.apiVersion === CERT_MANAGER_API_VERSION && item.kind === kind && string(item.metadata.name) === name
    && (kind === "ClusterIssuer" || namespaceOf(item) === namespace));
  if (!found) findings.push(finding(resource, "issuer-not-found", `${kind} ${name} was not found${kind === "Issuer" ? ` in namespace ${namespace}` : " in the workspace"}.`, "warning", "issuerRef"));
}

function validateIngressNames(resource: ManifestResource, resources: ManifestResource[], findings: CertManagerFinding[], dnsNames: string[], commonName?: string): void {
  const secretName = string(resource.spec.secretName);
  if (!secretName || isDynamic(secretName)) return;
  const namespace = namespaceOf(resource);
  const expected = new Set<string>();
  for (const item of resources) {
    if (namespaceOf(item) !== namespace) continue;
    if (item.kind === "Ingress") {
      for (const tls of array(item.spec.tls).map(record)) {
        if (string(tls.secretName) === secretName) strings(tls.hosts).forEach(host => expected.add(host));
      }
    }
    if (item.kind === "Gateway") {
      for (const listener of array(item.spec.listeners).map(record)) {
        const hostname = string(listener.hostname);
        const certificateRefs = array(record(listener.tls).certificateRefs).map(record);
        if (hostname && certificateRefs.some(ref => (string(ref.kind) ?? "Secret") === "Secret" && string(ref.name) === secretName)) expected.add(hostname);
      }
    }
  }
  if (expected.size === 0) return;
  const actual = [...dnsNames, ...(commonName ? [commonName] : [])];
  const missing = [...expected].filter(host => !actual.some(name => coversHost(name, host)) && !isDynamic(host));
  if (missing.length > 0) findings.push(finding(resource, "secret-host-mismatch", `Certificate does not cover ${missing.join(", ")}, used with Secret ${secretName} by an Ingress or Gateway.`, "warning", "dnsNames"));
}

function validateAcme(resource: ManifestResource, findings: CertManagerFinding[]): void {
  const acme = record(resource.spec.acme);
  for (const solver of array(acme.solvers).map(record)) {
    const http01 = record(solver.http01);
    const ingress = record(http01.ingress);
    if (http01 !== EMPTY && ingress !== EMPTY) {
      const selectors = [ingress.ingressClassName, ingress.class, ingress.name].filter(value => typeof value === "string" && value.length > 0);
      if (selectors.length === 0 && !hasDynamic(resource.text)) findings.push(finding(resource, "http01-ingress-class", "HTTP-01 ingress solver has no ingressClassName, class, or name; select the intended ingress controller.", "warning", "http01"));
      if (selectors.length > 1) findings.push(finding(resource, "http01-ingress-class-conflict", "HTTP-01 ingress solver should set only one of ingressClassName, class, or name.", "warning", "http01"));
    }
    const dns01 = record(solver.dns01);
    for (const provider of ["cloudflare", "akamai", "digitalocean"] as const) {
      const config = record(dns01[provider]);
      if (config !== EMPTY && !containsSecretRef(config) && !hasDynamic(resource.text)) {
        findings.push(finding(resource, "dns01-secret-ref", `${provider} DNS-01 solver has no Secret reference for provider credentials.`, "warning", provider));
      }
    }
  }
}

const EMPTY: Record<string, unknown> = Object.freeze({});

function sanitizeHelm(text: string): string {
  return text.split(/(\r?\n)/).map(line => {
    const trimmed = line.trim();
    if (trimmed.startsWith("{{") && trimmed.endsWith("}}")) {
      const indent = line.search(/\S/);
      return indent < 0 ? line : `${line.slice(0, indent)}#${" ".repeat(Math.max(0, line.length - indent - 1))}`;
    }
    return line.replace(/{{[\s\S]*?}}/g, match => HELM_VALUE.padEnd(match.length, " ").slice(0, match.length));
  }).join("");
}

function finding(resource: ManifestResource, code: string, message: string, severity: "warning" | "info", key: string): CertManagerFinding {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`(^|\\n)([ \\t-]*)${escaped}\\s*:`).exec(resource.text);
  const relative = match ? match.index + match[1].length + match[2].length : 0;
  return { code, message, severity, start: resource.start + relative, end: resource.start + relative + (match ? key.length : Math.min(resource.text.length, 1)) };
}

function issuerType(spec: Record<string, unknown>): string {
  if (record(spec.acme) !== EMPTY) return "ACME";
  if (record(spec.ca) !== EMPTY) return "CA";
  if (record(spec.selfSigned) !== EMPTY) return "SelfSigned";
  const type = Object.keys(spec).find(key => !["status"].includes(key));
  return type ? type[0].toUpperCase() + type.slice(1) : "Unknown";
}

function durationMs(value: string): number | undefined {
  if (isDynamic(value)) return undefined;
  const token = /(-?\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g;
  const factors: Record<string, number> = { ns: 0.000001, us: 0.001, "µs": 0.001, ms: 1, s: 1000, m: 60000, h: 3600000 };
  let total = 0;
  let consumed = 0;
  for (const match of value.matchAll(token)) {
    if (match.index !== consumed) return undefined;
    total += Number(match[1]) * factors[match[2]];
    consumed += match[0].length;
  }
  return consumed === value.length && consumed > 0 ? total : undefined;
}

function containsSecretRef(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsSecretRef);
  if (!isRecord(value)) return false;
  return Object.entries(value).some(([key, child]) => /secret.*ref$/i.test(key) || containsSecretRef(child));
}

function coversHost(pattern: string, host: string): boolean {
  if (pattern === host) return true;
  if (!pattern.startsWith("*.")) return false;
  const suffix = pattern.slice(2);
  return host.endsWith(`.${suffix}`) && host.split(".").length === suffix.split(".").length + 1;
}

function namespaceOf(resource: ManifestResource): string {
  return string(resource.metadata.namespace) ?? "default";
}

function hasDynamic(value: string): boolean {
  return value.includes("{{") || value.includes(HELM_VALUE);
}

function isDynamic(value: string): boolean {
  return value.includes(HELM_VALUE) || value.includes("{{");
}

function display(value: string): string {
  return isDynamic(value) ? "<Helm value>" : value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function record(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : EMPTY;
}

function array(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function string(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() : undefined;
}

function strings(value: unknown): string[] {
  return array(value).filter((item): item is string => typeof item === "string").map(item => item.trim()).filter(Boolean);
}

function number(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}
