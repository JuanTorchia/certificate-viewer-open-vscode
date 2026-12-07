#!/usr/bin/env node
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const YAML = require("yaml");

const resources = [
  ["Certificate", "cert-manager.io_certificates.yaml"],
  ["CertificateRequest", "cert-manager.io_certificaterequests.yaml"],
  ["Issuer", "cert-manager.io_issuers.yaml"],
  ["ClusterIssuer", "cert-manager.io_clusterissuers.yaml"],
];

async function main() {
  const [, , tag, output] = process.argv;
  if (!tag || !output) throw new Error("usage: node scripts/update-cert-manager-catalog.cjs <cert-manager-tag> <output.json>");
  const allOf = [];
  const sha256 = {};
  for (const [kind, file] of resources) {
    const url = `https://raw.githubusercontent.com/cert-manager/cert-manager/${tag}/deploy/crds/${file}`;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`download ${url}: ${response.status} ${response.statusText}`);
    const body = await response.text();
    sha256[file] = crypto.createHash("sha256").update(body).digest("hex");
    const crd = YAML.parse(body, { maxAliasCount: 50 });
    const version = crd?.spec?.versions?.find(item => item.name === "v1");
    const schema = version?.schema?.openAPIV3Schema;
    if (!schema) throw new Error(`${file} has no v1 openAPIV3Schema`);
    allOf.push({
      if: {
        properties: { apiVersion: { const: "cert-manager.io/v1" }, kind: { const: kind } },
        required: ["apiVersion", "kind"],
      },
      then: schema,
    });
  }
  const catalog = {
    $schema: "http://json-schema.org/draft-07/schema#",
    title: "cert-manager v1 resources",
    description: "Certificate, CertificateRequest, Issuer, and ClusterIssuer resources generated from the official cert-manager CRDs. Other YAML resources are intentionally unconstrained.",
    allOf,
    "x-certview-catalog": {
      certManagerVersion: tag,
      source: `https://github.com/cert-manager/cert-manager/tree/${tag}/deploy/crds`,
      sha256,
    },
  };
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, `${JSON.stringify(catalog, null, 2)}\n`);
}

main().catch(error => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
