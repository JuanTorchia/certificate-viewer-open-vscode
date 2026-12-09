const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const requiredFiles = [
  "README.md",
  "CHANGELOG.md",
  "CONTRIBUTING.md",
  "SECURITY.md",
  "CODE_OF_CONDUCT.md",
  "LICENSE",
  "package.json",
  "examples/README.md",
];
const requiredManifestFields = ["displayName", "description", "repository", "bugs", "homepage", "icon", "keywords", "categories"];
const requiredReadmePatterns = [
  { name: "Marketplace badge or link", pattern: /marketplace\.visualstudio\.com\/items\?itemName=gmm\.certview/i },
  { name: "Open VSX install link", literal: "https://open-vsx.org/extension/gmm/certview" },
  { name: "JetBrains sibling plugin link", literal: "https://plugins.jetbrains.com/plugin/30727-x-509-certificate-viewer" },
  { name: "gmmhub product link", literal: "https://gmmhub.net/products/certview-vscode" },
  { name: "offline positioning", pattern: /\boffline\b/i },
  { name: "no telemetry positioning", pattern: /no telemetry|does not include telemetry|without telemetry/i },
  { name: "installation section", pattern: /^## Install\b/im },
  { name: "screenshot image", pattern: /!\[[^\]]+\]\([^)]+\)/ },
  { name: "clear user problem: issuer", pattern: /\b(who issued|issuer)\b/i },
  { name: "clear user problem: expiry", pattern: /expir|validity/i },
  { name: "clear user problem: fingerprints", pattern: /\bfingerprint/i },
];
const riskyClaimPatterns = [
  /\bguarantees?\s+(trust|compliance|revocation|security)\b/i,
  /\bestablishes?\s+certificate\s+trust\b/i,
  /\bfull\s+RFC\s*5280\s+(path\s+)?validation\b/i,
  /\b(WebPKI|FIPS|Common Criteria)\s+compliant\b/i,
  /\bcertified\s+(for|as)\s+(compliance|security|audit)\b/i,
];

const failures = [];

for (const file of requiredFiles) {
  if (!fs.existsSync(path.join(root, file))) {
    failures.push(`Missing required Marketplace file: ${file}`);
  }
}

const manifestPath = path.join(root, "package.json");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
for (const field of requiredManifestFields) {
  if (manifest[field] === undefined || manifest[field] === "" || (Array.isArray(manifest[field]) && manifest[field].length === 0)) {
    failures.push(`package.json is missing required Marketplace field: ${field}`);
  }
}

if (Array.isArray(manifest.keywords) && manifest.keywords.length > 30) {
  failures.push(`package.json has ${manifest.keywords.length} keywords; VS Code Marketplace allows at most 30.`);
}

if (!/\b(local|locally|offline)\b/i.test(manifest.description ?? "")) {
  failures.push("package.json description should mention local/offline inspection.");
}

if (manifest.icon && !fs.existsSync(path.join(root, manifest.icon))) {
  failures.push(`package.json icon does not exist: ${manifest.icon}`);
}

const readmePath = path.join(root, "README.md");
const readme = fs.readFileSync(readmePath, "utf8");
const firstScreen = readme.slice(0, 2500);
for (const check of requiredReadmePatterns) {
  if (check.literal ? !firstScreen.includes(check.literal) : !check.pattern.test(firstScreen)) {
    failures.push(`README first screen is missing: ${check.name}`);
  }
}

// vsce only rewrites relative image paths at package time, so README images must use
// absolute raw URLs that render on the Marketplace. They are checked against local files.
const repoRawBase = "https://raw.githubusercontent.com/JuanTorchia/certificate-viewer-open-vscode/main/";
const imageRefs = [...readme.matchAll(/!\[([^\]]*)\]\(([^)#\s]+)(?:#[^)]+)?\)/g)]
  .map(match => ({ alt: match[1], ref: match[2] }));
const relativeImageRefs = imageRefs.filter(image => !/^https:\/\//.test(image.ref));
for (const image of relativeImageRefs) {
  failures.push(`README image must use an absolute https URL: ${image.ref}`);
}
const repoImageRefs = imageRefs.filter(image => image.ref.startsWith(repoRawBase));
if (repoImageRefs.length < 3) {
  failures.push(`README should reference at least 3 repository screenshots; found ${repoImageRefs.length}.`);
}
if (!firstScreen.includes(`](${repoRawBase}`)) {
  failures.push("README first screen should include at least one repository screenshot.");
}
for (const image of repoImageRefs) {
  const localRef = image.ref.slice(repoRawBase.length);
  if (!image.alt.trim()) {
    failures.push(`README image is missing alt text: ${localRef}`);
  }
  const imagePath = path.join(root, localRef);
  if (!fs.existsSync(imagePath)) {
    failures.push(`README references a missing repository image: ${localRef}`);
    continue;
  }
  const size = fs.statSync(imagePath).size;
  if (size > 500 * 1024) {
    failures.push(`README image is larger than 500 KiB: ${localRef}`);
  }
}

for (const pattern of riskyClaimPatterns) {
  const match = readme.match(pattern);
  if (match) {
    failures.push(`README contains a risky Marketplace claim: "${match[0]}"`);
  }
}

if (failures.length > 0) {
  console.error("Marketplace readiness audit failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

console.log("Marketplace readiness audit passed.");
