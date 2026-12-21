const fs = require("node:fs");
const path = require("node:path");

const VERSION_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function parseVersion(value, label) {
  const match = VERSION_PATTERN.exec(value);
  if (!match) {
    throw new Error(
      `${label} must use numeric major.minor.patch without a SemVer suffix: ${value}`,
    );
  }

  return {
    value,
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

function validatePrereleaseVersion(stableValue, prereleaseValue) {
  const stable = parseVersion(stableValue, "The stable package version");
  const prerelease = parseVersion(prereleaseValue, "The pre-release version");

  if (stable.minor % 2 !== 0) {
    throw new Error(
      `The stable package version must use an even minor before opening its beta lane: ${stable.value}`,
    );
  }
  if (
    prerelease.major !== stable.major ||
    prerelease.minor !== stable.minor + 1
  ) {
    throw new Error(
      `The pre-release version must use the next odd minor after ${stable.value} (expected ${stable.major}.${stable.minor + 1}.x): ${prerelease.value}`,
    );
  }

  return { stable, prerelease };
}

function main(args) {
  const write = args.includes("--write");
  const positional = args.filter((argument) => argument !== "--write");
  if (positional.length !== 1) {
    throw new Error(
      "Usage: node scripts/prepare-prerelease.cjs <major.minor.patch> [--write]",
    );
  }

  const packagePath = path.join(process.cwd(), "package.json");
  const manifest = JSON.parse(fs.readFileSync(packagePath, "utf8"));
  const { stable, prerelease } = validatePrereleaseVersion(
    manifest.version,
    positional[0],
  );

  if (write) {
    manifest.version = prerelease.value;
    fs.writeFileSync(packagePath, `${JSON.stringify(manifest, null, 2)}\n`);
  }

  process.stdout.write(
    `${write ? "Prepared" : "Validated"} CertView ${prerelease.value} as the beta lane after stable ${stable.value}.\n`,
  );
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}

module.exports = { parseVersion, validatePrereleaseVersion };
