const assert = require("node:assert/strict");
const manifest = require("../package.json");
const {
  parseVersion,
  validatePrereleaseVersion,
} = require("./prepare-prerelease.cjs");

const stable = parseVersion(manifest.version, "The stable package version");
assert.equal(
  stable.minor % 2,
  0,
  `Checked-in stable versions must use an even minor: ${stable.value}`,
);

const nextBeta = `${stable.major}.${stable.minor + 1}.0`;
assert.doesNotThrow(() => validatePrereleaseVersion(stable.value, nextBeta));
assert.throws(() => validatePrereleaseVersion(stable.value, stable.value));
assert.throws(() =>
  validatePrereleaseVersion(stable.value, `${nextBeta}-beta.1`),
);
assert.throws(() =>
  validatePrereleaseVersion(
    stable.value,
    `${stable.major}.${stable.minor + 3}.0`,
  ),
);

console.log(
  `Pre-release version policy passed: ${stable.value} -> ${nextBeta}.`,
);
