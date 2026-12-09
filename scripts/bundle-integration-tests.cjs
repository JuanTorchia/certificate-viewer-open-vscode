const fs = require("node:fs");
const path = require("node:path");
const esbuild = require("esbuild");

const sourceDirectory = path.resolve("src/test/suite");
const entryPoints = fs.readdirSync(sourceDirectory)
  .filter(file => file.endsWith(".test.ts"))
  .map(file => path.join(sourceDirectory, file));

esbuild.build({
  entryPoints,
  outdir: "out/test/suite",
  bundle: true,
  format: "cjs",
  platform: "node",
  target: "node18",
  sourcemap: false,
  minify: false,
  external: ["vscode"],
}).catch(() => process.exit(1));
