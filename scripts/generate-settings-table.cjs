const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const readmePath = path.join(root, "README.md");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const properties = manifest.contributes?.configuration?.properties ?? {};
const escapeCell = value => String(value).replaceAll("|", "\\|").replaceAll("\n", " ");
const rows = Object.entries(properties).map(([name, setting]) => {
  const defaultValue = setting.default === undefined ? "—" : `\`${JSON.stringify(setting.default)}\``;
  return `| \`${name}\` | ${defaultValue} | ${escapeCell(setting.description ?? setting.markdownDescription ?? "")} |`;
});
const table = [
  "<!-- certview-settings:start -->",
  "| Setting | Default | Description |",
  "| --- | --- | --- |",
  ...rows,
  "<!-- certview-settings:end -->",
].join("\n");
const readme = fs.readFileSync(readmePath, "utf8");
const updated = readme.replace(/<!-- certview-settings:start -->[\s\S]*?<!-- certview-settings:end -->/, table);
if (updated === readme && !readme.includes(table)) throw new Error("README settings markers were not found");
if (process.argv.includes("--check")) {
  if (updated !== readme) {
    console.error("README settings table is stale; run pnpm docs:settings.");
    process.exit(1);
  }
  console.log(`README settings table matches ${rows.length} package.json settings.`);
} else {
  fs.writeFileSync(readmePath, updated);
  console.log(`Generated ${rows.length} README settings rows from package.json.`);
}
