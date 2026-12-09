import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { parseManifestResources, validateCertManagerResources } from "../../parsers/certManager";
import { parseDocument } from "../../parsers/documentParser";
import { detectJavaKeystore } from "../../parsers/javaKeystoreParser";
import { inspectPkcs12Algorithms } from "../../parsers/pkcs12Parser";

interface CorpusEntry {
  kind: string;
  repo: string;
  sourcePath: string;
  localPath: string;
}

suite("public interoperability corpus", function () {
  test("parses every pinned real-world fixture without an unhandled exception", function () {
    this.timeout(20_000);
    const corpus = process.env.CERTVIEW_CORPUS_DIR;
    if (!corpus) this.skip();
    const root = path.resolve(corpus!);
    const entries = readIndex(root);
    assert.ok(entries.length >= 50 && entries.length <= 200, `Unexpected corpus size: ${entries.length}`);

    for (const entry of entries) {
      const filename = path.join(root, entry.localPath);
      const raw = fs.readFileSync(filename);
      const source = `${entry.repo}/${entry.sourcePath}`;
      const started = process.hrtime.bigint();
      try {
        if (entry.kind === "yaml") {
          const text = raw.toString("utf8");
          const resources = parseManifestResources(text);
          validateCertManagerResources(text, { resources, complete: false });
          const lines = text.split(/\r?\n/).length;
          const elapsedMs = Number(process.hrtime.bigint() - started) / 1_000_000;
          if (lines > 5_000) assert.ok(elapsedMs < 1_000, `${source} (${lines} lines) took ${elapsedMs.toFixed(1)} ms`);
        } else if (entry.kind === "pkcs12") {
          inspectPkcs12Algorithms(raw);
        } else if (entry.kind === "jks") {
          assert.ok(detectJavaKeystore(raw), `${source} is not a JKS/JCEKS container`);
        } else {
          const document = parseDocument(raw, path.basename(entry.sourcePath));
          const expected = ["certificate", "pkcs7"].includes(entry.kind) ? "certificates" : entry.kind;
          assert.strictEqual(
            document.type,
            expected,
            `${source}: ${document.type === "error" ? `${document.message}: ${document.detail ?? ""}` : `expected ${expected}, got ${document.type}`}`
          );
        }
      } catch (error) {
        const detail = error instanceof Error ? error.stack ?? error.message : String(error);
        assert.fail(`${source}: ${detail}`);
      }
    }
  });

  test("keeps cert-manager parsing and linting below one second beyond 5,000 lines", function () {
    const corpus = process.env.CERTVIEW_CORPUS_DIR;
    if (!corpus) this.skip();
    const root = path.resolve(corpus!);
    const yamlEntries = readIndex(root).filter(entry => entry.kind === "yaml");
    const sample = yamlEntries
      .map(entry => fs.readFileSync(path.join(root, entry.localPath), "utf8"))
      .sort((left, right) => right.split(/\r?\n/).length - left.split(/\r?\n/).length)[0];
    assert.ok(sample, "Corpus does not contain a YAML sample");
    const copies = Math.ceil(5_100 / sample.split(/\r?\n/).length);
    const large = Array.from({ length: copies }, () => sample).join("\n---\n");
    assert.ok(large.split(/\r?\n/).length > 5_000);

    const started = process.hrtime.bigint();
    const resources = parseManifestResources(large);
    validateCertManagerResources(large, { resources, complete: false });
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1_000_000;

    assert.ok(elapsedMs < 1_000, `5,000-line cert-manager document took ${elapsedMs.toFixed(1)} ms`);
  });
});

function readIndex(root: string): CorpusEntry[] {
  const lines = fs.readFileSync(path.join(root, "index.tsv"), "utf8").trim().split(/\r?\n/).slice(1);
  return lines.map(line => {
    const [kind, , repo, , sourcePath, localPath] = line.split("\t");
    if (!kind || !repo || !sourcePath || !localPath) throw new Error(`Malformed corpus index row: ${line}`);
    return { kind, repo, sourcePath, localPath };
  });
}
