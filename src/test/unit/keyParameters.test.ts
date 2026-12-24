import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { parseDocument } from "../../parsers/documentParser";

const FIXTURES = path.resolve(__dirname, "../fixtures/certs");
const read = (file: string): string => fs.readFileSync(path.join(FIXTURES, file), "utf8");

function displays(text: string, filename: string): string[] {
  const doc = parseDocument(Buffer.from(text), filename);
  assert.strictEqual(doc.type, "parameters", doc.type === "error" ? doc.detail : doc.type);
  return doc.type === "parameters" ? doc.items.map(item => item.display) : [];
}

suite("parseDocument — DH, DSA and EC parameters", () => {
  test("parameter files are informational and show their size or curve", () => {
    assert.deepStrictEqual(displays(read("parameters/dhparam.pem"), "dhparam.pem"), ["DH parameters, 2048 bit"]);
    assert.deepStrictEqual(displays(read("parameters/dhxparam.pem"), "dhxparam.pem"), ["DH parameters, 2048 bit"]);
    assert.deepStrictEqual(displays(read("parameters/dsaparam.pem"), "dsaparam.pem"), ["DSA parameters, 2048 bit"]);
    assert.deepStrictEqual(displays(read("parameters/ecparam.pem"), "ecparam.pem"), ["EC parameters, P-256"]);
    assert.deepStrictEqual(displays(read("parameters/ecparam-explicit.pem"), "ecparam-explicit.pem"), ["EC parameters, explicit curve"]);
  });

  test("parameters saved as .key are informational too", () => {
    assert.deepStrictEqual(displays(read("parameters/dhparam.pem"), "dhparam.key"), ["DH parameters, 2048 bit"]);
  });

  test("a certificate next to parameters still opens as a certificate", () => {
    const doc = parseDocument(Buffer.from(read("parameters/dhparam.pem") + read("self-signed.pem")), "server.pem");
    assert.strictEqual(doc.type, "certificates");
  });

  test("damaged parameters are still an error", () => {
    const doc = parseDocument(Buffer.from("-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n"), "dhparam.pem");
    assert.strictEqual(doc.type, "error");
  });
});
