import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import { CertificateInfo } from "../../models/certificate";
import { parseCertificateFile } from "../../parsers/certParser";
import { isSingleChain, issuerIndexes } from "../../parsers/certificateRelations";

const CERTS = path.resolve(__dirname, "../fixtures/certs");
const read = (file: string): string => fs.readFileSync(path.join(CERTS, file), "utf8");
const [leaf, intermediate, root] = read("bundles/ordered-chain.pem").split(/(?<=-----END CERTIFICATE-----\n)/);
const otherRoot = read("self-signed.pem");
const constrainedCa = read("chrome-p256/cloudflare-chain.pem").match(/-----BEGIN CERTIFICATE-----[^]+?-----END CERTIFICATE-----\n?/g)![1];
const parse = (...pems: string[]): CertificateInfo[] => parseCertificateFile(pems.join("\n"));
const chainMessages = (...pems: string[]): string[] => parse(...pems).flatMap(cert => cert.findings.map(finding => finding.message))
  .filter(message => /next certificate|Issuer certificate|issuer in this file|Path length/i.test(message));

suite("certificate relations", () => {
  test("a chain links every certificate to the next one", () => {
    const issuers = issuerIndexes(parse(leaf, intermediate, root));
    assert.deepStrictEqual(issuers, [1, 2, undefined]);
    assert.ok(isSingleChain(issuers));
    assert.deepStrictEqual(chainMessages(leaf, intermediate, root), []);
  });

  test("a bundle of unrelated certificates has no links and no chain findings", () => {
    const issuers = issuerIndexes(parse(root, otherRoot, constrainedCa));
    assert.deepStrictEqual(issuers, [undefined, undefined, undefined]);
    assert.ok(!isSingleChain(issuers));
    assert.deepStrictEqual(chainMessages(root, otherRoot, constrainedCa), []);
  });

  test("a mix links only the related certificates", () => {
    const pems = [otherRoot, leaf, intermediate, root, constrainedCa];
    const issuers = issuerIndexes(parse(...pems));
    assert.deepStrictEqual(issuers, [undefined, 2, 3, undefined, undefined]);
    assert.ok(!isSingleChain(issuers));
    assert.deepStrictEqual(chainMessages(...pems), []);
  });

  test("an unordered chain is still reported", () => {
    assert.deepStrictEqual(issuerIndexes(parse(root, leaf, intermediate)), [undefined, 2, 0]);
    assert.deepStrictEqual(chainMessages(root, leaf, intermediate), ["The next certificate in the file is not the issuer of this certificate."]);
  });

  test("a matching issuer name signed by another key is not a link", () => {
    const [child, , other] = parse(leaf, intermediate, otherRoot);
    assert.deepStrictEqual(issuerIndexes([child, { ...other, subject: child.issuer }]), [undefined, undefined]);
  });

  test("the matching name decides when the runtime cannot read the issuer key", () => {
    const [child, issuer] = parse(leaf, intermediate);
    assert.deepStrictEqual(issuerIndexes([child, { ...issuer, publicKeyPem: "unsupported" }]), [1, undefined]);
  });

  test("a repeated root is not a chain", () => {
    assert.deepStrictEqual(issuerIndexes(parse(root, root)), [undefined, undefined]);
  });
});
