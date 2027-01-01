import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import * as forge from "node-forge";
import { parseCertificateFile, subjectAltNamesText } from "../../parsers/certParser";
import { parseCsrFile } from "../../parsers/csrParser";
import { parseGeneralName, parseGeneralNames } from "../../parsers/generalNames";
import { splitPemBlocks } from "../../parsers/pemParser";

const { Class, Type, create } = forge.asn1;
const INTEROP = path.resolve(__dirname, "../fixtures/certs/interop");
// Generated with openssl req: otherName, dirName, RID, DNS, IP, email and URI names on an RSA and an EC key.
const read = (name: string): string => fs.readFileSync(path.join(INTEROP, name), "utf8");

const TEXT = [
  "otherName:UPN (1.3.6.1.4.1.311.20.2.3): josé@corp.example.test",
  "otherName:SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9): mail@example.test",
  "otherName:KRB5PrincipalName (1.3.6.1.5.2.2): DER:3028A00E1B0C4558414D504C452E54455354A1163014A003020102A10D300B1B04686F73741B03646331",
  "otherName:NTDS Replication (1.3.6.1.4.1.311.25.1): DER:041000112233445566778899AABBCCDDEEFF",
  "DirName:C=AR, O=Example Org, CN=Dir Name",
  "RID:1.2.3.4.5",
  "DNS:dc1.example.test",
  "IP:192.0.2.1",
  "IP:2001:db8::1",
  "email:a@example.test",
  "URI:https://example.test/a,b",
];

suite("general names", () => {
  for (const key of ["rsa", "ec"]) {
    test(`shows every name type of an ${key.toUpperCase()} certificate`, () => {
      const cert = parseCertificateFile(read(`san-${key}.pem`))[0];

      assert.deepStrictEqual(cert.subjectAltNames.map(name => name.type), ["otherName", "otherName", "otherName", "otherName", "dirName", "rid", "dns", "ip", "ip", "email", "uri"]);
      assert.strictEqual(cert.subjectAltNames[0].value, "UPN (1.3.6.1.4.1.311.20.2.3): josé@corp.example.test");
      for (const oid of ["2.5.29.17", "2.5.29.18"]) {
        assert.strictEqual(cert.extensions.find(ext => ext.oid === oid)?.value, TEXT.join(", "));
      }
      assert.strictEqual(subjectAltNamesText(Buffer.from(splitPemBlocks(cert.pem)[0].base64, "base64")), TEXT.join(", "));
    });

    test(`shows every name type of an ${key.toUpperCase()} certificate request`, () => {
      const csr = parseCsrFile(read(`san-${key}.csr`))[0];

      assert.deepStrictEqual(csr.subjectAltNames, TEXT);
      assert.deepStrictEqual(csr.requestedExtensions, ["subjectAltName"]);
    });
  }

  test("decodes a UPN written as BMPString", () => {
    const upn = create(Class.CONTEXT_SPECIFIC, 0, true, [
      create(Class.UNIVERSAL, Type.OID, false, forge.asn1.oidToDer("1.3.6.1.4.1.311.20.2.3").getBytes()),
      create(Class.CONTEXT_SPECIFIC, 0, true, [create(Class.UNIVERSAL, Type.BMPSTRING, false, "josé@corp")]),
    ]);
    const names = create(Class.UNIVERSAL, Type.SEQUENCE, true, [upn]);

    assert.deepStrictEqual(parseGeneralNames(forge.asn1.toDer(names).getBytes()), [{ type: "otherName", value: "UPN (1.3.6.1.4.1.311.20.2.3): josé@corp" }]);
  });

  test("shows names it cannot decode as DER", () => {
    assert.deepStrictEqual(parseGeneralName(create(Class.CONTEXT_SPECIFIC, 0, false, "x")), { type: "unknown", value: "DER:800178" });
    assert.deepStrictEqual(parseGeneralName(create(Class.CONTEXT_SPECIFIC, 3, true, [])), { type: "unknown", value: "DER:A300" });
    assert.deepStrictEqual(parseGeneralName(create(Class.CONTEXT_SPECIFIC, 4, true, [create(Class.UNIVERSAL, Type.SEQUENCE, true, [])])), { type: "dirName", value: "(empty)" });
  });
});
