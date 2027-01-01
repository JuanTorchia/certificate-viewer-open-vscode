import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import * as forge from "node-forge";
import { CertificateSubject } from "../../models/certificate";
import { parseCertificateFile } from "../../parsers/certParser";
import { parseCsrFile } from "../../parsers/csrParser";
import { formatName, nameAttributes, subjectFromAttributes } from "../../parsers/x509Names";
import { subjectToString } from "../../utils/formatters";

const { Class, Type, create } = forge.asn1;
const INTEROP = path.resolve(__dirname, "../fixtures/certs/interop");
// Generated with openssl req: Active Directory, eIDAS, EV and personal attributes, a multi-valued RDN and a private OID.
const read = (name: string): string => fs.readFileSync(path.join(INTEROP, name), "utf8");
const others = (subject: CertificateSubject): string[][] => (subject.otherAttributes ?? []).map(attribute => [attribute.label, ...attribute.values]);

const SUBJECT = [
  ["Domain Component", "test", "example"],
  ["Business Category", "Private Organization"],
  ["Jurisdiction Country", "AR"],
  ["Organization Identifier", "VATAR-30123456789"],
  ["Postal Code", "C1000"],
  ["Street Address", "Av. Siempreviva 742"],
  ["Serial Number", "CUIT 20123456789"],
  ["Given Name", "Juan"],
  ["Surname", "Pérez"],
  ["Title", "Engineer"],
  ["User ID", "jperez"],
  ["1.3.6.1.4.1.99999.1", "internal 42"],
];

const name = (...attributes: Array<[string, number, string | forge.asn1.Asn1[]]>): forge.asn1.Asn1 =>
  create(Class.UNIVERSAL, Type.SEQUENCE, true, attributes.map(([oid, type, value]) => create(Class.UNIVERSAL, Type.SET, true, [
    create(Class.UNIVERSAL, Type.SEQUENCE, true, [
      create(Class.UNIVERSAL, Type.OID, false, forge.asn1.oidToDer(oid).getBytes()),
      create(Class.UNIVERSAL, type, Array.isArray(value), value),
    ]),
  ])));

suite("subject and issuer names", () => {
  for (const key of ["rsa", "ec"]) {
    test(`shows every attribute of an ${key.toUpperCase()} certificate and request`, () => {
      const cert = parseCertificateFile(read(`names-${key}.pem`))[0];
      const request = parseCsrFile(read(`names-${key}.csr`))[0];

      for (const subject of [cert.subject, request.subject]) {
        assert.deepStrictEqual(others(subject), SUBJECT);
        assert.strictEqual(subject.commonName, "Juan Pérez");
        assert.deepStrictEqual(subject.organization, ["José, S.A."]);
        assert.deepStrictEqual(subject.emailAddress, ["jperez@example.test"]);
      }
      assert.deepStrictEqual(others(cert.issuer), [["Domain Component", "test", "example"], ["Serial Number", "CA-7"]]);
      assert.deepStrictEqual(cert.issuer.emailAddress, ["pki@example.test"]);
    });
  }

  test("the comparison text has every attribute", () => {
    assert.strictEqual(subjectToString(parseCertificateFile(read("names-rsa.pem"))[0].issuer),
      "CN=CertView Test Names CA, E=pki@example.test, DC=test, example, serialNumber=CA-7");
    assert.strictEqual(subjectToString({ commonName: "b", commonNames: ["a", "b"] }), "CN=a, b");
  });

  test("decodes every string type and shows other values as DER", () => {
    const attributes = nameAttributes(name(
      ["2.5.4.5", 18, "123 456"],
      ["2.5.4.10", 20, "Jos\xe9"],
      ["2.5.4.41", Type.BMPSTRING, "Ñandú"],
      ["2.5.4.42", 28, "\x00\x01\xf6\x00"],
      ["2.5.4.45", Type.BITSTRING, "\x00\xab"],
      ["2.5.4.16", Type.SEQUENCE, []],
    ));

    assert.strictEqual(formatName(attributes), "serialNumber=123 456, O=José, name=Ñandú, givenName=😀, x500UniqueIdentifier=DER:030200AB, postalAddress=DER:3000");
  });

  test("a name with only other attributes is not empty", () => {
    assert.deepStrictEqual(others(subjectFromAttributes(nameAttributes(name(["0.9.2342.19200300.100.1.1", Type.UTF8, "svc"])))), [["User ID", "svc"]]);
  });
});
