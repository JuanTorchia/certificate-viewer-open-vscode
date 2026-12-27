import * as assert from "assert";
import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { parseCsrFile } from "../../parsers/csrParser";
import { createLocalCa, issueLocalCertificate, localCaPaths } from "../../tools/localDevCa";
import { generateCsrWithKeystore, generateSelfSigned, SelfSignedKeyType } from "../../tools/selfSigned";
import { parseIdentifiers } from "../../tools/subjectAltNames";

const PASSWORD = crypto.randomBytes(12).toString("hex");
const ADDRESSES = ["127.0.0.1", "192.0.2.10", "::1", "2001:db8::10", "fe80::1:0:0:1", "2001:db8:1:2:3:4:5:6", "::ffff:192.0.2.1"];
const hasOpenssl = childProcess.spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0;

suite("IP addresses in Subject Alternative Names", function () {
  this.timeout(60_000);
  let directory: string;
  setup(() => { directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-san-")); });
  teardown(() => fs.rmSync(directory, { recursive: true, force: true }));

  const openssl = (...args: string[]): { status: number | null; output: string } => {
    const result = childProcess.spawnSync("openssl", args, { encoding: "utf8" });
    return { status: result.status, output: result.stdout + result.stderr };
  };
  const save = (name: string, data: string): string => { const file = path.join(directory, name); fs.writeFileSync(file, data); return file; };
  const assertVerifies = (ca: string, certificate: string): void => {
    for (const address of ADDRESSES) {
      const { status, output } = openssl("verify", "-CAfile", ca, "-verify_ip", address, certificate);
      assert.strictEqual(status, 0, `${address}: ${output}`);
    }
    assert.strictEqual(openssl("verify", "-CAfile", ca, "-verify_hostname", "localhost", certificate).status, 0);
    assert.notStrictEqual(openssl("verify", "-CAfile", ca, "-verify_ip", "192.0.2.11", certificate).status, 0);
  };
  const options = (keyType: SelfSignedKeyType): Parameters<typeof generateSelfSigned>[0] =>
    ({ commonName: "localhost", dnsNames: ["localhost", ...ADDRESSES], validityDays: 30, keyType, password: PASSWORD });

  for (const keyType of ["RSA-2048", "EC-P256"] as SelfSignedKeyType[]) {
    test(`${keyType}: OpenSSL verifies the self-signed certificate for each IPv4 and IPv6 address`, function () {
      if (!hasOpenssl) this.skip();
      const file = save("self-signed.pem", generateSelfSigned(options(keyType)).certificatePem);
      assertVerifies(file, file);
    });

    test(`${keyType}: the CSR requests IP entries that OpenSSL copies to the issued certificate`, function () {
      if (!hasOpenssl) this.skip();
      const { csrPem } = generateCsrWithKeystore(options(keyType));
      if (keyType === "RSA-2048") assert.strictEqual(parseCsrFile(csrPem)[0].subjectAltNames.filter(name => name.startsWith("IP:")).length, ADDRESSES.length);
      createLocalCa(directory, PASSWORD, "CertView SAN test");
      const ca = localCaPaths(directory);
      const issued = path.join(directory, "issued.pem");
      const { status, output } = openssl("x509", "-req", "-in", save("request.csr", csrPem), "-CA", ca.certificate, "-CAkey", ca.privateKey,
        "-passin", `pass:${PASSWORD}`, "-CAcreateserial", "-copy_extensions", "copy", "-out", issued);
      assert.strictEqual(status, 0, output);
      assertVerifies(ca.certificate, issued);
    });
  }

  test("OpenSSL verifies a Local Development CA certificate for each address", function () {
    if (!hasOpenssl) this.skip();
    createLocalCa(directory, PASSWORD, "CertView SAN test");
    const issued = issueLocalCertificate(directory, PASSWORD, ["localhost", ...ADDRESSES], 30, PASSWORD);
    assertVerifies(localCaPaths(directory).certificate, save("leaf.pem", issued.certificatePem));
  });

  test("rejects mistyped addresses and IPv6 zones", () => {
    for (const value of ["10.0.0.256", "2001:db8::1::2", "fe80::1%eth0"]) assert.throws(() => parseIdentifiers(value), /not a valid/, value);
  });
});
