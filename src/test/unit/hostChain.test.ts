import * as assert from "assert";
import * as crypto from "crypto";
import dns from "dns";
import * as net from "net";
import * as tls from "tls";
import { fetchCertificateChain, parseHostTarget } from "../../tools/hostChain";
import { keyFixtures, selfSignedServer } from "../bundleKeyFixtures";

async function listen(server: net.Server): Promise<number> {
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as net.AddressInfo).port;
}

const subjects = (ders: Buffer[]): string[] => ders.map(der => new crypto.X509Certificate(der).subject);

suite("Fetch certificate chain — host input", () => {
  test("defaults to port 443 and accepts ports, IPv6 and URLs", () => {
    assert.deepStrictEqual(parseHostTarget(" example.com "), { host: "example.com", port: 443 });
    assert.deepStrictEqual(parseHostTarget("example.com:8443"), { host: "example.com", port: 8443 });
    assert.deepStrictEqual(parseHostTarget("[::1]:8443"), { host: "::1", port: 8443 });
    assert.deepStrictEqual(parseHostTarget("2001:db8::1"), { host: "2001:db8::1", port: 443 });
    assert.deepStrictEqual(parseHostTarget("https://example.com:9443/path?q=1"), { host: "example.com", port: 9443 });
  });

  test("rejects empty input, bad ports and paths", () => {
    assert.throws(() => parseHostTarget("  "), /Enter a host/);
    assert.throws(() => parseHostTarget("example.com:0"), /between 1 and 65535/);
    assert.throws(() => parseHostTarget("example.com:70000"), /between 1 and 65535/);
    assert.throws(() => parseHostTarget("example.com/path"), /not a host\[:port\]/);
  });

  test("keeps the Unicode name of internationalized hosts", () => {
    assert.deepStrictEqual(parseHostTarget("bücher.de:8443"), { host: "bücher.de", port: 8443 });
    assert.deepStrictEqual(parseHostTarget("https://münchen.de/straße"), { host: "münchen.de", port: 443 });
    assert.deepStrictEqual(parseHostTarget("tls://bücher.de:8443"), { host: "bücher.de", port: 8443 });
    assert.deepStrictEqual(parseHostTarget("https://[::1]/straße"), { host: "::1", port: 443 });
    assert.deepStrictEqual(parseHostTarget("xn--bcher-kva.de"), { host: "xn--bcher-kva.de", port: 443 });
  });

  test("rejects internationalized names without a punycode form", () => {
    assert.throws(() => parseHostTarget("bü%cher.de"), /not a valid host name/);
  });
});

suite("Fetch certificate chain — local TLS server", function () {
  this.timeout(20000);
  let server: tls.Server;
  let port: number;

  suiteSetup(async () => {
    const { leaf, intermediate, leafKey } = keyFixtures();
    server = tls.createServer({ key: leafKey, cert: leaf + intermediate }, socket => socket.end());
    port = await listen(server);
  });

  suiteTeardown(() => server.close());

  test("returns the chain with trust and name checks when the CA is trusted", async () => {
    const result = await fetchCertificateChain({ host: "127.0.0.1", port, servername: "keys.example.test", ca: [keyFixtures().root] });
    assert.deepStrictEqual(subjects(result.ders), ["CN=keys.example.test", "CN=CertView Key Test Intermediate CA", "CN=CertView Key Test Root CA"], "leaf first, root once");
    assert.strictEqual(result.trusted, true);
    assert.strictEqual(result.hostnameMatch, true);
    assert.strictEqual(result.checkedName, "keys.example.test");
    assert.match(result.protocol ?? "", /^TLSv1\.[23]$/);
  });

  test("reports an untrusted chain and a name mismatch instead of failing", async () => {
    const result = await fetchCertificateChain({ host: "127.0.0.1", port });
    assert.deepStrictEqual(subjects(result.ders), ["CN=keys.example.test", "CN=CertView Key Test Intermediate CA"]);
    assert.strictEqual(result.trusted, false);
    assert.match(result.trustError ?? "", /UNABLE_TO_GET_ISSUER_CERT/);
    assert.strictEqual(result.hostnameMatch, false);
    assert.match(result.hostnameError ?? "", /127\.0\.0\.1/);
  });

  test("checks the SNI override, not the connection address", async () => {
    const result = await fetchCertificateChain({ host: "127.0.0.1", port, servername: "other.example.test", ca: [keyFixtures().root] });
    assert.strictEqual(result.trusted, true);
    assert.strictEqual(result.hostnameMatch, false);
    assert.match(result.hostnameError ?? "", /other\.example\.test/);
  });
});

suite("Fetch certificate chain — internationalized names", function () {
  this.timeout(20000);
  const { cert, key } = selfSignedServer("xn--bcher-kva.localhost");
  let server: tls.Server;
  let port: number;
  let sentNames: string[];

  suiteSetup(async () => {
    server = tls.createServer({ key, cert, SNICallback: (name, done) => { sentNames.push(name); done(null); } }, socket => socket.end());
    port = await listen(server);
  });

  setup(() => { sentNames = []; });

  suiteTeardown(() => server.close());

  test("sends and checks a Unicode SNI name as punycode, and reports it in Unicode", async () => {
    const result = await fetchCertificateChain({ host: "127.0.0.1", port, servername: "bücher.localhost", ca: [cert] });
    assert.deepStrictEqual(sentNames, ["xn--bcher-kva.localhost"]);
    assert.strictEqual(result.hostnameMatch, true, result.hostnameError);
    assert.strictEqual(result.checkedName, "bücher.localhost");
  });

  test("names the Unicode host in a real mismatch", async () => {
    const result = await fetchCertificateChain({ host: "127.0.0.1", port, servername: "münchen.localhost", ca: [cert] });
    assert.strictEqual(result.hostnameMatch, false);
    assert.match(result.hostnameError ?? "", /münchen\.localhost.*xn--bcher-kva\.localhost/);
  });

  test("resolves a Unicode host as punycode", async () => {
    const lookup = dns.lookup;
    const resolved: string[] = [];
    const fake = (name: string, options: dns.LookupOptions, done: (error: null, address: string | dns.LookupAddress[], family?: number) => void): void => {
      resolved.push(name);
      if (options.all) done(null, [{ address: "127.0.0.1", family: 4 }]);
      else done(null, "127.0.0.1", 4);
    };
    (dns as { lookup: unknown }).lookup = fake;
    try {
      const result = await fetchCertificateChain({ ...parseHostTarget(`bücher.localhost:${port}`), ca: [cert] });
      assert.deepStrictEqual(resolved, ["xn--bcher-kva.localhost"]);
      assert.deepStrictEqual(sentNames, ["xn--bcher-kva.localhost"]);
      assert.strictEqual(result.hostnameMatch, true, result.hostnameError);
    } finally {
      (dns as { lookup: unknown }).lookup = lookup;
    }
  });

  test("rejects a Unicode SNI name without a punycode form", async () => {
    await assert.rejects(fetchCertificateChain({ host: "127.0.0.1", port, servername: "bü%cher.localhost" }), /not a valid host name/);
  });
});

suite("Fetch certificate chain — connection errors", function () {
  this.timeout(20000);

  test("refused connection", async () => {
    const server = net.createServer();
    const port = await listen(server);
    await new Promise(resolve => server.close(resolve));
    await assert.rejects(fetchCertificateChain({ host: "127.0.0.1", port }), /refused/);
  });

  test("timeout when the server never answers", async () => {
    const sockets: net.Socket[] = [];
    const server = net.createServer(socket => sockets.push(socket));
    const port = await listen(server);
    try {
      await assert.rejects(fetchCertificateChain({ host: "127.0.0.1", port, timeoutMs: 300 }), /Timed out/);
    } finally {
      sockets.forEach(socket => socket.destroy());
      server.close();
    }
  });

  test("non-TLS server", async () => {
    const server = net.createServer(socket => socket.once("data", () => socket.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")));
    const port = await listen(server);
    try {
      await assert.rejects(fetchCertificateChain({ host: "127.0.0.1", port }), /did not answer with TLS/);
    } finally {
      server.close();
    }
  });

  test("DNS failure names the Unicode host", async () => {
    await assert.rejects(fetchCertificateChain({ host: "bücher.invalid", port: 443 }), /Could not resolve bücher\.invalid/);
  });

  test("DNS failure", async () => {
    await assert.rejects(fetchCertificateChain({ host: "certview-test.invalid", port: 443 }), /Could not resolve certview-test\.invalid/);
  });

  test("cancellation", async () => {
    const sockets: net.Socket[] = [];
    const server = net.createServer(socket => sockets.push(socket));
    const port = await listen(server);
    const controller = new AbortController();
    try {
      const pending = fetchCertificateChain({ host: "127.0.0.1", port, signal: controller.signal });
      setTimeout(() => controller.abort(), 50);
      await assert.rejects(pending, /Cancelled/);
    } finally {
      sockets.forEach(socket => socket.destroy());
      server.close();
    }
  });
});
