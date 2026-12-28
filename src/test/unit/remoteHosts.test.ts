import * as assert from "assert";
import * as crypto from "crypto";
import * as net from "net";
import * as tls from "tls";
import { assessRemoteHost, parseRemoteHostsManifest, scanRemoteHosts } from "../../radar/remoteHosts";
import { FetchedChain } from "../../tools/hostChain";
import { keyFixtures, selfSignedServer } from "../bundleKeyFixtures";

suite("Remote hosts manifest", () => {
  test("parses shorthand, objects and comments", () => {
    const manifest = parseRemoteHostsManifest(`
# Production
hosts:
  - example.com:443 # primary
  - host: 127.0.0.1
    port: 8443
    sni: api.example.test
    label: API
`);
    assert.deepStrictEqual(manifest.problems, []);
    assert.deepStrictEqual(manifest.entries.map(entry => [entry.host, entry.port, entry.sni, entry.label]), [
      ["example.com", 443, undefined, undefined],
      ["127.0.0.1", 8443, "api.example.test", "API"],
    ]);
  });

  test("reports bad ports and missing hosts", () => {
    const manifest = parseRemoteHostsManifest("hosts:\n  - host: example.com\n    port: 70000\n  - label: missing");
    assert.strictEqual(manifest.problems.length, 2);
  });

  test("accepts internationalized hosts and SNI names, keeping them in Unicode", () => {
    const manifest = parseRemoteHostsManifest("hosts:\n  - münchen.de:8443\n  - host: 127.0.0.1\n    sni: bücher.de");
    assert.deepStrictEqual(manifest.problems, []);
    assert.deepStrictEqual(manifest.entries.map(entry => [entry.host, entry.port, entry.sni]), [
      ["münchen.de", 8443, undefined],
      ["127.0.0.1", 443, "bücher.de"],
    ]);
  });

  test("reports internationalized names without a punycode form", () => {
    const manifest = parseRemoteHostsManifest("hosts:\n  - bü%cher.de\n  - host: 127.0.0.1\n    sni: bü%cher.de");
    assert.deepStrictEqual(manifest.problems.map(problem => problem.line), [2, 3]);
  });
});

suite("Remote hosts scanner", () => {
  test("assesses hostname and incomplete-chain problems", () => {
    const fixtures = keyFixtures();
    const fetched: FetchedChain = {
      ders: [fixtures.leaf, fixtures.intermediate].map(pem => new crypto.X509Certificate(pem).raw),
      checkedName: "wrong.example.test",
      trusted: false,
      hostnameMatch: false,
    };
    const result = assessRemoteHost({ host: "127.0.0.1", port: 443, sni: "wrong.example.test", line: 1 }, fetched);
    assert.deepStrictEqual(result.statuses, ["hostname mismatch", "incomplete chain"]);
    assert.strictEqual(result.urgency, 2);
  });

  test("reports a chain sent with its private root as untrusted", async () => {
    const { leaf, intermediate, root, leafKey } = keyFixtures();
    const server = tls.createServer({ key: leafKey, cert: leaf + intermediate + root }, socket => socket.end());
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = server.address() as net.AddressInfo;
      const [result] = await scanRemoteHosts([{ host: "127.0.0.1", port, sni: "keys.example.test", line: 1 }]);
      assert.deepStrictEqual(result.statuses, ["untrusted"], result.error);
      assert.strictEqual(result.urgency, 3);
    } finally {
      server.close();
    }
  });

  test("reports untrusted only when no other status explains it", () => {
    const { leaf, intermediate, root } = keyFixtures();
    const assess = (pems: string[], trusted: boolean, now?: number): string[] => assessRemoteHost(
      { host: "keys.example.test", port: 443, line: 1 },
      { ders: pems.map(pem => new crypto.X509Certificate(pem).raw), checkedName: "keys.example.test", trusted, hostnameMatch: true },
      now,
    ).statuses;
    assert.deepStrictEqual(assess([leaf, intermediate, root], true), ["OK"]);
    assert.deepStrictEqual(assess([leaf, intermediate], false), ["incomplete chain"]);
    assert.deepStrictEqual(assess([root], false), ["self-signed"]);
    assert.deepStrictEqual(assess([leaf, intermediate, root], false, Date.now() + 400 * 86_400_000), ["expired"]);
  });

  test("scans a server with an internationalized name without a false mismatch", async () => {
    const { cert, key } = selfSignedServer("xn--bcher-kva.localhost");
    const server = tls.createServer({ key, cert }, socket => socket.end());
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = server.address() as net.AddressInfo;
      const [result] = await scanRemoteHosts([{ host: "127.0.0.1", port, sni: "bücher.localhost", line: 1 }]);
      assert.deepStrictEqual(result.statuses, ["self-signed"], result.error);
      assert.strictEqual(result.entry.sni, "bücher.localhost");
    } finally {
      server.close();
    }
  });

  test("honours the parallel limit", async () => {
    const empty = await scanRemoteHosts([], { parallelLimit: 1 });
    assert.deepStrictEqual(empty, []);
  });
});
