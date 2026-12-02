import * as assert from "assert";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { LintWorkerClient } from "../../parsers/lintWorkerClient";

const WORKER_PATH = path.resolve(__dirname, "../../workers/lintWorker.js");
const CERTIFICATE_PATH = path.resolve(__dirname, "../fixtures/certs/self-signed.pem");

// Speaks the lint protocol but crashes or hangs on demand, keyed by filename.
const STUB_WORKER_SOURCE = `
const { parentPort } = require("worker_threads");
parentPort.on("message", request => {
  if (request.filename === "crash") process.exit(1);
  if (request.filename === "hang") for (;;) {}
  parentPort.postMessage({ id: request.id, document: { type: "error", message: "ok:" + request.filename } });
});
`;

function writeStubWorker(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certview-lint-worker-"));
  const file = path.join(dir, "stubWorker.js");
  fs.writeFileSync(file, STUB_WORKER_SOURCE);
  return file;
}

suite("LintWorkerClient", () => {
  test("parses valid and invalid inputs concurrently in the worker", async () => {
    const client = new LintWorkerClient(WORKER_PATH);
    try {
      const pem = fs.readFileSync(CERTIFICATE_PATH);
      const [valid, invalid] = await Promise.all([
        client.parse(pem, "self-signed.pem"),
        client.parse(Buffer.from("not a certificate"), "invalid.pem"),
      ]);

      assert.strictEqual(valid.type, "certificates");
      if (valid.type !== "certificates") throw new Error("Expected a certificate document");
      assert.strictEqual(valid.items[0].subject.commonName, "self-signed.example.com");
      assert.ok(Array.isArray(valid.items[0].findings));
      assert.strictEqual(invalid.type, "error");
    } finally {
      client.dispose();
    }
  });

  test("rejects pending requests when disposed", async () => {
    const client = new LintWorkerClient(WORKER_PATH);
    const pending = client.parse(fs.readFileSync(CERTIFICATE_PATH), "self-signed.pem");
    client.dispose();
    await assert.rejects(pending, /disposed/i);
  });

  test("parses extracted certificate PEMs in the worker", async () => {
    const client = new LintWorkerClient(WORKER_PATH);
    try {
      const pem = fs.readFileSync(CERTIFICATE_PATH, "utf8");
      const result = await client.parseCertificates([pem], "bundle.p12");

      assert.strictEqual(result.type, "certificates");
      if (result.type !== "certificates") throw new Error("Expected a certificate document");
      assert.strictEqual(result.items[0].subject.commonName, "self-signed.example.com");
      assert.ok(Array.isArray(result.items[0].findings));
    } finally {
      client.dispose();
    }
  });

  test("rejects pending requests when the worker crashes and restarts on the next request", async () => {
    const client = new LintWorkerClient(writeStubWorker());
    try {
      const crashed = client.parse(Buffer.from("x"), "crash");
      const queued = client.parse(Buffer.from("x"), "queued");
      await assert.rejects(crashed, /exited with code 1/);
      await assert.rejects(queued, /exited with code 1/);

      const next = await client.parse(Buffer.from("x"), "next");
      assert.deepStrictEqual(next, { type: "error", message: "ok:next" });
    } finally {
      client.dispose();
    }
  });

  test("terminates a hung worker after the timeout and restarts on the next request", async () => {
    const client = new LintWorkerClient(writeStubWorker(), { timeoutMs: 200 });
    try {
      const hung = client.parse(Buffer.from("x"), "hang");
      const queued = client.parseCertificates([], "queued");
      await assert.rejects(hung, /timed out after 200 ms/);
      await assert.rejects(queued, /timed out after 200 ms/);

      const next = await client.parse(Buffer.from("x"), "next");
      assert.deepStrictEqual(next, { type: "error", message: "ok:next" });
    } finally {
      client.dispose();
    }
  });

  test("does not time out requests that complete in sequence", async () => {
    const client = new LintWorkerClient(writeStubWorker(), { timeoutMs: 200 });
    try {
      for (let i = 0; i < 3; i++) {
        await client.parse(Buffer.from("x"), `ok${i}`);
        await new Promise(resolve => setTimeout(resolve, 150));
      }
    } finally {
      client.dispose();
    }
  });
});
