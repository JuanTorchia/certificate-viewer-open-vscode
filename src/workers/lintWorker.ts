import * as path from "path";
import { parentPort } from "worker_threads";
import { ParsedDocument } from "../models/parsedDocument";
import { parseCertificateFile } from "../parsers/certParser";
import { parseDocument } from "../parsers/documentParser";
import { LintRequest, LintResponse } from "./lintProtocol";

if (!parentPort) throw new Error("Lint worker must run inside a worker thread.");

parentPort.on("message", (request: LintRequest) => {
  let document: ParsedDocument;
  try {
    if (request.kind === "parse") {
      document = parseDocument(Buffer.from(request.raw.buffer, request.raw.byteOffset, request.raw.byteLength), request.filename);
    } else {
      const items = request.pems.flatMap(pem => {
        try { return parseCertificateFile(pem); } catch { return []; }
      });
      document = { type: "certificates", items };
    }
  } catch (error) {
    document = {
      type: "error",
      message: `Failed to parse ${path.basename(request.filename)}`,
      detail: error instanceof Error ? error.message : String(error),
    };
  }
  parentPort?.postMessage({ id: request.id, document } satisfies LintResponse);
});
