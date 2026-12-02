import { Worker } from "worker_threads";
import { ParsedDocument } from "../models/parsedDocument";
import { CertificateRequest, LintResponse, ParseRequest } from "../workers/lintProtocol";

type LintRequestPayload = Omit<ParseRequest, "id"> | Omit<CertificateRequest, "id">;

interface PendingRequest {
  resolve(document: ParsedDocument): void;
  reject(error: Error): void;
}

export interface LintWorkerClientOptions {
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 30_000;

export class LintWorkerClient {
  private worker?: Worker;
  private nextId = 0;
  private disposed = false;
  private timer?: NodeJS.Timeout;
  private readonly pending = new Map<number, PendingRequest>();
  private readonly timeoutMs: number;

  constructor(private readonly workerPath: string, options: LintWorkerClientOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  parse(raw: Uint8Array, filename: string): Promise<ParsedDocument> {
    return this.send({ kind: "parse", raw, filename });
  }

  parseCertificates(pems: string[], filename: string): Promise<ParsedDocument> {
    return this.send({ kind: "certificates", pems, filename });
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.stopWorker(new Error("Lint worker client disposed."));
  }

  private send(request: LintRequestPayload): Promise<ParsedDocument> {
    if (this.disposed) return Promise.reject(new Error("Lint worker client is disposed."));
    const worker = this.worker ?? this.startWorker();
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        if (request.kind === "parse") {
          const raw = Uint8Array.from(request.raw);
          worker.postMessage({ id, ...request, raw }, [raw.buffer]);
        } else {
          worker.postMessage({ id, ...request });
        }
        this.armTimer();
      } catch (error) {
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  private startWorker(): Worker {
    const worker = new Worker(this.workerPath);
    this.worker = worker;
    worker.on("message", (response: LintResponse) => {
      if (this.worker !== worker) return;
      const request = this.pending.get(response.id);
      if (!request) return;
      this.pending.delete(response.id);
      this.clearTimer();
      this.armTimer();
      request.resolve(response.document);
    });
    worker.once("error", error => this.failWorker(worker, error));
    worker.once("exit", code => this.failWorker(worker, new Error(`Lint worker exited with code ${code}.`)));
    return worker;
  }

  // The worker handles requests in order, so the timer only covers the oldest pending request.
  private armTimer(): void {
    if (this.timer || this.pending.size === 0) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.stopWorker(new Error(`Lint worker timed out after ${this.timeoutMs} ms.`));
    }, this.timeoutMs);
  }

  private clearTimer(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
  }

  private failWorker(worker: Worker, error: Error): void {
    if (this.worker !== worker) return;
    this.stopWorker(error);
  }

  private stopWorker(error: Error): void {
    const worker = this.worker;
    this.worker = undefined;
    this.clearTimer();
    for (const request of this.pending.values()) request.reject(error);
    this.pending.clear();
    void worker?.terminate();
  }
}
