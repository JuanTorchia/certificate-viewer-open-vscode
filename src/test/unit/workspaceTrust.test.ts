import * as assert from "assert";
import * as fs from "fs";
import * as path from "path";
import type * as vscode from "vscode";
import { RemoteHostsController } from "../../radar/remoteHosts";

const REPO_ROOT = path.resolve(__dirname, "../../..");

const disposable = { dispose: (): void => undefined };

function fakeVscode(isTrusted: boolean, onScan: () => void): typeof vscode {
  const event = (): vscode.Disposable => disposable;
  return {
    StatusBarAlignment: { Left: 1 },
    ProgressLocation: { Notification: 15 },
    languages: { createDiagnosticCollection: () => ({ set: () => undefined, delete: () => undefined, dispose: () => undefined }) },
    window: {
      createStatusBarItem: () => ({ dispose: () => undefined }),
      withProgress: () => { onScan(); return new Promise(() => undefined); },
    },
    commands: { registerCommand: () => disposable },
    workspace: {
      isTrusted,
      onDidOpenTextDocument: event,
      onDidChangeTextDocument: event,
      createFileSystemWatcher: () => ({ ...disposable, onDidChange: event, onDidCreate: event, onDidDelete: event }),
      findFiles: async () => [{ fsPath: "/ws/certview-hosts.yaml" }],
      fs: { readFile: async () => Buffer.from("hosts:\n  - example.com:443\n") },
      getConfiguration: () => ({ get: (key: string, fallback: unknown) => key === "scanOnStartup" ? true : fallback }),
    },
  } as unknown as typeof vscode;
}

async function startupScanRuns(isTrusted: boolean): Promise<boolean> {
  let scanned = false;
  const context = { subscriptions: [] as vscode.Disposable[] } as unknown as vscode.ExtensionContext;
  RemoteHostsController.register(context, fakeVscode(isTrusted, () => { scanned = true; }));
  await new Promise(resolve => setTimeout(resolve, 20));
  return scanned;
}

suite("Workspace Trust", () => {
  test("manifest supports untrusted workspaces in limited mode and restricts the startup host scan setting", () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf-8"));
    const untrusted = manifest.capabilities?.untrustedWorkspaces;
    assert.strictEqual(untrusted?.supported, "limited");
    assert.ok(untrusted.description);
    assert.deepStrictEqual(untrusted.restrictedConfigurations, ["certview.remoteHosts.scanOnStartup"]);
    for (const key of untrusted.restrictedConfigurations) assert.ok(manifest.contributes.configuration.properties[key], key);
  });

  test("the startup host scan runs only in trusted workspaces", async () => {
    assert.strictEqual(await startupScanRuns(true), true);
    assert.strictEqual(await startupScanRuns(false), false);
  });
});
