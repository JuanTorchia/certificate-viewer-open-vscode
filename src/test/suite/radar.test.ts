import * as assert from "assert";
import * as vscode from "vscode";
import { RadarScanResult } from "../../radar/radarScanner";

suite("Certificate Radar view", () => {
  test("the rescan command scans and returns a result", async () => {
    const result = await vscode.commands.executeCommand<RadarScanResult>("certview.radar.rescan");
    assert.ok(result, "rescan returned nothing");
    assert.ok(Array.isArray(result.files));
    assert.strictEqual(typeof result.scanned, "number");
  });

  test("the Radar view can be focused", async () => {
    await vscode.commands.executeCommand("certview.radar.focus");
  });
});
