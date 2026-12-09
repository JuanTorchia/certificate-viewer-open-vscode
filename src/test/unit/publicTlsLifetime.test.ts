import * as assert from "assert";
import { sc081MaximumDays } from "../../models/publicTlsLifetime";

suite("SC-081 public TLS lifetime", () => {
  test("uses the effective-date schedule", () => {
    assert.strictEqual(sc081MaximumDays(new Date("2026-03-14T23:59:59Z")), 398);
    assert.strictEqual(sc081MaximumDays(new Date("2026-03-15T00:00:00Z")), 200);
    assert.strictEqual(sc081MaximumDays(new Date("2027-03-15T00:00:00Z")), 100);
    assert.strictEqual(sc081MaximumDays(new Date("2029-03-15T00:00:00Z")), 47);
  });
});
