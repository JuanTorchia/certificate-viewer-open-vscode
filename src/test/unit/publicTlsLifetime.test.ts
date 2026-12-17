import * as assert from "assert";
import { CertificateInfo } from "../../models/certificate";
import { publicTlsLifetime, sc081MaximumDays } from "../../models/publicTlsLifetime";

suite("SC-081 public TLS lifetime", () => {
  test("uses the effective-date schedule", () => {
    assert.strictEqual(sc081MaximumDays(new Date("2026-03-14T23:59:59Z")), 398);
    assert.strictEqual(sc081MaximumDays(new Date("2026-03-15T00:00:00Z")), 200);
    assert.strictEqual(sc081MaximumDays(new Date("2027-03-15T00:00:00Z")), 100);
    assert.strictEqual(sc081MaximumDays(new Date("2029-03-15T00:00:00Z")), 47);
  });

  for (const [maximumDays, notBefore] of [[398, "2026-03-01"], [200, "2026-03-20"], [100, "2027-03-20"], [47, "2029-03-20"]] as const) {
    test(`counts notBefore and notAfter inclusively at the ${maximumDays}-day limit`, () => {
      const exact = lifetime(notBefore, maximumDays * 86_400 - 1);
      assert.deepStrictEqual([exact.validityDays, exact.maximumDays, exact.compliant], [maximumDays, maximumDays, true]);

      const oneSecondOver = lifetime(notBefore, maximumDays * 86_400);
      assert.deepStrictEqual([oneSecondOver.validityDays, oneSecondOver.maximumDays, oneSecondOver.compliant], [maximumDays + 1, maximumDays, false]);
    });
  }

  test("announces the next reduction from the inclusive duration", () => {
    assert.strictEqual(lifetime("2026-03-20", 100 * 86_400 - 1).nextReduction?.maximumDays, 47);
    assert.strictEqual(lifetime("2026-03-20", 100 * 86_400).nextReduction?.maximumDays, 100);
  });

  test("reports no lifetime when notAfter precedes notBefore", () => {
    assert.strictEqual(lifetime("2026-03-20", -86_400).validityDays, 0);
  });
});

function lifetime(notBefore: string, seconds: number): ReturnType<typeof publicTlsLifetime> {
  const issued = new Date(`${notBefore}T00:00:00Z`);
  return publicTlsLifetime({
    validity: { notBefore: issued, notAfter: new Date(issued.getTime() + seconds * 1000) },
    isCA: false,
    extensions: [],
  } as unknown as CertificateInfo);
}
