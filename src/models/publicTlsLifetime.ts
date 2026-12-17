import { CertificateInfo } from "./certificate";

export interface PublicTlsLifetimeInfo {
  publicWebPki: boolean;
  validityDays: number;
  maximumDays: number;
  compliant: boolean;
  renewBefore: Date;
  nextReduction?: { effective: Date; maximumDays: number };
}

const DAY_SECONDS = 86_400;
const MARCH_2026 = Date.parse("2026-03-15T00:00:00Z");
const MARCH_2027 = Date.parse("2027-03-15T00:00:00Z");
const MARCH_2029 = Date.parse("2029-03-15T00:00:00Z");

export function sc081MaximumDays(issued: Date | number): number {
  const time = typeof issued === "number" ? issued : issued.getTime();
  if (time < MARCH_2026) return 398;
  if (time < MARCH_2027) return 200;
  if (time < MARCH_2029) return 100;
  return 47;
}

/**
 * Baseline Requirements "Validity Period" (section 1.6.1, from RFC 5280): notBefore through notAfter, inclusive.
 * Section 6.3.2 counts any time beyond a multiple of 86,400 seconds as an additional day.
 */
function validitySeconds(cert: CertificateInfo): number {
  return Math.max(0, (cert.validity.notAfter.getTime() - cert.validity.notBefore.getTime()) / 1000 + 1);
}

export function publicTlsLifetime(cert: CertificateInfo): PublicTlsLifetimeInfo {
  const issued = cert.validity.notBefore.getTime();
  const expires = cert.validity.notAfter.getTime();
  const duration = Math.max(0, expires - issued);
  const validityDays = Math.ceil(validitySeconds(cert) / DAY_SECONDS);
  const maximumDays = sc081MaximumDays(issued);
  const nextReduction = [
    { effective: new Date(MARCH_2026), maximumDays: 200 },
    { effective: new Date(MARCH_2027), maximumDays: 100 },
    { effective: new Date(MARCH_2029), maximumDays: 47 },
  ].find(reduction => reduction.effective.getTime() > issued && validityDays > reduction.maximumDays);
  return {
    publicWebPki: isPublicTlsSubscriber(cert),
    validityDays,
    maximumDays,
    compliant: validityDays <= maximumDays,
    renewBefore: new Date(issued + Math.floor(duration * 2 / 3)),
    nextReduction,
  };
}

/**
 * CA/Browser Forum Baseline Requirements "Short-lived Subscriber Certificate" (section 1.6.1): validity
 * period of at most 10 days when issued before 2026-03-15 and at most 7 days from then on. Such certificates
 * are exempt from carrying OCSP or CRL pointers.
 */
export function isShortLivedSubscriber(cert: CertificateInfo): boolean {
  if (cert.isCA) return false;
  const issued = cert.validity.notBefore.getTime();
  return validitySeconds(cert) <= (issued < MARCH_2026 ? 10 : 7) * DAY_SECONDS;
}

/** Conservative WebPKI detection: CT-logged, non-CA TLS certificate. */
export function isPublicTlsSubscriber(cert: CertificateInfo): boolean {
  if (cert.isCA || !cert.extensions.some(extension => extension.oid === "1.3.6.1.4.1.11129.2.4.2")) return false;
  const tlsPurpose = cert.extendedKeyUsage.length === 0 || cert.extendedKeyUsage.some(value =>
    ["serverAuth", "1.3.6.1.5.5.7.3.1", "anyExtendedKeyUsage", "2.5.29.37.0"].includes(value)
  );
  return tlsPurpose && cert.subjectAltNames.some(name => name.type === "dns");
}
