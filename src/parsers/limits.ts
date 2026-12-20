export const MAX_INPUT_BYTES = 5 * 1024 * 1024;
// Large CAs publish CRLs of several MB (DigiCert G2 TLS RSA: 9.9 MB, 262k entries); they parse in about 0.5 s.
export const MAX_CRL_INPUT_BYTES = 20 * 1024 * 1024;
// System trust bundles hold 100-450 certificates (Mozilla/curl 113+, JDK cacerts 145, Windows roots ~450).
export const MAX_PEM_BLOCKS = 1000;
export const MAX_PEM_BLOCK_CHARS = 256 * 1024;
export const MAX_CERTIFICATES = 1000;
/** Maximum iterations accepted per synchronous PKCS#12 MAC, PBE, or PBKDF2 operation. */
export const MAX_PKCS12_KDF_ITERATIONS = 100_000;

export function assertWithinInputLimit(byteLength: number, label: string, maximum: number = MAX_INPUT_BYTES): void {
  if (byteLength > maximum) {
    throw new Error(`${label} is ${byteLength} bytes; CertView refuses to parse files larger than ${maximum} bytes.`);
  }
}

export function maxInputBytesFor(filename: string): number {
  return filename.toLowerCase().endsWith(".crl") ? MAX_CRL_INPUT_BYTES : MAX_INPUT_BYTES;
}
