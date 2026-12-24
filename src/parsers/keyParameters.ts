import * as forge from "node-forge";
import { KeyParameters } from "../models/parsedDocument";
import { PemBlock } from "./pemParser";

const PARAMETER_PEM_TYPES: Record<string, KeyParameters["algorithm"]> = {
  "DH PARAMETERS": "DH",
  "X9.42 DH PARAMETERS": "DH",
  "DSA PARAMETERS": "DSA",
  "EC PARAMETERS": "EC",
};
const CURVE_NAMES: Record<string, string> = {
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521",
  "1.3.132.0.10": "secp256k1",
};

/** Describes a file that holds only DH, DSA or EC parameters (`openssl dhparam`, `dsaparam`, `ecparam`). */
export function parseKeyParameters(blocks: PemBlock[]): KeyParameters[] | undefined {
  if (blocks.length === 0 || !blocks.every(block => block.type in PARAMETER_PEM_TYPES)) return undefined;
  return blocks.map(block => {
    const algorithm = PARAMETER_PEM_TYPES[block.type];
    const root = forge.asn1.fromDer(Buffer.from(block.base64, "base64").toString("binary"));
    return { algorithm, display: `${algorithm} parameters, ${algorithm === "EC" ? curveName(root) : `${primeBits(root)} bit`}` };
  });
}

/** DHParameter (PKCS#3), DomainParameters (X9.42) and Dss-Parms (RFC 3279) are a SEQUENCE that starts with the prime p. */
function primeBits(root: forge.asn1.Asn1): number {
  const prime = Array.isArray(root.value) ? (root.value as forge.asn1.Asn1[])[0] : undefined;
  if (prime?.type !== forge.asn1.Type.INTEGER || typeof prime.value !== "string") throw new Error("Parameters do not start with a prime.");
  return BigInt(`0x${Buffer.from(prime.value, "binary").toString("hex")}`).toString(2).length;
}

function curveName(root: forge.asn1.Asn1): string {
  if (root.type !== forge.asn1.Type.OID || typeof root.value !== "string") return "explicit curve";
  const oid = forge.asn1.derToOid(root.value);
  return CURVE_NAMES[oid] ?? `curve ${oid}`;
}
