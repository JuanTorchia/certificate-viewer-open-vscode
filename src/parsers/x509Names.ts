import * as forge from "node-forge";
import { CertificateSubject } from "../models/certificate";

export interface NameAttribute {
  type?: string;
  name?: string;
  shortName?: string;
  value?: unknown;
  valueTagClass?: number;
}

const UNIVERSAL_STRING = 28;

/** forge decodes BMPString but leaves other values as raw DER octets: decode UTF8String and UniversalString. */
export function attributeText(attr: NameAttribute): string {
  const value = String(attr.value ?? "");
  switch (attr.valueTagClass) {
    case forge.asn1.Type.UTF8: return Buffer.from(value, "binary").toString("utf8");
    case UNIVERSAL_STRING: return decodeUtf32be(Buffer.from(value, "binary"));
    default: return value;
  }
}

/** Reads a DER Name (RDNSequence) as attributes with decoded text values. */
export function nameAttributes(name: forge.asn1.Asn1): NameAttribute[] {
  const rdnAttributesAsArray = (forge.pki as unknown as { RDNAttributesAsArray: (rdn: forge.asn1.Asn1) => NameAttribute[] }).RDNAttributesAsArray;
  return rdnAttributesAsArray(name).map(({ valueTagClass, ...attr }) => ({ ...attr, value: attributeText({ ...attr, valueTagClass }) }));
}

export function subjectFromAttributes(attributes: NameAttribute[]): CertificateSubject {
  const result: CertificateSubject = {};
  const commonNames: string[] = [];
  for (const attr of attributes) {
    // Raw forge attributes still carry their string tag; nameAttributes() output is already text.
    const value = attr.valueTagClass === undefined ? String(attr.value ?? "") : attributeText(attr);
    switch (attr.type ?? attr.name) {
      case "2.5.4.3": case "commonName": commonNames.push(value); break;
      case "2.5.4.10": case "organizationName": (result.organization ??= []).push(value); break;
      case "2.5.4.11": case "organizationalUnitName": (result.organizationalUnit ??= []).push(value); break;
      case "2.5.4.6": case "countryName": (result.country ??= []).push(value); break;
      case "2.5.4.8": case "stateOrProvinceName": (result.state ??= []).push(value); break;
      case "2.5.4.7": case "localityName": (result.locality ??= []).push(value); break;
      case "1.2.840.113549.1.9.1": case "emailAddress": (result.emailAddress ??= []).push(value); break;
    }
  }
  // RFC 6125 §6.4.4: the most specific (last) CN is the one used for identity.
  if (commonNames.length) result.commonName = commonNames[commonNames.length - 1];
  if (commonNames.length > 1) result.commonNames = commonNames;
  return result;
}

/** One-line distinguished name in the order the certificate stores it. */
export function formatName(attributes: NameAttribute[]): string {
  return attributes.map(attr => `${attr.shortName ?? attr.name ?? attr.type ?? "OID"}=${attr.value}`).join(", ");
}

export function decodeUtf32be(bytes: Buffer): string {
  let text = "";
  for (let i = 0; i + 4 <= bytes.length; i += 4) text += String.fromCodePoint(bytes.readUInt32BE(i));
  return text;
}
