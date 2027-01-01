import * as forge from "node-forge";
import { CertificateSubject } from "../models/certificate";

const { Class, Type } = forge.asn1;
const NUMERIC_STRING = 18;
const TELETEX_STRING = 20;
const VISIBLE_STRING = 26;
const GENERAL_STRING = 27;
const UNIVERSAL_STRING = 28;

export interface NameAttribute {
  oid: string;
  value: string;
}

/** Attribute types by OID: the keyword of a one-line name and the label in the viewer. */
const ATTRIBUTE_TYPES: Record<string, { keyword: string; label: string }> = {
  "2.5.4.3": { keyword: "CN", label: "Common Name" },
  "2.5.4.4": { keyword: "surname", label: "Surname" },
  "2.5.4.5": { keyword: "serialNumber", label: "Serial Number" },
  "2.5.4.6": { keyword: "C", label: "Country" },
  "2.5.4.7": { keyword: "L", label: "Locality" },
  "2.5.4.8": { keyword: "ST", label: "State" },
  "2.5.4.9": { keyword: "street", label: "Street Address" },
  "2.5.4.10": { keyword: "O", label: "Organization" },
  "2.5.4.11": { keyword: "OU", label: "Org. Unit" },
  "2.5.4.12": { keyword: "title", label: "Title" },
  "2.5.4.13": { keyword: "description", label: "Description" },
  "2.5.4.15": { keyword: "businessCategory", label: "Business Category" },
  "2.5.4.16": { keyword: "postalAddress", label: "Postal Address" },
  "2.5.4.17": { keyword: "postalCode", label: "Postal Code" },
  "2.5.4.18": { keyword: "postOfficeBox", label: "Post Office Box" },
  "2.5.4.20": { keyword: "telephoneNumber", label: "Telephone Number" },
  "2.5.4.41": { keyword: "name", label: "Name" },
  "2.5.4.42": { keyword: "givenName", label: "Given Name" },
  "2.5.4.43": { keyword: "initials", label: "Initials" },
  "2.5.4.44": { keyword: "generationQualifier", label: "Generation Qualifier" },
  "2.5.4.45": { keyword: "x500UniqueIdentifier", label: "Unique Identifier" },
  "2.5.4.46": { keyword: "dnQualifier", label: "DN Qualifier" },
  "2.5.4.65": { keyword: "pseudonym", label: "Pseudonym" },
  "2.5.4.97": { keyword: "organizationIdentifier", label: "Organization Identifier" },
  "0.9.2342.19200300.100.1.1": { keyword: "UID", label: "User ID" },
  "0.9.2342.19200300.100.1.3": { keyword: "mail", label: "Mail" },
  "0.9.2342.19200300.100.1.25": { keyword: "DC", label: "Domain Component" },
  "1.2.840.113549.1.9.1": { keyword: "E", label: "Email" },
  "1.2.840.113549.1.9.2": { keyword: "unstructuredName", label: "Unstructured Name" },
  "1.2.840.113549.1.9.8": { keyword: "unstructuredAddress", label: "Unstructured Address" },
  "1.3.6.1.4.1.311.60.2.1.1": { keyword: "jurisdictionL", label: "Jurisdiction Locality" },
  "1.3.6.1.4.1.311.60.2.1.2": { keyword: "jurisdictionST", label: "Jurisdiction State" },
  "1.3.6.1.4.1.311.60.2.1.3": { keyword: "jurisdictionC", label: "Jurisdiction Country" },
};

/** Reads a DER Name (RDNSequence) as attributes with decoded text values; a value that is not text is shown as DER. */
export function nameAttributes(name: forge.asn1.Asn1): NameAttribute[] {
  return (name.value as forge.asn1.Asn1[]).flatMap(rdn => rdn.value as forge.asn1.Asn1[]).map(attribute => {
    const [type, value] = attribute.value as forge.asn1.Asn1[];
    return { oid: forge.asn1.derToOid(type.value as string), value: stringValue(value) ?? derHex(value) };
  });
}

export function subjectFromAttributes(attributes: NameAttribute[]): CertificateSubject {
  const result: CertificateSubject = {};
  const commonNames: string[] = [];
  for (const { oid, value } of attributes) {
    switch (oid) {
      case "2.5.4.3": commonNames.push(value); break;
      case "2.5.4.10": (result.organization ??= []).push(value); break;
      case "2.5.4.11": (result.organizationalUnit ??= []).push(value); break;
      case "2.5.4.6": (result.country ??= []).push(value); break;
      case "2.5.4.8": (result.state ??= []).push(value); break;
      case "2.5.4.7": (result.locality ??= []).push(value); break;
      case "1.2.840.113549.1.9.1": (result.emailAddress ??= []).push(value); break;
      default: {
        const others = result.otherAttributes ??= [];
        const existing = others.find(other => other.oid === oid);
        if (existing) existing.values.push(value);
        else others.push({ oid, keyword: ATTRIBUTE_TYPES[oid]?.keyword ?? oid, label: ATTRIBUTE_TYPES[oid]?.label ?? oid, values: [value] });
      }
    }
  }
  // RFC 6125 §6.4.4: the most specific (last) CN is the one used for identity.
  if (commonNames.length) result.commonName = commonNames[commonNames.length - 1];
  if (commonNames.length > 1) result.commonNames = commonNames;
  return result;
}

/** One-line distinguished name in the order the certificate stores it. */
export function formatName(attributes: NameAttribute[]): string {
  return attributes.map(({ oid, value }) => `${ATTRIBUTE_TYPES[oid]?.keyword ?? oid}=${value}`).join(", ");
}

/** The text of an ASN.1 string value, or undefined for other types. */
export function stringValue(node: forge.asn1.Asn1): string | undefined {
  if (node.tagClass !== Class.UNIVERSAL || typeof node.value !== "string") return undefined;
  switch (node.type as number) {
    case Type.UTF8: return Buffer.from(node.value, "binary").toString("utf8");
    case UNIVERSAL_STRING: return decodeUtf32be(Buffer.from(node.value, "binary"));
    // forge has already decoded BMPString to text; TeletexString is Latin-1 in practice.
    case Type.BMPSTRING: case Type.PRINTABLESTRING: case Type.IA5STRING: case NUMERIC_STRING: case TELETEX_STRING: case VISIBLE_STRING: case GENERAL_STRING: return node.value;
    default: return undefined;
  }
}

export function derHex(node: forge.asn1.Asn1): string {
  return `DER:${Buffer.from(forge.asn1.toDer(node).getBytes(), "binary").toString("hex").toUpperCase()}`;
}

function decodeUtf32be(bytes: Buffer): string {
  let text = "";
  for (let i = 0; i + 4 <= bytes.length; i += 4) text += String.fromCodePoint(bytes.readUInt32BE(i));
  return text;
}
