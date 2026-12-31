import * as forge from "node-forge";
import { SubjectAlternativeName } from "../models/certificate";
import { decodeUtf32be, formatName, nameAttributes } from "./x509Names";

const { Class, Type } = forge.asn1;

const OTHER_NAMES: Record<string, string> = {
  "1.3.6.1.4.1.311.20.2.3": "UPN",
  "1.3.6.1.4.1.311.25.1": "NTDS Replication",
  "1.3.6.1.5.2.2": "KRB5PrincipalName",
  "1.3.6.1.5.5.7.8.9": "SmtpUTF8Mailbox",
};

const LABELS: Record<SubjectAlternativeName["type"], string> = {
  dns: "DNS", ip: "IP", email: "email", uri: "URI", otherName: "otherName", dirName: "DirName", rid: "RID", unknown: "unknown",
};

const NUMERIC_STRING = 18;
const VISIBLE_STRING = 26;
const GENERAL_STRING = 27;
const UNIVERSAL_STRING = 28;

/** Reads the DER GeneralNames of a subject or issuer alternative name extension; undefined when it is malformed. */
export function parseGeneralNames(der: string): SubjectAlternativeName[] | undefined {
  try {
    const root = forge.asn1.fromDer(forge.util.createBuffer(der));
    return Array.isArray(root.value) ? (root.value as forge.asn1.Asn1[]).map(parseGeneralName).filter(name => name.value) : undefined;
  } catch {
    return undefined;
  }
}

/** RFC 5280 §4.2.1.6 GeneralName. A name that cannot be decoded is shown as DER, never dropped. */
export function parseGeneralName(node: forge.asn1.Asn1): SubjectAlternativeName {
  if (node.tagClass === Class.CONTEXT_SPECIFIC) {
    try {
      switch (node.type) {
        case 0: return { type: "otherName", value: otherName(node) };
        case 1: return { type: "email", value: primitive(node) };
        case 2: return { type: "dns", value: primitive(node) };
        case 4: return { type: "dirName", value: formatName(nameAttributes((node.value as forge.asn1.Asn1[])[0])) || "(empty)" };
        case 6: return { type: "uri", value: primitive(node) };
        case 7: return { type: "ip", value: binaryToIp(primitive(node)) };
        case 8: return { type: "rid", value: forge.asn1.derToOid(primitive(node)) };
      }
    } catch { /* shown as DER */ }
  }
  return { type: "unknown", value: derHex(node) };
}

export function generalNameText(name: SubjectAlternativeName): string {
  return `${LABELS[name.type]}:${name.value}`;
}

export function binaryToIp(value: string): string {
  const bytes = Buffer.from(value, "binary");
  if (bytes.length === 4) return Array.from(bytes).join(".");
  if (bytes.length === 16) {
    const groups: string[] = [];
    for (let i = 0; i < bytes.length; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
    return groups.join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
  }
  return bytes.toString("hex").toUpperCase();
}

/** OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY } */
function otherName(node: forge.asn1.Asn1): string {
  const [oidNode, wrapper] = node.value as forge.asn1.Asn1[];
  const oid = forge.asn1.derToOid(primitive(oidNode));
  const inner = (wrapper.value as forge.asn1.Asn1[])[0];
  return `${OTHER_NAMES[oid] ? `${OTHER_NAMES[oid]} (${oid})` : oid}: ${stringValue(inner) ?? derHex(inner)}`;
}

function stringValue(node: forge.asn1.Asn1): string | undefined {
  if (node.tagClass !== Class.UNIVERSAL || typeof node.value !== "string") return undefined;
  switch (node.type as number) {
    case Type.UTF8: return Buffer.from(node.value, "binary").toString("utf8");
    case UNIVERSAL_STRING: return decodeUtf32be(Buffer.from(node.value, "binary"));
    // forge has already decoded BMPString to text.
    case Type.BMPSTRING: case Type.PRINTABLESTRING: case Type.IA5STRING: case NUMERIC_STRING: case VISIBLE_STRING: case GENERAL_STRING: return node.value;
    default: return undefined;
  }
}

function primitive(node: forge.asn1.Asn1): string {
  if (typeof node.value !== "string") throw new Error("Expected a primitive ASN.1 value.");
  return node.value;
}

function derHex(node: forge.asn1.Asn1): string {
  return `DER:${Buffer.from(forge.asn1.toDer(node).getBytes(), "binary").toString("hex").toUpperCase()}`;
}
