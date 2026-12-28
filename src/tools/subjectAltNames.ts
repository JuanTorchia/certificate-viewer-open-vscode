import * as net from "net";
import * as forge from "node-forge";

const { Class } = forge.asn1;
const DNS_NAME_RE = /^(\*\.)?(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const DOTTED_QUAD_RE = /^\d+(?:\.\d+){3}$/;

/** A mistyped IPv4 address such as 10.0.0.256 is not accepted as a DNS name. */
export function isValidDnsName(name: string): boolean {
  return DNS_NAME_RE.test(name) && !DOTTED_QUAD_RE.test(name);
}

/** Splits "a.example, 127.0.0.1 ::1" into DNS names and IP addresses; throws on the first invalid one. */
export function parseIdentifiers(input: string): string[] {
  const values = Array.from(new Set(input.split(/[\s,;]+/).map(value => value.trim().toLowerCase()).filter(Boolean)));
  if (values.length === 0) throw new Error("Enter at least one DNS name, wildcard, or IP address.");
  const invalid = values.find(value => !isIpAddress(value) && !isValidDnsName(value));
  if (invalid) throw new Error(`"${invalid}" is not a valid DNS name, wildcard, or IP address.`);
  return values;
}

/** RFC 5280 §4.2.1.6 GeneralName: iPAddress [7] with the address octets, otherwise dNSName [2]. */
export function generalName(value: string): forge.asn1.Asn1 {
  const ip = isIpAddress(value);
  const content = ip ? ipBytes(value) : Buffer.from(value, "ascii");
  return forge.asn1.create(Class.CONTEXT_SPECIFIC, ip ? 7 : 2, false, content.toString("binary"));
}

/** A zone such as fe80::1%eth0 only has meaning on one host and cannot go in a certificate. */
function isIpAddress(value: string): boolean {
  return net.isIP(value) !== 0 && !value.includes("%");
}

function ipBytes(value: string): Buffer {
  if (net.isIPv4(value)) return Buffer.from(value.split(".").map(Number));
  // The URL parser rewrites an embedded IPv4 part, as in ::ffff:192.0.2.1, as two groups.
  const [left, right] = new URL(`http://[${value}]`).hostname.slice(1, -1).split("::").map(part => part.split(":").filter(Boolean));
  const groups = right ? [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right] : left;
  return Buffer.from(groups.map(group => group.padStart(4, "0")).join(""), "hex");
}
