import * as net from "net";
import * as tls from "tls";
import { domainToASCII, domainToUnicode } from "url";

export const DEFAULT_TLS_PORT = 443;
export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;

export interface HostTarget {
  /** As shown to the user: internationalized names stay in Unicode and are converted when connecting. */
  host: string;
  port: number;
}

export interface FetchChainOptions extends HostTarget {
  /** SNI name and name checked against the certificate; defaults to the host (no SNI for IP addresses). */
  servername?: string;
  timeoutMs?: number;
  /** Trust anchors replacing the default CA store; only used by tests. */
  ca?: string[];
  signal?: AbortSignal;
}

export interface FetchedChain {
  /** DER certificates leaf first, as Node reports the peer chain (the root may come from the local trust store). */
  ders: Buffer[];
  /** Name checked against the leaf's SANs. */
  checkedName: string;
  /** The chain validates against the Node/system CA store. */
  trusted: boolean;
  trustError?: string;
  hostnameMatch: boolean;
  hostnameError?: string;
  protocol?: string;
  cipher?: string;
}

const NON_ASCII = /[^\0-\x7f]/;

/** Punycode form of an internationalized name, as DNS, SNI and certificate SANs carry it; ASCII input is returned as is. */
export function toAsciiHost(name: string): string {
  if (!NON_ASCII.test(name)) return name;
  const ascii = domainToASCII(name);
  if (!ascii) throw new Error(`"${name}" is not a valid host name.`);
  return ascii;
}

/** Parses "host", "host:port", "[v6]:port" or a URL; the port defaults to 443. */
export function parseHostTarget(input: string): HostTarget {
  let text = input.trim();
  if (!text) throw new Error("Enter a host name, for example example.com or example.com:8443.");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    const url = new URL(text);
    text = url.host;
    if (NON_ASCII.test(input) && !text.startsWith("[")) {
      // URL rewrites the host as punycode, or percent-encodes it for schemes such as tls://.
      text = domainToUnicode(decodeURIComponent(url.hostname)) + (url.port && `:${url.port}`);
    }
  }
  const match = net.isIPv6(text) ? [text, text] : /^\[([^\]]+)\](?::(\d+))?$/.exec(text) ?? /^([^:/\s[\]]+)(?::(\d+))?$/.exec(text);
  if (!match) throw new Error(`"${input.trim()}" is not a host[:port].`);
  const port = match[2] === undefined ? DEFAULT_TLS_PORT : Number(match[2]);
  if (port < 1 || port > 65535) throw new Error("The port must be between 1 and 65535.");
  toAsciiHost(match[1]);
  return { host: match[1], port };
}

/**
 * Connects with TLS and returns the peer certificate chain. The connection never fails on an
 * untrusted chain or a name mismatch; both are reported instead, so broken servers can be inspected.
 */
export function fetchCertificateChain(options: FetchChainOptions): Promise<FetchedChain> {
  const { host, port, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS, signal } = options;
  const checkedName = options.servername?.trim() || host;
  const target = `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;

  return new Promise((resolve, reject) => {
    const asciiHost = toAsciiHost(host);
    const asciiName = toAsciiHost(checkedName);
    let settled = false;
    const finish = (error: Error | undefined, result?: FetchedChain): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      if (error) reject(error);
      else resolve(result!);
    };
    const onAbort = (): void => finish(new Error(`Cancelled the connection to ${target}.`));

    const socket = tls.connect({
      host: asciiHost,
      port,
      servername: net.isIP(asciiName) ? undefined : asciiName,
      // Inspection only: no application data is sent or read, and socket.authorized is reported to the user.
      rejectUnauthorized: false,
      ca: options.ca,
      // Name checks run below against the leaf; returning undefined keeps the handshake going.
      checkServerIdentity: () => undefined,
    });
    const timer = setTimeout(() => finish(new Error(`Timed out after ${Math.round(timeoutMs / 1000)} s waiting for a TLS handshake from ${target}.`)), timeoutMs);
    if (signal?.aborted) onAbort();
    signal?.addEventListener("abort", onAbort);

    socket.once("secureConnect", () => {
      const leaf = socket.getPeerCertificate(true);
      if (!leaf || !leaf.raw) {
        finish(new Error(`${target} completed the TLS handshake without sending a certificate.`));
        return;
      }
      const identityError = tls.checkServerIdentity(asciiName, leaf);
      finish(undefined, {
        ders: peerChain(leaf),
        checkedName,
        trusted: socket.authorized,
        trustError: socket.authorized ? undefined : String(socket.authorizationError ?? "unknown error"),
        hostnameMatch: !identityError,
        hostnameError: identityError?.message.replace(asciiName, () => checkedName),
        protocol: socket.getProtocol() ?? undefined,
        cipher: socket.getCipher()?.name,
      });
    });
    socket.once("error", error => finish(describeConnectionError(error as NodeJS.ErrnoException, target)));
    socket.once("close", () => finish(new Error(`${target} closed the connection before the TLS handshake finished; the port may not speak TLS.`)));
  });
}

/** Follows issuerCertificate links; Node points a self-signed root at itself, so stop at the first repeat. */
function peerChain(leaf: tls.DetailedPeerCertificate): Buffer[] {
  const seen = new Set<string>();
  const ders: Buffer[] = [];
  for (let cert: tls.DetailedPeerCertificate | undefined = leaf; cert?.raw && !seen.has(cert.fingerprint256); cert = cert.issuerCertificate) {
    seen.add(cert.fingerprint256);
    ders.push(cert.raw);
  }
  return ders;
}

function describeConnectionError(error: NodeJS.ErrnoException, target: string): Error {
  const host = target.slice(0, target.lastIndexOf(":"));
  const reason = error.message;
  switch (error.code) {
    case "ENOTFOUND":
    case "EAI_AGAIN":
    case "EAI_NONAME":
      return new Error(`Could not resolve ${host} (DNS lookup failed: ${error.code}).`);
    case "ECONNREFUSED":
      return new Error(`Connection to ${target} was refused; nothing is listening on that port.`);
    case "ETIMEDOUT":
    case "ENETUNREACH":
    case "EHOSTUNREACH":
      return new Error(`Could not reach ${target} (${error.code}).`);
    case "ECONNRESET":
      return new Error(`${target} reset the connection during the TLS handshake; the port may not speak TLS or the server rejected the SNI name.`);
  }
  if (error.code === "EPROTO" || error.code?.startsWith("ERR_SSL_") || /wrong version number|packet length too long|unknown protocol/i.test(reason)) {
    return new Error(`${target} did not answer with TLS (${reason.trim()}). Check the port; STARTTLS protocols (SMTP, IMAP, LDAP, Postgres) are not supported.`);
  }
  return new Error(`TLS connection to ${target} failed: ${reason}`);
}

/** What the viewer shows about the connection a fetched chain came from. */
export type ChainConnection = Omit<FetchedChain, "ders"> & HostTarget & { fetchedAt: string };
