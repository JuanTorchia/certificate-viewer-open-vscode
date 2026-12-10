#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");

const REPO_ROOT = path.resolve(__dirname, "..");
const DEFAULT_OPTIONS = {
  concurrency: 8,
  timeoutMs: 10000,
  retries: 2,
  retryBaseMs: 1000,
  maxRetryDelayMs: 5000,
};
const REQUEST_HEADERS = {
  "User-Agent": "CertView-external-link-check/1.0 (+https://github.com/JuanTorchia/certificate-viewer-open-vscode)",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
};
const DEFAULT_SOURCE_ENTRIES = [
  "README.md",
  "CHANGELOG.md",
  "ROADMAP.md",
  "SECURITY.md",
  "CONTRIBUTING.md",
  "CODE_OF_CONDUCT.md",
  "AGENTS.md",
  ".github",
  "docs",
  "examples",
  "catalog",
  "scripts/corpus/README.md",
  "package.json",
];
const USAGE = [
  "Usage: node scripts/check-external-links.cjs [options]",
  "",
  "Options:",
  "  --root <path>          Scan a file or directory instead of the default documentation set.",
  "                         Can be repeated. The deliberately broken fixture uses this.",
  "  --concurrency <n>      Maximum concurrent requests (default 8, maximum 32).",
  "  --timeout-ms <n>       Per-request timeout in milliseconds (default 10000).",
  "  --retries <n>          Retries after the first attempt for temporary failures (default 2).",
  "  --verbose              List ignored references and why they were ignored.",
  "  --help                 Show this help.",
  "",
  "Exit codes: 0 = all links passed, 1 = at least one link failed, 2 = checker or configuration error.",
].join("\n");

function isSupportedSource(file) {
  return file.endsWith(".md") || path.basename(file) === "package.json";
}

function addSource(target, files) {
  const stat = fs.statSync(target);
  if (stat.isFile()) {
    if (isSupportedSource(target)) files.push(target);
    return;
  }
  const entries = fs.readdirSync(target, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if ([".git", "node_modules", "out", "build", ".vscode-test"].includes(entry.name)) continue;
    addSource(path.join(target, entry.name), files);
  }
}

function uniqueSorted(files) {
  return [...new Set(files)].sort((a, b) => a.localeCompare(b));
}

function collectDefaultSources(repoRoot = REPO_ROOT) {
  const files = [];
  for (const entry of DEFAULT_SOURCE_ENTRIES) {
    const target = path.join(repoRoot, entry);
    if (!fs.existsSync(target)) {
      throw new Error(`Default documentation source is missing: ${entry}`);
    }
    addSource(target, files);
  }
  return uniqueSorted(files);
}

function collectRootSources(roots) {
  const files = [];
  for (const root of roots) {
    const target = path.resolve(root);
    if (!fs.existsSync(target)) {
      throw new Error(`Link-check root does not exist: ${root}`);
    }
    addSource(target, files);
  }
  return uniqueSorted(files);
}

function maskInlineCode(line) {
  const chars = line.split("");
  let index = 0;
  while (index < line.length) {
    if (line[index] !== "`") {
      index += 1;
      continue;
    }
    let runLength = 0;
    while (index + runLength < line.length && line[index + runLength] === "`") runLength += 1;
    let search = index + runLength;
    let close = -1;
    while (search < line.length) {
      const candidate = line.indexOf("`", search);
      if (candidate === -1) break;
      let candidateLength = 0;
      while (candidate + candidateLength < line.length && line[candidate + candidateLength] === "`") candidateLength += 1;
      if (candidateLength === runLength) {
        close = candidate;
        break;
      }
      search = candidate + candidateLength;
    }
    if (close === -1) {
      index += runLength;
      continue;
    }
    for (let i = index; i < close + runLength; i += 1) chars[i] = " ";
    index = close + runLength;
  }
  return chars.join("");
}

function maskHtmlComments(line, state) {
  let masked = line;
  while (true) {
    if (state.open) {
      const end = masked.indexOf("-->");
      if (end === -1) return " ".repeat(masked.length);
      masked = " ".repeat(end + 3) + masked.slice(end + 3);
      state.open = false;
    }
    const start = masked.indexOf("<!--");
    if (start === -1) return masked;
    const end = masked.indexOf("-->", start + 4);
    if (end === -1) {
      state.open = true;
      return masked.slice(0, start) + " ".repeat(masked.length - start);
    }
    masked = masked.slice(0, start) + " ".repeat(end + 3 - start) + masked.slice(end + 3);
  }
}

function decodeMarkdownTarget(raw) {
  return raw.replace(/\\([()])/g, "$1").replace(/&amp;/gi, "&").trim();
}

function findInlineMarkdownLinks(line) {
  const found = [];
  for (let closeBracket = 0; closeBracket < line.length - 1; closeBracket += 1) {
    if (line[closeBracket] !== "]" || line[closeBracket + 1] !== "(") continue;
    const openBracket = line.lastIndexOf("[", closeBracket - 1);
    if (openBracket === -1) continue;
    let cursor = closeBracket + 2;
    while (cursor < line.length && /\s/.test(line[cursor])) cursor += 1;
    if (cursor >= line.length) continue;
    let rawTarget;
    let afterTarget;
    if (line[cursor] === "<") {
      const end = line.indexOf(">", cursor + 1);
      if (end === -1) continue;
      rawTarget = line.slice(cursor + 1, end);
      afterTarget = end + 1;
    } else {
      const start = cursor;
      let depth = 0;
      while (cursor < line.length) {
        const character = line[cursor];
        if (character === "\\") {
          cursor += 2;
          continue;
        }
        if (character === "(") {
          depth += 1;
          cursor += 1;
          continue;
        }
        if (character === ")") {
          if (depth === 0) break;
          depth -= 1;
          cursor += 1;
          continue;
        }
        if (character === " " || character === "\t") break;
        cursor += 1;
      }
      rawTarget = line.slice(start, cursor);
      afterTarget = cursor;
    }
    if (!rawTarget) continue;
    let endCursor = afterTarget;
    while (endCursor < line.length && /\s/.test(line[endCursor])) endCursor += 1;
    if (endCursor < line.length && line[endCursor] !== ")") {
      const quote = line[endCursor];
      if (quote !== '"' && quote !== "'" && quote !== "(") continue;
      const closingQuote = quote === "(" ? ")" : quote;
      const quoteEnd = line.indexOf(closingQuote, endCursor + 1);
      if (quoteEnd === -1) continue;
      endCursor = quoteEnd + 1;
      while (endCursor < line.length && /\s/.test(line[endCursor])) endCursor += 1;
    }
    if (line[endCursor] !== ")") continue;
    const isImage = openBracket > 0 && line[openBracket - 1] === "!";
    found.push({
      raw: decodeMarkdownTarget(rawTarget),
      index: openBracket,
      kind: isImage ? "markdown-image" : "markdown-link",
    });
    closeBracket = endCursor;
  }
  return found;
}

function extractLinks(markdown) {
  const links = [];
  const lines = markdown.split(/\r?\n/);
  const commentState = { open: false };
  let fence = null;
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const original = lines[lineIndex];
    const fenceMatch = original.match(/^ {0,3}(`{3,}|~{3,})(.*)$/);
    if (fence) {
      if (fenceMatch && fenceMatch[1][0] === fence.character && fenceMatch[1].length >= fence.length) {
        fence = null;
      }
      continue;
    }
    if (fenceMatch) {
      fence = { character: fenceMatch[1][0], length: fenceMatch[1].length };
      continue;
    }
    let line = maskInlineCode(original);
    line = maskHtmlComments(line, commentState);

    for (const link of findInlineMarkdownLinks(line)) {
      if (/^https?:\/\//i.test(link.raw)) {
        links.push({ url: link.raw, line: lineIndex + 1, kind: link.kind, index: link.index });
      }
    }

    const reference = line.match(/^\s{0,3}\[([^\]]+)\]:\s*(?:<([^>]+)>|(\S+))/);
    if (reference) {
      const raw = reference[2] || reference[3];
      if (/^https?:\/\//i.test(raw)) {
        links.push({ url: decodeMarkdownTarget(raw), line: lineIndex + 1, kind: "markdown-reference", index: reference.index || 0 });
      }
    }

    for (const match of line.matchAll(/<(https?:\/\/[^>\s]+)>/gi)) {
      const before = line.slice(0, match.index);
      if (/\]\(\s*$/.test(before)) continue;
      links.push({ url: decodeMarkdownTarget(match[1]), line: lineIndex + 1, kind: "autolink", index: match.index || 0 });
    }

    for (const tag of line.matchAll(/<(a|img)\b[^>]*>/gi)) {
      for (const attribute of tag[0].matchAll(/\b(href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) {
        const raw = attribute[2] ?? attribute[3] ?? attribute[4];
        if (raw && /^https?:\/\//i.test(raw)) {
          links.push({
            url: decodeMarkdownTarget(raw),
            line: lineIndex + 1,
            kind: tag[1].toLowerCase() === "img" ? "html-image" : "html-link",
            index: tag.index || 0,
          });
        }
      }
    }
  }
  return links.sort((a, b) => a.line - b.line || a.index - b.index);
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function extractPackageJsonLinks(file) {
  const raw = fs.readFileSync(file, "utf8");
  const data = JSON.parse(raw);
  const values = [];
  const walk = value => {
    if (typeof value === "string") {
      values.push(value);
    } else if (Array.isArray(value)) {
      value.forEach(walk);
    } else if (value && typeof value === "object") {
      Object.values(value).forEach(walk);
    }
  };
  walk(data);
  const links = [];
  for (const value of values) {
    for (const match of value.matchAll(/https?:\/\/[^\s"'<>\\]+/g)) {
      const valueIndex = raw.indexOf(value);
      const urlIndex = valueIndex === -1 ? -1 : valueIndex + (match.index || 0);
      links.push({
        url: match[0],
        line: urlIndex === -1 ? 1 : lineNumberAt(raw, urlIndex),
        kind: "package-json",
        index: urlIndex,
      });
    }
  }
  return links;
}

function isIgnoredIpv4(address) {
  const parts = address.split(".").map(Number);
  if (parts.length !== 4 || parts.some(part => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c] = parts;
  return a === 0
    || a === 10
    || a === 127
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 0 && c === 0)
    || (a === 192 && b === 0 && c === 2)
    || (a === 192 && b === 168)
    || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113)
    || a >= 224;
}

function isIgnoredIpv6(address) {
  const value = address.toLowerCase().split("%")[0];
  if (value === "::" || value === "::1") return true;
  if (/^f[cd][0-9a-f]{0,2}:/.test(value)) return true;
  if (/^fe[89ab][0-9a-f]?:/.test(value)) return true;
  if (/^2001:db8(:|$)/.test(value)) return true;
  if (value.startsWith("::ffff:")) {
    const mapped = value.slice("::ffff:".length);
    if (net.isIP(mapped) === 4 && isIgnoredIpv4(mapped)) return true;
    const hexMapped = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const high = Number.parseInt(hexMapped[1], 16);
      const low = Number.parseInt(hexMapped[2], 16);
      const ipv4 = `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
      if (isIgnoredIpv4(ipv4)) return true;
    }
  }
  return false;
}

function isIgnoredUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ignored: false };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ignored: true, reason: "non-HTTP URL" };
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    return { ignored: true, reason: "localhost" };
  }
  const reservedDomains = ["example.com", "example.net", "example.org"];
  if (reservedDomains.some(domain => hostname === domain || hostname.endsWith(`.${domain}`))) {
    return { ignored: true, reason: "reserved example domain" };
  }
  if (/\.(example|test|invalid)$/.test(hostname)) {
    return { ignored: true, reason: "reserved example TLD" };
  }
  const bareHostname = hostname.replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(bareHostname);
  if (ipVersion === 4 && isIgnoredIpv4(bareHostname)) {
    return { ignored: true, reason: "private, loopback, or documentation IPv4 address" };
  }
  if (ipVersion === 6 && isIgnoredIpv6(bareHostname)) {
    return { ignored: true, reason: "private, loopback, or documentation IPv6 address" };
  }
  return { ignored: false };
}

function classifyStatus(status) {
  if (status >= 200 && status < 400) return "ok";
  if (status === 408 || status === 425 || status === 429) return "temporary";
  if (status >= 500 && status < 600) return "temporary";
  return "permanent";
}

function getRetryAfterMs(response) {
  const header = response && response.headers && typeof response.headers.get === "function"
    ? response.headers.get("retry-after")
    : undefined;
  if (!header) return 0;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000;
  const date = Date.parse(header);
  if (Number.isFinite(date)) return Math.max(0, date - Date.now());
  return 0;
}

function retryDelayMs(attempt, retryAfter, options) {
  const backoff = options.retryBaseMs * 2 ** (attempt - 1);
  const requested = Number.isFinite(retryAfter) ? retryAfter : 0;
  return Math.min(options.maxRetryDelayMs, Math.max(backoff, requested));
}

function defaultSleep(milliseconds) {
  return new Promise(resolve => setTimeout(resolve, milliseconds));
}

async function defaultRequest(url, { signal }) {
  if (typeof fetch !== "function") {
    throw new Error("Global fetch is unavailable; this checker requires Node.js 18 or newer.");
  }
  return fetch(url, {
    method: "GET",
    redirect: "follow",
    signal,
    headers: REQUEST_HEADERS,
  });
}

function describeRequestError(error, timeoutMs) {
  if (error && error.name === "AbortError") return `timeout after ${timeoutMs} ms`;
  const code = error && error.cause && error.cause.code ? error.cause.code : error && error.code;
  if (code) return `network error ${code}`;
  return `network error ${error && error.message ? error.message : String(error)}`;
}

async function checkUrl(targetUrl, options = {}) {
  const request = options.request || defaultRequest;
  const sleep = options.sleep || defaultSleep;
  const settings = { ...DEFAULT_OPTIONS, ...options };
  let lastReason = "unreachable";
  let lastStatus;
  let lastTemporary = true;
  let retryAfter = 0;
  for (let attempt = 1; attempt <= settings.retries + 1; attempt += 1) {
    if (attempt > 1) {
      await sleep(retryDelayMs(attempt - 1, retryAfter, settings));
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), settings.timeoutMs);
    try {
      const response = await request(targetUrl, { signal: controller.signal, headers: REQUEST_HEADERS });
      const status = Number(response.status);
      retryAfter = getRetryAfterMs(response);
      try {
        if (response.body && typeof response.body.cancel === "function") await response.body.cancel();
      } catch {
        // The status is what matters; a cancelled body can already be closed.
      }
      lastStatus = status;
      const classification = classifyStatus(status);
      if (classification === "ok") {
        return { ok: true, url: targetUrl, status, attempts: attempt };
      }
      lastTemporary = classification === "temporary";
      lastReason = `HTTP ${status}`;
      if (!lastTemporary) {
        return { ok: false, url: targetUrl, status, attempts: attempt, reason: lastReason, temporary: false };
      }
    } catch (error) {
      lastStatus = undefined;
      lastTemporary = true;
      lastReason = describeRequestError(error, settings.timeoutMs);
      retryAfter = 0;
    } finally {
      clearTimeout(timer);
    }
  }
  return {
    ok: false,
    url: targetUrl,
    status: lastStatus,
    attempts: settings.retries + 1,
    reason: `${lastReason} after ${settings.retries + 1} attempts`,
    temporary: lastTemporary,
  };
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const index = nextIndex;
      nextIndex += 1;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

function toDisplayPath(file) {
  const relative = path.relative(process.cwd(), file);
  if (relative && !relative.startsWith("..") && !path.isAbsolute(relative)) {
    return relative.split(path.sep).join("/");
  }
  return file.split(path.sep).join("/");
}

async function runCheck(options = {}) {
  const sourceFiles = options.sources
    ? uniqueSorted(options.sources.map(file => path.resolve(file)))
    : options.roots && options.roots.length > 0
      ? collectRootSources(options.roots)
      : collectDefaultSources(options.repoRoot || REPO_ROOT);
  if (sourceFiles.length === 0) {
    throw new Error("No documentation sources matched the requested roots.");
  }

  const occurrences = [];
  const ignored = [];
  const unique = new Map();
  for (const file of sourceFiles) {
    const links = path.basename(file) === "package.json"
      ? extractPackageJsonLinks(file)
      : extractLinks(fs.readFileSync(file, "utf8"));
    for (const link of links) {
      if (!/^https?:\/\//i.test(link.url)) continue;
      const ignoredInfo = isIgnoredUrl(link.url);
      const occurrence = {
        file: toDisplayPath(file),
        line: link.line,
        url: link.url,
        kind: link.kind,
      };
      if (ignoredInfo.ignored) {
        ignored.push({ ...occurrence, reason: ignoredInfo.reason });
        continue;
      }
      occurrences.push(occurrence);
      if (!unique.has(link.url)) unique.set(link.url, []);
      unique.get(link.url).push(occurrence);
    }
  }

  if (unique.size === 0) {
    throw new Error(`No external links found in ${sourceFiles.length} documentation sources.`);
  }

  const urls = [...unique.keys()];
  const outcomes = await mapWithConcurrency(urls, options.concurrency || DEFAULT_OPTIONS.concurrency, url => checkUrl(url, options));
  const outcomeByUrl = new Map(urls.map((url, index) => [url, outcomes[index]]));
  const failures = [];
  for (const [url, urlOccurrences] of unique) {
    const outcome = outcomeByUrl.get(url);
    if (outcome.ok) continue;
    for (const occurrence of urlOccurrences) {
      failures.push({
        ...occurrence,
        reason: outcome.reason,
        temporary: outcome.temporary,
        attempts: outcome.attempts,
      });
    }
  }
  failures.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);

  return {
    sourceFiles,
    occurrences,
    ignored,
    unique,
    outcomes,
    failures,
  };
}

function printResult(result, options) {
  const lines = [
    `External link check: ${result.sourceFiles.length} source files, ${result.unique.size} unique URLs, ` +
      `${result.occurrences.length} checked references, ${result.ignored.length} ignored references.`,
  ];
  if (options.verbose) {
    for (const ignored of result.ignored) {
      lines.push(`IGNORE ${ignored.file}:${ignored.line} ${ignored.url} (${ignored.reason})`);
    }
  }
  if (result.failures.length === 0) {
    lines.push(`All ${result.unique.size} external URLs responded successfully.`);
    console.log(lines.join("\n"));
    return;
  }
  for (const failure of result.failures) {
    const classification = failure.temporary ? "temporary" : "permanent";
    lines.push(`FAIL ${failure.file}:${failure.line} ${failure.url} -> ${failure.reason} [${classification}]`);
  }
  lines.push("", `${result.failures.length} failing reference(s) across ${result.unique.size} unique URLs.`);
  console.log(lines.join("\n"));
}

function parseInteger(value, name, minimum, maximum) {
  if (!/^\d+$/.test(value)) {
    throw new Error(`${name} must be an integer.`);
  }
  const number = Number(value);
  if (number < minimum || number > maximum) {
    throw new Error(`${name} must be between ${minimum} and ${maximum}.`);
  }
  return number;
}

function parseArgs(argv) {
  const options = { ...DEFAULT_OPTIONS, roots: [], verbose: false, help: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    const readValue = () => {
      index += 1;
      if (index >= argv.length) throw new Error(`Missing value for ${argument}.`);
      return argv[index];
    };
    switch (argument) {
      case "--root":
        options.roots.push(readValue());
        break;
      case "--concurrency":
        options.concurrency = parseInteger(readValue(), "--concurrency", 1, 32);
        break;
      case "--timeout-ms":
        options.timeoutMs = parseInteger(readValue(), "--timeout-ms", 1000, 60000);
        break;
      case "--retries":
        options.retries = parseInteger(readValue(), "--retries", 0, 5);
        break;
      case "--verbose":
        options.verbose = true;
        break;
      case "--help":
      case "-h":
        options.help = true;
        break;
      default:
        throw new Error(`Unknown option: ${argument}`);
    }
  }
  return options;
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  if (options.help) {
    console.log(USAGE);
    return;
  }
  try {
    const result = await runCheck(options);
    printResult(result, options);
    if (result.failures.length > 0) process.exitCode = 1;
  } catch (error) {
    console.error(`External link check could not run: ${error.message}`);
    process.exitCode = 2;
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  DEFAULT_OPTIONS,
  DEFAULT_SOURCE_ENTRIES,
  classifyStatus,
  checkUrl,
  collectDefaultSources,
  collectRootSources,
  extractLinks,
  extractPackageJsonLinks,
  isIgnoredUrl,
  retryDelayMs,
  runCheck,
};