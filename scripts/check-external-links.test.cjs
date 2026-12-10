"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  classifyStatus,
  checkUrl,
  collectDefaultSources,
  extractLinks,
  extractPackageJsonLinks,
  isIgnoredUrl,
  runCheck,
} = require("./check-external-links.cjs");

test("extractLinks finds Markdown links and images with exact line numbers", () => {
  const markdown = [
    "# Heading",
    "",
    "See [docs](https://example.com/docs) and ![badge](https://img.example.com/badge.svg).",
    "[paren](https://example.com/a_(b))",
    "[angle](<https://example.com/angle>)",
    "[ref]: https://example.org/reference \"Title\"",
    "<a href=\"https://html.example.com/page\">HTML</a>",
    "<img src=\"https://img.example.com/html.png\" alt=\"x\">",
    "<https://auto.example.com/path>",
    "`[inline](https://ignored.example.com/inline)`",
    "```",
    "[fenced](https://ignored.example.com/fenced)",
    "```",
  ].join("\n");

  const links = extractLinks(markdown);
  assert.deepEqual(links.map(link => link.url), [
    "https://example.com/docs",
    "https://img.example.com/badge.svg",
    "https://example.com/a_(b)",
    "https://example.com/angle",
    "https://example.org/reference",
    "https://html.example.com/page",
    "https://img.example.com/html.png",
    "https://auto.example.com/path",
  ]);
  assert.deepEqual(links.map(link => link.line), [3, 3, 4, 5, 6, 7, 8, 9]);
});

test("extractLinks skips fenced code, inline code, and HTML comments", () => {
  const markdown = [
    "<!-- [hidden](https://hidden.example.com/) -->",
    "```md",
    "[hidden](https://fenced.example.com/)",
    "```",
    "~~~",
    "[hidden too](https://tilde.example.com/)",
    "~~~",
    "`[hidden inline](https://inline.example.com/)`",
    "[visible](https://visible.example.com/)",
  ].join("\n");

  assert.deepEqual(extractLinks(markdown).map(link => link.url), ["https://visible.example.com/"]);
});

test("isIgnoredUrl ignores local and reserved example addresses only", () => {
  const ignored = [
    "http://localhost:3000/path",
    "https://api.localhost/path",
    "http://127.0.0.1:8080/",
    "http://[::1]/",
    "http://0.0.0.0/",
    "http://10.1.2.3/",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.1.1/",
    "http://169.254.1.1/",
    "http://100.64.0.1/",
    "http://192.0.2.10/",
    "http://198.51.100.10/",
    "http://203.0.113.10/",
    "http://224.0.0.1/",
    "https://example.com/",
    "https://docs.example.com/page",
    "https://example.net/",
    "https://example.org/",
    "https://service.example/",
    "https://service.test/",
    "https://service.invalid/",
    "http://[2001:db8::1]/",
    "http://[fe80::1]/",
    "http://[fc00::1]/",
    "http://[::ffff:127.0.0.1]/",
    "mailto:security@example.com",
  ];
  for (const url of ignored) {
    assert.equal(isIgnoredUrl(url).ignored, true, url);
  }

  const checked = [
    "https://github.com/JuanTorchia/certificate-viewer-open-vscode",
    "https://example.co.uk/",
    "https://notexample.com/",
    "https://example.com.evil.com/",
    "https://my-localhost.com/",
    "https://172.32.0.1/",
    "http://203.0.114.10/",
    "http://[2001:db9::1]/",
  ];
  for (const url of checked) {
    assert.equal(isIgnoredUrl(url).ignored, false, url);
  }
});

test("classifyStatus separates success, temporary failures, and permanent failures", () => {
  assert.equal(classifyStatus(200), "ok");
  assert.equal(classifyStatus(204), "ok");
  assert.equal(classifyStatus(301), "ok");
  assert.equal(classifyStatus(403), "permanent");
  assert.equal(classifyStatus(404), "permanent");
  assert.equal(classifyStatus(410), "permanent");
  assert.equal(classifyStatus(408), "temporary");
  assert.equal(classifyStatus(425), "temporary");
  assert.equal(classifyStatus(429), "temporary");
  for (const status of [500, 502, 503, 504]) {
    assert.equal(classifyStatus(status), "temporary", String(status));
  }
});

test("checkUrl retries 503 and succeeds", async () => {
  let calls = 0;
  const sleeps = [];
  const result = await checkUrl("https://status.example.com/", {
    retries: 2,
    timeoutMs: 1000,
    retryBaseMs: 10,
    maxRetryDelayMs: 100,
    request: async () => {
      calls += 1;
      return { status: calls === 1 ? 503 : 200 };
    },
    sleep: async milliseconds => {
      sleeps.push(milliseconds);
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.attempts, 2);
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [10]);
});

test("checkUrl fails permanently on 404 without retrying", async () => {
  let calls = 0;
  const sleeps = [];
  const result = await checkUrl("https://missing.example.com/", {
    retries: 2,
    timeoutMs: 1000,
    retryBaseMs: 10,
    request: async () => {
      calls += 1;
      return { status: 404 };
    },
    sleep: async milliseconds => {
      sleeps.push(milliseconds);
    },
  });
  assert.equal(result.ok, false);
  assert.equal(result.temporary, false);
  assert.equal(result.attempts, 1);
  assert.equal(result.reason, "HTTP 404");
  assert.equal(calls, 1);
  assert.deepEqual(sleeps, []);
});

test("checkUrl exhausts retries for 429 and reports the attempt count", async () => {
  let calls = 0;
  const sleeps = [];
  const result = await checkUrl("https://limited.example.com/", {
    retries: 2,
    timeoutMs: 1000,
    retryBaseMs: 10,
    maxRetryDelayMs: 100,
    request: async () => {
      calls += 1;
      return { status: 429 };
    },
    sleep: async milliseconds => {
      sleeps.push(milliseconds);
    },
  });
  assert.equal(result.ok, false);
  assert.equal(result.temporary, true);
  assert.equal(result.attempts, 3);
  assert.equal(result.reason, "HTTP 429 after 3 attempts");
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [10, 20]);
});

test("checkUrl honors Retry-After up to the configured cap", async () => {
  let calls = 0;
  const sleeps = [];
  const result = await checkUrl("https://retry-after.example.com/", {
    retries: 1,
    timeoutMs: 1000,
    retryBaseMs: 10,
    maxRetryDelayMs: 5000,
    request: async () => {
      calls += 1;
      if (calls === 1) {
        return { status: 429, headers: new Map([["retry-after", "2"]]) };
      }
      return { status: 200 };
    },
    sleep: async milliseconds => {
      sleeps.push(milliseconds);
    },
  });
  assert.equal(result.ok, true);
  assert.deepEqual(sleeps, [2000]);
});

test("checkUrl aborts at the per-request timeout", async () => {
  let calls = 0;
  const result = await checkUrl("https://slow.example.com/", {
    retries: 1,
    timeoutMs: 10,
    retryBaseMs: 1,
    request: (url, { signal }) => new Promise((resolve, reject) => {
      calls += 1;
      signal.addEventListener("abort", () => {
        const error = new Error("aborted");
        error.name = "AbortError";
        reject(error);
      });
    }),
    sleep: async () => {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.temporary, true);
  assert.equal(result.attempts, 2);
  assert.match(result.reason, /timeout after 10 ms after 2 attempts/);
  assert.equal(calls, 2);
});

test("checkUrl retries network errors and reports the final error", async () => {
  let calls = 0;
  const result = await checkUrl("https://unresolvable.example.com/", {
    retries: 2,
    timeoutMs: 1000,
    retryBaseMs: 10,
    request: async () => {
      calls += 1;
      const error = new Error("fetch failed");
      error.cause = { code: "ENOTFOUND" };
      throw error;
    },
    sleep: async () => {},
  });
  assert.equal(result.ok, false);
  assert.equal(result.temporary, true);
  assert.equal(result.attempts, 3);
  assert.match(result.reason, /network error ENOTFOUND after 3 attempts/);
  assert.equal(calls, 3);
});

test("runCheck reports the exact file, line, and URL for a failure", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-link-check-"));
  try {
    fs.writeFileSync(
      path.join(directory, "README.md"),
      "[good](https://good.certview-link-check.com/)\n[bad](https://bad.certview-link-check.com/path)\n",
      "utf8"
    );
    const result = await runCheck({
      roots: [directory],
      retries: 0,
      timeoutMs: 1000,
      request: async url => {
        if (url.includes("bad.")) return { status: 404 };
        return { status: 200 };
      },
      sleep: async () => {},
    });
    assert.equal(result.unique.size, 2);
    assert.equal(result.failures.length, 1);
    assert.ok(result.failures[0].file.endsWith("README.md"));
    assert.equal(result.failures[0].line, 2);
    assert.equal(result.failures[0].url, "https://bad.certview-link-check.com/path");
    assert.equal(result.failures[0].reason, "HTTP 404");
    assert.equal(result.failures[0].temporary, false);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("default documentation sources exclude the deliberately broken fixture", () => {
  const sources = collectDefaultSources(path.resolve(__dirname, ".."));
  assert.ok(sources.some(file => path.basename(file) === "README.md"));
  assert.ok(!sources.some(file => file.includes(path.join("scripts", "fixtures", "broken-links"))));
  assert.ok(!sources.some(file => file.includes(path.join("src", "test", "fixtures"))));
});

test("extractPackageJsonLinks covers Marketplace metadata URLs", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "certview-package-links-"));
  try {
    const file = path.join(directory, "package.json");
    fs.writeFileSync(
      file,
      JSON.stringify(
        {
          homepage: "https://products.example.com/certview",
          repository: { type: "git", url: "https://github.com/example/certview.git" },
          bugs: { url: "https://github.com/example/certview/issues" },
          sponsor: { url: "https://github.com/sponsors/example" },
        },
        null,
        2
      ),
      "utf8"
    );
    const urls = extractPackageJsonLinks(file).map(link => link.url);
    assert.deepEqual(urls, [
      "https://products.example.com/certview",
      "https://github.com/example/certview.git",
      "https://github.com/example/certview/issues",
      "https://github.com/sponsors/example",
    ]);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});