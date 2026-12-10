# External link check

`scripts/check-external-links.cjs` checks external references in the documentation that users, contributors, and Marketplace visitors read. The
[`external-links` workflow](../.github/workflows/external-links.yml) runs it on every pull request targeting `main`, weekly on a schedule, and on demand.

The checker uses only Node.js built-ins, so it does not need `pnpm install` and is not affected by dependency installation problems.

## Scope

The default run scans:

- `README.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `AGENTS.md`
- Markdown under `.github`, `docs`, `examples`, and `catalog`
- `scripts/corpus/README.md`
- `package.json` Marketplace metadata, including `homepage`, `repository.url`, `bugs.url`, and `sponsor.url`

It extracts inline Markdown links and images, reference definitions, autolinks, and `<a href>` / `<img src>` attributes. Fenced code blocks, inline code spans, HTML comments, relative links, anchors, and non-HTTP schemes are not checked.

## Local example domains

Links that intentionally point at a local or reserved example target are ignored and counted in the summary:

- `localhost`, any `*.localhost` name, loopback addresses, private IPv4 ranges, link-local addresses, and IPv4/IPv6 documentation ranges
- `example.com`, `example.net`, and `example.org`, including subdomains
- names under the reserved `.example`, `.test`, and `.invalid` TLDs

Ignore rules match the parsed hostname, not a substring of the URL. For example, `notexample.com`, `example.co.uk`, and `example.com.evil.com` are still checked. Add an ignore only for an intentionally local target, never to silence a dead public link.

## Retry policy

| Result | Treatment |
| --- | --- |
| `2xx` or final `3xx` | Pass. Redirects are followed. |
| `408`, `425`, `429`, or any `5xx` | Temporary failure. Retry. |
| Other `4xx` | Permanent failure. Do not retry. |
| DNS error, connection error, TLS error, or timeout | Temporary failure. Retry. |
| Temporary failure after the last attempt | Fail the check. |

Each URL gets at most three requests (one attempt plus two retries). Retries wait 1 second and then 2 seconds. A `Retry-After` header is honored up to 5 seconds; server-scale windows are capped so the job stays bounded. A failed reference is reported with its source file, line, URL, HTTP status or network error, attempt count, and temporary/permanent classification.

The checker sends `GET` requests so servers that reject `HEAD` are checked correctly. Response bodies are cancelled after the status line. The default per-request timeout is 10 seconds and the default concurrency is 8; both are bounded in the workflow.

## Deliberately broken fixture

`scripts/fixtures/broken-links/README.md` contains an intentionally unresolvable `.zz` host. `.zz` is not one of the reserved example TLDs, so the ignore rules cannot mask the fixture. The workflow runs the checker against that directory and expects a non-zero exit plus a `FAIL scripts/fixtures/broken-links/README.md` line. The fixture is not part of the default documentation scan, and the unit test also asserts that it is not picked up.

## Commands

From the repository root:

```sh
node --test scripts/check-external-links.test.cjs
node scripts/check-external-links.cjs
node scripts/check-external-links.cjs --verbose
node scripts/check-external-links.cjs --root scripts/fixtures/broken-links
```

The same first two commands are available as `npm run links:test` and `npm run links:check`. The broken-fixture command is expected to exit non-zero.

Exit codes:

- `0`: every checked URL passed
- `1`: at least one URL failed
- `2`: checker or configuration error

## Fixing a failure

Update the link, or remove it when the target is gone. If a public target is temporarily unavailable, rerun the job after the outage; the retry policy already covers short `429` and `5xx` windows. Do not add a broad ignore rule to make a real failure pass.