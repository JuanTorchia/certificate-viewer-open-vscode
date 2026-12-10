# Contributing to CertView

Thanks for helping improve CertView. This project is useful only if certificate behavior is predictable, well-tested, and clear to users who are not PKI specialists.

## Good First Contributions

- Add or improve certificate, CSR, CRL, PKCS#7, PKCS#12, key, or JWK fixtures.
- Improve field labels, RFC references, or explanations in the webview.
- Add parser tests for unsupported or malformed real-world files.
- Improve VS Code UX for the tree view, diagnostics, and copy actions.
- Improve documentation, screenshots, examples, or Marketplace copy.

## Project Map

Use this map to find the right part of the project before opening a PR.

- `src/parsers`: file parsing for certificates, CSRs, CRLs, PKCS#7, PKCS#12/PFX, private/public keys, JWKs, limits, and parser errors.
- `src/models`: normalized certificate and parsed-document shapes shared by parsers, providers, tests, and views.
- `src/providers`: VS Code integration for the custom editor, explorer tree, diagnostics, and commands.
- `src/views`: webview HTML assembly and data passed into the certificate viewer.
- `media`: browser-side webview JavaScript loaded by the VS Code custom editor.
- `src/test/unit`: fast tests for parsers, models, formatting, lint findings, and document parsing.
- `src/test/suite`: VS Code integration tests for custom editor behavior, tree provider behavior, diagnostics, and open behavior.
- `src/test/fixtures`: synthetic certificates, malformed files, bundles, CRLs, and keys used by tests. Do not add private or production material.
- `scripts`: maintainer and fixture helpers, including local fixture generation, VSIX package auditing, and the external-link checker.
- `.github`: issue templates, pull request template, Dependabot, CodeQL, CI, packaging, and publish automation.
- `README.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`: user-facing and contributor-facing project documentation.
- `.vscodeignore`, `package.json`, `esbuild.js`, `pnpm-lock.yaml`: extension packaging, scripts, dependency policy, and bundle configuration.

## Contribution Paths

- Parser or fixture changes: update `src/parsers`, `src/test/unit`, and `src/test/fixtures`; run `pnpm test:unit`.
- Webview UI changes: update `src/views` or `media`; run `pnpm test` and include screenshots when the visible UI changes.
- VS Code behavior changes: update `src/providers` or `src/extension.ts`; run `pnpm test`.
- Diagnostics or linting changes: update provider/linter code and focused unit tests; run `pnpm test:unit` and `pnpm test` when diagnostics are visible in VS Code.
- Packaging, CI, or release changes: update `.github`, `scripts`, `package.json`, or `.vscodeignore`; run `pnpm package:ci`.
- Marketplace or README changes: update screenshots or copy, keep security claims conservative, and run `pnpm marketplace:audit`. README images use absolute `raw.githubusercontent.com` URLs on `main` so they render on the Marketplace; the demo GIF is rebuilt from the committed frames in `docs/images` with `pnpm demo:gif` (requires ImageMagick).
- Documentation-only changes: update the relevant Markdown file and `CHANGELOG.md` when the change affects contributor workflow, release process, Marketplace presentation, or user-visible guidance.

## Managing Contributors

This project uses the [All Contributors](https://allcontributors.org/) specification. To add a contributor or update the contributors list in `README.md`, you can run the following commands from the root directory:

**To add a new contributor:**
```powershell
npx all-contributors-cli add <username> <contribution-type>
```
For example, to add a contributor for code and documentation:
```powershell
npx all-contributors-cli add username code,doc
```

**To regenerate the contributors table in the README:**
```powershell
npx all-contributors-cli generate
```

## Before Opening a PR

Run:

```powershell
pnpm install --frozen-lockfile
pnpm lint
pnpm test:unit
pnpm package:ci
```

For UI or VS Code integration changes, also run:

```powershell
pnpm test
```

`pnpm package:ci` builds the VSIX and audits its contents. CI runs the same packaging smoke check on PRs and uploads the generated VSIX as a workflow artifact for maintainer review.

### External link check

The `External links` workflow checks Markdown links and images in the README, community files, docs, examples, and Marketplace metadata on every pull request and weekly. It reports the exact source file, line, and URL for each failure. Run the local checks with Node directly; they do not need installed dependencies:

```powershell
node --test scripts/check-external-links.test.cjs
node scripts/check-external-links.cjs
```

The checker has bounded concurrency and timeouts, retries `429`/`5xx`/network failures, fails permanently on other `4xx` responses, and ignores intentionally local example domains. The deliberately broken fixture under `scripts/fixtures/broken-links` is only used by the workflow and is outside the documentation scan. See [docs/external-link-check.md](docs/external-link-check.md) for the full retry policy and ignore rules.

## Pre-Merge Security Review

Before merging, maintainers must review all PR comments, review threads, and automation output from CodeQL, GitHub Advanced Security, GitGuardian, Dependabot, and other security or correctness bots.

Every security or correctness automation comment must be classified before merge:

- Fixed in the PR.
- False positive, with a short explanation.
- Accepted low-risk follow-up, with a linked issue.
- Blocking, meaning the PR should not merge.

Also check GitHub code scanning, secret scanning, and Dependabot alerts for the PR. A green test run is not enough if security or correctness automation left unresolved comments.

## Development Notes

- Keep parsing offline. Do not add telemetry, network lookups, OCSP calls, CT log fetching, or external validation without an explicit design discussion.
- Treat certificate parsing as untrusted input handling. Prefer size limits, bounded loops, clear errors, and tests for malformed inputs.
- Do not add private keys, production certificates, customer certificates, or secrets to fixtures.
- Prefer generated local fixtures or clearly disposable test certificates.
- Keep UI copy precise. CertView provides advisory linting, not trust validation or compliance certification.
- This project and its documentation include AI-assisted content. Review generated or AI-assisted content before using it as compliance evidence, audit evidence, legal submission, accreditation material, or external assurance material.

## Compatibility Policy

CertView currently supports VS Code `^1.85.0` and keeps its extension API usage aligned with that baseline. Do not raise `engines.vscode` only to satisfy dependency updates or newer type packages.

When changing the VS Code compatibility baseline, update and validate these together:

- `package.json` `engines.vscode`
- `@types/vscode`
- custom editor, tree view, diagnostics, and workspace API usage
- README requirements and Marketplace-facing copy when user-visible
- CI, package, and integration-test coverage

The development type baseline for Node is `@types/node` `18.x`. This reflects the conservative runtime contract used by supported VS Code extension hosts, not necessarily the newest Node release available locally. Do not raise `@types/node` unless the project intentionally raises its extension-host runtime assumptions and verifies affected crypto APIs.

Runtime-dependent crypto support must remain guarded. Newer algorithms, key formats, and OpenSSL behavior can vary by VS Code and Node runtime, so tests should either use broadly supported fixtures or explicitly skip/assert guarded behavior when the local runtime lacks support.

Dependency PRs that require a compatibility baseline change should be split from unrelated feature work. The PR description should state the old baseline, the new baseline, why the change is needed, and which local and CI checks validate it.

## Dependency override policy

`pnpm.overrides` enforces safe minimums for development and publishing tools.
Use caret ranges so a future lockfile update can select compatible corrections;
`pnpm install --frozen-lockfile` still installs only the reviewed versions in the
committed lockfile. A range does not update CI dependencies automatically, and
Dependabot proposals still require review and the full validation below.

Current classification (all are safe-minimum ranges, not exact clamps):

| Override | Minimum range | Purpose |
| --- | --- | --- |
| `brace-expansion` | `^5.0.12` | Tooling glob expansion |
| `diff` | `^9.0.0` | Test/reporting tooling |
| `form-data` | `^4.0.6` | Publishing HTTP tooling |
| `js-yaml` | `^4.3.2` | Tooling configuration parsing |
| `linkify-it` | `^5.0.2` | Marketplace Markdown links |
| `markdown-it` | `^14.3.3` | Marketplace Markdown rendering |
| `qs` | `^6.17.1` | Tooling HTTP query parsing |
| `serialize-javascript` | `^7.1.3` | Test tooling serialization |
| `tmp` | `^0.2.7` | Tooling temporary files; stays below0.3.0 |
| `undici` | `^8.11.2` | Publishing HTTP tooling |
| `uuid` | `^14.0.1` | Publishing tooling identifiers |
| `glob` | `^14.0.6` | Package/test file discovery |
| `minimatch` | `^11.0.10` | Tooling glob matching; patched escape and preprocessing behavior |

These ranges retain the already-reviewed major lines; they do not establish
that every historical cross-major override is compatible with every future
consumer. Validate frozen install, lint, unit and VS Code integration tests,
Node18 parser smoke, packaging and raw dependency audits for each lock update.
Review publishing-tool changes with the protected Marketplace auth-check
workflow. Do not change the VS Code/Node type baselines to accommodate tooling.

The old `fast-uri`4.x override was removed for #68: the current resolved graph
has no `fast-uri` or Ajv8 entry. Its only Ajv is6.15.0, using `uri-js`4.4.1.
There is no current consumer for either a forced4.x or a speculative3.x floor.
If a future dependency introduces `fast-uri`, review that consumer's requested
range and current advisories before adding a new override.

Minimatch is the deliberate cross-major exception. Its 10.x line has no release
that fixes the current escape and preprocessing advisories, so the override keeps
all development and publishing tools on 11.0.10 or newer within major 11.
`scripts/check-tooling-backports.cjs` checks the CommonJS and ESM entry points,
the matching API used by current consumers, and regressions for both advisories.
A new cross-major override or source patch must document its compatibility reason,
linked issue and removal condition here.

## Pull Request Expectations

- Explain the user-visible change.
- Include tests for parser, linter, diagnostics, or rendering behavior when practical.
- Update `CHANGELOG.md` under `Unreleased` when the PR changes behavior, test coverage, release process, packaging, documentation, or contributor workflow.
- Mention any unsupported formats or known limitations.
- Include screenshots for visible webview or sidebar changes.
- Keep unrelated refactors out of the PR.

## Release Flow

Maintainers publish from version tags such as `v0.3.6`. Release notes should describe user-facing changes, parser/security hardening, and compatibility notes.

Steps:

1. Open a release PR that bumps `package.json` `version` (`pnpm-lock.yaml` has no root version) and moves `CHANGELOG.md` `Unreleased` entries under `## X.Y.Z - YYYY-MM-DD`. Add a short entry to the README `Release Notes` section, which is what Marketplace users read.
2. Squash-merge it, then push a lightweight tag on the merge commit: `git tag vX.Y.Z <merge-sha> && git push origin vX.Y.Z`.
3. Create the GitHub release by hand; no workflow does it: `gh release create vX.Y.Z --generate-notes`.
4. Check that both tag workflows pass and that both registries report the new version (the Marketplace can take a few minutes to refresh).

Publishing uses no long-lived secrets:

- **VS Code Marketplace** (`publish.yml`, job `Publish to Marketplace`): `azure/login` with GitHub OIDC into a Microsoft Entra app, then `vsce publish --azure-credential`. The app's federated credential trusts only the `marketplace` environment of this repository, and that environment only allows `main` and `v*` tags. `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` are environment variables, not secrets. `marketplace-auth-check.yml` (manual) verifies publisher access without publishing.
- **Open VSX** (`publish-openvsx.yml`): `ovsx publish --trusted-publishing`, with Open VSX trusted publishing configured for this repository and workflow. Run it manually with an existing tag to backfill a version.

Rotation: there is nothing to rotate on the GitHub side. If the Entra app or its federated credential is recreated, update `AZURE_CLIENT_ID` / `AZURE_TENANT_ID` in the `marketplace` environment and run `marketplace-auth-check.yml`; the Entra identity must stay a member of the `gmm` publisher.

Rollback: a published version cannot be replaced. Fix forward with a new patch tag, or unpublish the version from the Marketplace publisher portal and the Open VSX namespace page. If Entra authentication breaks, publish from a local `vsce package` VSIX through the Marketplace portal while the federated credential is repaired; do not reintroduce a repository PAT.
