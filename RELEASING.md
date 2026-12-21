# Releasing CertView

This document is the release policy for CertView. It separates merging from
publishing and leaves a public record for each promotion decision.

## Cadence and promotion policy

Improvements accumulate on [`main`](https://github.com/JuanTorchia/certificate-viewer-open-vscode/commits/main).
Merging a change does not make it a stable release.

- At most one stable version is published per week, on Monday.
- Pre-releases are optional for users and are published to both the
  [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=gmm.certview)
  and [Open VSX](https://open-vsx.org/extension/gmm/certview).
- A stable candidate must spend at least 72 continuous hours in the
  pre-release channel with the same implementation, dependencies, build, and
  packaging configuration.
- The candidate's CI checks must remain green and no regression may be known at
  promotion time.
- Any later change to code, dependencies, build configuration, or packaging
  restarts the 72-hour window after a new pre-release is available in both
  registries. Release-only version and changelog metadata must not change the
  candidate's behavior.
- The only reason to bypass the Monday cadence or the 72-hour window is an
  urgent fix for a disclosed CVE or a crash that prevents normal use. The
  release notes must identify the exception, the affected versions, the checks
  completed, and any checks omitted.

The opt-in and rollback steps for users, version lanes, and the guarded manual
publication path are documented in the
[pre-release channel guide](docs/pre-release-channel.md).

## Evidence required before promotion

The stable release PR records:

1. The candidate commit SHA and pre-release version.
2. Links to the successful
   [pre-release workflow run](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/publish-openvsx.yml)
   and both public registry listings.
3. The UTC time when the same candidate became available in both registries,
   plus the planned promotion time at least 72 hours later.
4. Links to successful
   [CI & Publish](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/publish.yml)
   and [CodeQL](https://github.com/JuanTorchia/certificate-viewer-open-vscode/actions/workflows/codeql.yml)
   runs for the candidate.
5. The regression review result, including linked reports or a statement that
   none are known.
6. For an emergency exception, the CVE or crash report and the reason the
   normal window cannot be completed.

The release PR may update the package version, changelog heading, and release
notes. Any change that affects runtime behavior or shipped functional content
requires a new pre-release and restarts the window.

## What the automated checks cover

The repository's
[CI workflow](.github/workflows/publish.yml) runs on pull requests and pushes to
`main`. It installs the frozen lockfile, checks security backports and production
dependency advisories, compiles, fetches the pinned public interoperability
corpus, lints, checks generated settings and Marketplace readiness, and runs:

- unit tests on Node and the current VS Code Electron runtime;
- integration tests on the minimum supported VS Code 1.85.0 and the latest
  stable VS Code;
- a parser compatibility smoke check on Node 18;
- VSIX packaging and package-content auditing.

[CodeQL](.github/workflows/codeql.yml) analyzes JavaScript and TypeScript on
pull requests, pushes to `main`, and its weekly schedule. These checks are
evidence about the candidate, not a security, compatibility, or correctness
guarantee. Maintainers also follow the
[pre-merge review requirements](CONTRIBUTING.md#pre-merge-security-review) and
the [private vulnerability reporting policy](SECURITY.md).

User-visible and process changes stay under
[`CHANGELOG.md#Unreleased`](CHANGELOG.md#unreleased) until a stable release.
The [GitHub releases page](https://github.com/JuanTorchia/certificate-viewer-open-vscode/releases)
is the public history of promoted versions.

## Reproduce the contributor checks

From a clean checkout with the repository-supported pnpm version available:

```sh
pnpm install --frozen-lockfile
pnpm lint
pnpm test:unit
pnpm package:ci
```

For changes to the UI or VS Code integration, also run:

```sh
pnpm test
```

These are the same supported commands listed in
[CONTRIBUTING.md](CONTRIBUTING.md#before-opening-a-pr). CI adds its pinned
corpus and runtime matrix around them.

## Stable release procedure

After the promotion evidence is complete:

1. Open the release PR. Bump `package.json` `version`, move the applicable
   `CHANGELOG.md` entries from `Unreleased` to `## X.Y.Z - YYYY-MM-DD`, and add
   a concise README release note.
2. Confirm that the release-only changes do not affect runtime behavior or
   shipped functional content. Otherwise publish a new pre-release and restart
   the 72-hour window.
3. Squash-merge the release PR, then create a lightweight tag on that merge:

   ```sh
   git tag vX.Y.Z <merge-sha>
   git push origin vX.Y.Z
   ```

4. Create the GitHub release manually. No workflow creates it:

   ```sh
   gh release create vX.Y.Z --generate-notes
   ```

5. Verify that both tag workflows pass and both registries report the new
   stable version.

The tag starts the
[Marketplace workflow](.github/workflows/publish.yml) and the stable job in the
[Open VSX workflow](.github/workflows/publish-openvsx.yml). The Marketplace job
uses Microsoft Entra OIDC, and Open VSX uses trusted publishing. The manual
[Marketplace authentication check](.github/workflows/marketplace-auth-check.yml)
verifies publisher access without publishing.

A published version cannot be replaced. If a release is defective, fix forward
with a new candidate. Unpublishing remains a maintainer action in each registry
and does not make an altered artifact safe to reuse under the same version.
