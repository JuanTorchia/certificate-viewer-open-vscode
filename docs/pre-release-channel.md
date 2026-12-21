# CertView pre-release channel

CertView publishes stable versions from `vX.Y.Z` tags. A beta is a separate,
manual path that packages the selected `main` commit with the official
pre-release marker and publishes that same VSIX to the VS Code Marketplace and
Open VSX. It does not create a tag or GitHub release and does not run from a
stable release trigger.

## Version policy

Both registries receive the same numeric `major.minor.patch` version. The VS
Code Marketplace does not support SemVer suffixes such as `-beta.1`, and it
does not allow a pre-release and a stable release to reuse a version. CertView
therefore follows the scheme recommended by VS Code:

- stable: even minor versions, currently `0.16.x`;
- beta: the immediately following odd minor, currently `0.17.x`;
- the first beta is `0.17.0`; later beta builds increment its patch;
- the next stable line is `0.18.x`, never `0.17.x`.

This keeps beta versions higher than the current stable line without consuming
the next stable version. A stable `0.18.x` can supersede `0.17.x`; clients that
opted into pre-releases remain eligible for a future `0.19.x` beta.

The workflow rejects suffixes, an even beta minor, a beta minor that is not
exactly the next one after the checked-in stable version, a dispatch outside
`main`, or a missing confirmation.

## Publish a beta

Do not publish a beta that is byte-for-byte equivalent to the current stable
release. Merge the improvement to `main`, wait for its required checks, and
then:

1. Open **Actions → Publish to Open VSX / beta channel → Run workflow**.
2. Select the `main` branch.
3. Set `channel` to `beta`.
4. Set `version` to the next unused beta version, for example `0.17.0`.
5. Set `confirmation` to exactly `publish-pre-release` and leave `tag` empty.
6. Run the workflow and verify both publish jobs and both public listings.

The build job compiles, lints, runs unit tests and Marketplace audits, writes
the requested version only in the disposable runner, packages with
`vsce package --pre-release`, checks the VSIX version and
`Microsoft.VisualStudio.Code.PreRelease=true`, and uploads the artifact for 14
days. The Marketplace job uses the existing Microsoft Entra OIDC identity and
calls `vsce publish --pre-release`. The Open VSX job uses the existing trusted
publisher and uploads the already marked VSIX.

`ovsx publish --pre-release` is supported when `ovsx` itself packages a source
directory. For a prepackaged VSIX, current `ovsx` treats `--pre-release` as an
ignored packaging option; the pre-release state is carried by the VSIX marker.
The workflow intentionally omits the ignored flag and publishes the artifact
created by the official VS Code packager.

When both listings are available, record the candidate commit and UTC start
time in the stable release PR. Promotion follows the cadence and 72-hour window
in [`RELEASING.md`](../RELEASING.md). A later code, dependency, build, or
packaging change requires a new beta and restarts the window.

Retries are safe: both publishers use `--skip-duplicate`. Because the two
registries are independent, a run can publish to one and fail on the other;
rerun the same version after fixing authentication or availability. Never
change the contents for an already published version.

## Install or leave the beta

In VS Code, open **Extensions**, find **CertView**, open the install button's
dropdown, and choose **Install Pre-Release Version**. To return to stable, use
the extension's gear menu and choose **Switch to Release Version**.

Editors backed by Open VSX, including VSCodium, expose the same pre-release
action when their extension UI supports it. As a fallback, choose the exact
`0.17.x` version from the extension's version list or run:

```sh
codium --install-extension gmm.certview@0.17.0
```

Replace the example with the beta version announced by the maintainer. Do not
install a Marketplace VSIX into an editor whose terms require Open VSX; use the
Open VSX listing.

## Stable promotion

At most one stable release is promoted per week, on Monday, after the candidate
meets the requirements in [`RELEASING.md`](../RELEASING.md). Promotion uses the
release PR, numeric `vX.Y.Z` tag, `publish.yml` Marketplace job, and the stable
job in `publish-openvsx.yml`. A beta dispatch creates no tag, so it cannot
activate either stable tag path. Manual Open VSX backfills remain available by
choosing `stable-backfill` and supplying an existing stable tag.

## Primary references

- [VS Code: Publishing Extensions, pre-release extensions](https://code.visualstudio.com/api/working-with-extensions/publishing-extension#prerelease-extensions)
- [VS Code: install a pre-release extension](https://code.visualstudio.com/docs/configure/extensions/extension-marketplace#_install-a-prerelease-extension-version)
- [Open VSX CLI README](https://github.com/eclipse-openvsx/openvsx/blob/main/cli/README.md)
- [Open VSX CLI 1.2.0 source: `--pre-release`](https://github.com/eclipse-openvsx/openvsx/blob/f3e479eeca62fbea62ff01363e5aeedc02cd98d3/cli/src/main.ts#L57)
- [Open VSX CLI source: prepackaged flags are ignored](https://github.com/eclipse-openvsx/openvsx/blob/f3e479eeca62fbea62ff01363e5aeedc02cd98d3/cli/src/publish.ts#L82-L110)
