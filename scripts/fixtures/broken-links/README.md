# Deliberately broken external link fixture

This fixture is used only by the `external-links` workflow to prove that the
checker exits non-zero when a link is broken. It is outside the default
documentation scan and must not be added to it.

The `.zz` host is intentionally unresolvable. It is not an RFC 2606 example
domain, so the checker's local-example ignore rules do not mask it.

- [Unresolvable host](https://link-check-fixture.certview.zz/)