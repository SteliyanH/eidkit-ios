<!--
Thanks for contributing. See CONTRIBUTING.md. Pull requests go into `develop`.
Never include a real card's traffic, profile, PIN, PUK or CAN here.
-->

## What this changes

## Why

## Checklist

- [ ] The gates pass locally: `tools/no-card-constants.sh`, `swiftlint --strict`,
      the build, `tools/no-deprecated-openssl.sh` and the tests (see
      CONTRIBUTING.md).
- [ ] Tests cover the change, or this says why they can't.
- [ ] No card constant anywhere: code, tests, fixtures, docs, comments or the
      commit messages.
- [ ] If this touches PACE, secure messaging, the profile format or a public
      type name, the matching change in `eidkit-android` is linked, or this
      says why there isn't one.
