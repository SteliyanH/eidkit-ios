# Security policy

EIDKit implements PACE and secure messaging for national identity cards, so a
weakness here can expose a card holder's credentials or let a forged response
pass as genuine. Reports are very welcome.

## Supported versions

EIDKit is pre-release and has no tagged version yet. Fixes go into `develop`
and reach `main` with the next release. Once releases exist, fixes go into the
latest one.

## Reporting a vulnerability

Please don't open a public issue. Report it privately instead: open the
**Security** tab of this repository and choose **Report a vulnerability**. Only
the maintainer sees the report.

A useful report says:

- which commit or version you tested,
- what an attacker could do, and
- how to reproduce it, ideally as a synthesised test case.

**Do not include anything from a real card**: no transcripts, no card profile,
no PIN, PUK or CAN, not even redacted. Describe the shape of the traffic
instead. If the problem only appears against a particular card, say so, and the
details can be agreed privately.

EIDKit is maintained by one person, so allow a few days for a first reply. When
a fix lands, the advisory is published and credits you, unless you'd rather it
didn't.

## What counts

For example:

- a response that passes secure-messaging verification without a valid
  checksum, or a way around the checksum check under some status word;
- a PACE run that completes with the wrong password, or leaks the password or
  session keys;
- key material, a PIN or a CAN reaching a log, an error message or a
  transcript;
- a card profile the loader accepts that makes `signChallenge` return bytes the
  card did not produce as a signature over your digest;
- a crafted response, certificate or profile that crashes the library or makes
  it read out of bounds.

Bugs in CoreNFC or OpenSSL themselves belong upstream. If you're not sure which
side a problem is on, report it here and it will be worked out.

The Android twin, [`eidkit-android`](https://github.com/SteliyanH/eidkit-android),
shares the protocol code's design. A report against one is usually worth
checking against the other, and you only need to report it once.
