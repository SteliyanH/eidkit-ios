# EIDKit

A card-agnostic engine for national electronic identity cards on iOS: PACE,
secure messaging, and a small set of card operations, driven by a card
description the consuming application supplies.

**EIDKit ships no card profile and never fetches one.** It ships the JSON
Schema, a strict loader, a step interpreter, the protocol engines, and a
template profile in which **every value is invented** — a complete worked
example, not an empty file, explained field by field in
[`docs/CARD-PROFILE.md`](docs/CARD-PROFILE.md). Everything specific to a
particular card — file identifiers, key references, the meaning that card
assigns to a status word — lives in a profile in the consuming application's
own repository.

> **Status: pre-release. Not proven against a card.**
> See [Proof](#proof) before using this for anything.

---

## What it does

- **PACE** (BSI TR-03110), **Generic Mapping only**, **elliptic-curve key
  exchange** over NIST and Brainpool curves, with the parameters read from
  `EF.CardAccess` at runtime.
- **Secure messaging** (ICAO Doc 9303): DO'87', DO'97', DO'8E' and the send
  sequence counter, installed once when PACE succeeds and applied to every
  command after that.
- **Operations**: sign a challenge, change a PIN, unblock with a PUK, read a
  certificate and its chain — each declared as a step list in the profile.

### What a signature is actually over

`signChallenge` takes a `digest:` parameter. **The card signs that digest of the
UTF-8 octets of the challenge string exactly as you passed it.** Nothing is
prepended, this library constructs no DigestInfo, and no encoding is applied to
the challenge first — your verifier must compute the same digest over the same
octets.

**That is a checked claim, not a goal, and it is now checked TWICE.** The step
list is written by the PROFILE, so the loader binds the output: the step
producing the value you get back must be the signing command, must send this
library's own digest of the challenge, and must run after that digest is
computed. A profile that hashes afterwards, or returns bytes read off a card
file, is refused at load.

**And the value is checked again at the moment it is handed back**, because some
of what the interpreter does is not visible in a step list — the key a step
writes when it declares none, which entry a dotted name resolves against, and
what a `pso` you parameterised actually computed. Every value carries a record of
where it came from, and `signChallenge` returns only the card's answer to a
signing command that was sent this library's digest of YOUR challenge, taken with
the digest YOU chose, and only when exactly one such answer was kept. It does not
claim your signature verifies, and it does not claim to read a card's command
parameters; it establishes where the octets came from.
[`docs/ENGINEERING-DECISIONS.md`](docs/ENGINEERING-DECISIONS.md) §11 has the
profiles that argument exists to reject, and what it still does not bind.

**SHA-256 is the floor, and the floor is the TYPE rather than a check.**
`SigningDigest` has three cases — `sha256` (the default), `sha384`, `sha512` —
and **no SHA-1 case**, so a SHA-1 signature cannot be requested. Do not confuse
this with key derivation, which still follows ICAO 9303-11 §9.7.1 unchanged: that
rule selects SHA-1 for Triple-DES and AES-128, and it is correct where it lives.
The two are decoupled. Deriving the SIGNING digest from it would let an object
identifier read out of `EF.CardAccess` — the untrusted peer — choose what a
qualified signing key signs.

## What it does not do

- No passport data groups, no document security object, no passive
  authentication. That machinery was removed on extraction; it was
  approximately half the code and none of it was reachable.
- **No finite-field PACE.** The key exchange is elliptic-curve only. This is a
  declared scope boundary, not an unfinished branch: a card offering only
  finite-field Diffie-Hellman is rejected with an error that says exactly that,
  and there is no plan to implement it.
- No Chip Authentication, Terminal Authentication or Integrated Mapping.
- **No PACE-CAM, and a card offering it is REFUSED rather than downgraded.**
  Chip Authentication Mapping performs Generic Mapping in step 2 and differs in
  step 4, where the chip returns encrypted chip-authentication data alongside
  its authentication token. That object is the whole point of CAM — it is the
  evidence that the chip holds a genuine static key pair — and this library does
  not verify it. A CAM card used to be run silently through the Generic Mapping
  ceremony and reported as a successful PACE run with that property unchecked.
  It is now refused with `CardError.unsupportedMappingType`, before any command
  is sent. Integrated Mapping is refused at the same point. **A protocol that is
  not implemented must fail, not quietly become the weaker one next to it.**
- No USB CCID. CoreNFC is the only card transport iOS offers, and removability
  and length limits are advertised through `CardTransportCapabilities` rather
  than assumed.

## Where to go next

Five documents, one question each.

| Document | Answers |
|---|---|
| [`docs/POSITIONING.md`](docs/POSITIONING.md) | what this is, what else exists, and why none of it does this |
| [`docs/CARD-PROFILE.md`](docs/CARD-PROFILE.md) | how to write the profile your card needs, field by field |
| [`docs/HOST-NFC-SESSION.md`](docs/HOST-NFC-SESSION.md) | how to own the reader session, with a complete compiled host |
| [`docs/ENGINEERING-DECISIONS.md`](docs/ENGINEERING-DECISIONS.md) | why the surprising parts are shaped the way they are |
| [`docs/API-NAMES.md`](docs/API-NAMES.md) | the public surface, as a contract binding both platforms |

## Installation

```swift
.package(url: "https://github.com/SteliyanH/eidkit-ios.git", from: "0.1.0")
```

No version is tagged yet, so until `0.1.0` exists that line does not resolve.
Use `branch: "main"` in its place, and expect the API to move.

iOS 16 or later. Pulls **OpenSSL** (binary, for Brainpool curves) and
**swift-asn1**. That is the whole runtime dependency surface.

swift-certificates is a **test-only** dependency and is not linked into the
shipped library. It was evaluated as the certificate reader and rejected: it
cannot parse a Brainpool certificate at all, and Brainpool is the BSI TR-03110
default for eID. Pairing it with OpenSSL as a fallback would have meant two
renderings of a card holder's name in one library, chosen by which curve their
key uses — so there is one reader and one rendering. It stays in the tests as an
independent oracle, because disagreeing with it is what found three real bugs.
See [`docs/API-NAMES.md`](docs/API-NAMES.md) §7.1.

This package declares version **ranges**. Pin in your application's
`Package.resolved`, not here.

## Use

```swift
import EIDKit

// The profile comes from YOUR bundle. There is no default and no discovery.
let url = Bundle.main.url(forResource: "my-card", withExtension: "json",
                          subdirectory: "CardProfiles")!
let profile = try CardProfileLoader.load(contentsOf: url)

// Fail at launch, not with a card against the phone.
try profile.validate(requiringOperations: [
    StandardOperation.establishSession,
    StandardOperation.signChallenge
])

// YOUR APP OWNS THE READER SESSION. EIDKit is handed a tag you already hold.
// See docs/HOST-NFC-SESSION.md for the complete delegate, which is where the
// session object's lifetime, the single-tag check, the cancel path and the
// invalidation live. One connection carries ONE operation at a time; a second
// concurrent one is refused with TransportError.sessionAlreadyInProgress.
let transport = NFCCardTransport(tag: iso7816Tag)
let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: transport))

do {
    // `digest:` defaults to .sha256. It is what your verifier must recompute
    // over the challenge's UTF-8 octets; SigningDigest cannot name SHA-1.
    let result = try await reader.signChallenge(challenge: challenge,
                                                pin: pin,
                                                can: can,
                                                keyType: .rsa,
                                                digest: .sha256)
    send(result.signatureBase64, result.certificateBase64)
} catch CardError.wrongPin(let attemptsLeft) {
    // Typed, with the retry counter intact. Never match on an error's text.
    showRetryCounter(attemptsLeft)
} catch CardError.pinSuspended {
    // One attempt left, and the card will not spend it until the CAN has
    // been proved. No PIN was sent. Ask for the CAN and run it again.
    askForCan()
} catch CardError.authenticationMethodBlocked {
    showBlocked()
}
```

### The library does not own a reader session

`NFCTagReaderSession`, its delegate and its cancellation belong to your
application. EIDKit's whole contactless surface is `NFCCardTransport`, which
does APDU I/O over an `NFCISO7816Tag` and nothing else.

This is deliberate and it is a change. The library used to own the session,
behind a protocol seam whose only purpose was to let a test fake the delegate
callbacks `NFCTagReaderSession` cannot deliver on a simulator. It was the one
component no test could execute against the real thing, and four consecutive
independent reviews each found a blocking defect in it. A component the platform
makes untestable does not belong in a library whose claim is that it is
verified. `eidkit-android` mirrors this: the host owns `IsoDep` and CCID there,
which is what its predecessor application always did.

**[`docs/HOST-NFC-SESSION.md`](docs/HOST-NFC-SESSION.md) has a complete,
compiled host** — about a hundred lines — covering who keeps the session object
alive, the single-tag check, connect, invalidation on error and the user-cancel
path. Two notes there are worth reading before you write your own:

* **CoreNFC holds your delegate weakly.** `MySession(…).begin()` deallocates
  your object before the first callback arrives, and nothing reports an error.
* **Record the typed reason before you invalidate.** A programmatic
  `invalidate(errorMessage:)` can come back through your delegate with the same
  code as the user pressing Cancel, so a reason inferred afterwards reports your
  own validation failure as a user cancellation.

And `invalidate()` calls your delegate back with an error even on the success
path, so a host that reports from both places reports twice.

Your app also needs `com.apple.developer.nfc.readersession.formats` and the
`NFCReaderUsageDescription` key. If your profile ever selects by AID, that AID
must appear in `com.apple.developer.nfc.readersession.iso7816.select-identifiers`
— CoreNFC bakes that list into the binary at build time.

## Architecture

Four layers. See [`docs/API-NAMES.md`](docs/API-NAMES.md) for the full surface.

```
4  Operations   signChallenge · changePin · unblockCard · readCertificateChain
                                                        ← profile-driven
3  Protocols    PACE · SecureMessaging                  ← code, parameterised
                                                          by OIDs from the card
2  Session      CardProfile + typed status-word mapping ← the JSON profile
1  Transport    transceive, plus decorators             ← injected
```

The transport is a protocol, and everything above it talks only to that
protocol. CoreNFC compiles on the simulator and never functions there, so this
is what makes the library testable at all — and it is why the reader session is
the host's, not the library's.

The decorator chain, outermost last:

```
NFCCardTransport
  ExtendedLengthAdapter       length negotiation against capabilities
    GetResponseWrapper        61xx
      WrongLengthRetryWrapper 6Cxx
        SecureMessagingWrapper  installed once, when PACE succeeds
          RecordingWrapper      logical transcripts, for tests
```

## Card profiles

Schema: [`Schema/card-profile.schema.json`](Schema/card-profile.schema.json).
Template: `Sources/EIDKit/Resources/template-profile.json` — a complete worked
example in which **every value is invented**, explained field by field in
[`docs/CARD-PROFILE.md`](docs/CARD-PROFILE.md).

It is the thing to COPY, not the thing to run. It describes no card, and its
`card.id` is the literal string `template`, which is the handle a host uses to
refuse it at start-up:

```swift
guard profile.cardIdentifier != CardProfileLoader.templateCardIdentifier else {
    throw MyAppError.noCardProfileWasShipped
}
```

The loader is strict. An unknown field, a missing required field, a bad
enumeration value, an unsupported `schemaVersion` or a reference to something
nothing defines is a hard failure **at load**. A malformed profile never reaches
a card.

Profiles are loaded from files or bytes only. There is no URL-taking loader, and
no indirection to add network loading behind. Treat a profile as code for review
purposes: one that redirects which file a certificate is read from is
security-relevant.

## Proof

Two rungs. Do not confuse them.

**Before a push:** byte parity against the pre-extraction implementation on
synthesised inputs; known-answer tests from TR-03110 and ICAO 9303 covering
every OpenSSL substitution, including short-shared-secret vectors for the
`DH_compute_key` zero-stripping hazard; a clean constants gate over full
history; restored MIT attribution.

**Before a tagged release, additionally:** proof against a real card, run
through a consuming application. **A green CI run is not card proof and must
never be described as one.**

## No card constants

This repository is public and carries no card-specific identifier, credential
reference or status-word reinterpretation — not in code, tests, fixtures, docs,
comments or commit messages. It does carry generic ISO/IEC 7816-4, ISO/IEC
7816-8, ICAO 9303 and BSI TR-03110 protocol values, because it implements those
standards; each one carries an inline `spec-cite` marker naming the clause, or
an entry in [`tools/constants-allowlist.txt`](tools/constants-allowlist.txt)
naming the exact path, the exact value and the reason. Every example value in
the schema and the tests is invented.

**The rules forbid a shape, not a list of values, and that is deliberate.**
[`tools/card-constants.rules`](tools/card-constants.rules) names no card
constant at all. An earlier version was a denylist — it listed the real values
in order to forbid them, and the scanner excluded it from its own scan, so the
one file that carried every constant was the one file no scan could see. The
rules now describe the shapes card knowledge takes: an unexplained multi-byte
literal, a line binding a credential reference to any byte, a card meaning
written in prose. That is strictly stronger for the property that matters,
because it catches the constants of a card nobody wrote a rule for. A private
denylist can still be supplied from outside the repository through
`EIDKIT_EXTRA_RULES`, and it is applied to every record without exception.

[`tools/no-card-constants.sh`](tools/no-card-constants.sh) enforces this over
the working tree and over every commit and commit message reachable from any
ref. It recognises a constant written as hexadecimal, bare or spaced or dashed
hex, a quoted string, decimal, `UInt8(n)` / `n.toByte()`, octal, binary or a
backslash escape — on one line or split across several.

The scanner proves itself before it scans, against two corpora in
`tools/scanner-tests/` built entirely from invented values: one for the
matching engine, one for this repository's own rules, because a rules file that
stopped matching leaves the engine perfectly healthy. Every edge fails closed —
a missing rules file, an unreadable private rules file, a corpus below its
floor, a scan that read fewer records than were produced. It runs first in the
gate order, and it excludes exactly two paths from itself, each justified where
it is declared and both still read by a private denylist.

There are no recorded transcripts here either: a transcript captured from a
real card encodes exactly the constants that rule forbids. Recordings stay in
private application repositories.

## Licence

MIT. See [`LICENSE`](LICENSE).

Substantially derived from [AndyQ/NFCPassportReader](https://github.com/AndyQ/NFCPassportReader)
(MIT). Its copyright notice, the full permission text and the list of derived
files are in [`NOTICE`](NOTICE).
