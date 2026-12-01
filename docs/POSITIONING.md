# EIDKit

**EIDKit executes a card specification you write.**

You describe your card in a JSON file — its files and applications, its key references, what its
status words mean, and the step sequence for each operation. You hand that file to the library at
initialisation. EIDKit validates it strictly, then runs it: PACE, secure messaging, certificate
reads, PIN change, signing.

The library itself knows nothing about your card. It ships a JSON Schema, a strict loader, a step
interpreter, the protocol engines, and an **empty** template profile. No file identifier, no
application identifier, no key reference and no status-word meaning is compiled into the artifact.
When an issuer changes the card, that is an edit to a data file in your application — not a release
of this library.

That is the whole idea, and it is what distinguishes EIDKit from everything below.

**Where to go next.** [`README.md`](../README.md) gets you running.
[`CARD-PROFILE.md`](CARD-PROFILE.md) is how you write the profile.
[`HOST-NFC-SESSION.md`](HOST-NFC-SESSION.md) is how you own the reader session.
[`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) is why the surprising
parts are shaped the way they are. [`API-NAMES.md`](API-NAMES.md) is the
cross-platform contract.

---

## What else exists, and why none of it does this

The landscape splits cleanly and unhelpfully in two: **permissively licensed libraries are
passport-only, and the libraries that understand a national eID application are either copyleft or
hard-wired to one country's card.** Nothing in it is specification-driven.

### AndyQ/NFCPassportReader — MIT

A passport reader, and a good one: BAC, PACE-with-MRZ, ICAO data groups, document verification. It
is the reference most iOS developers reach for, and if what you need is a passport it remains the
right answer.

It is not an eID library and does not claim to be. There is no concept of an eID application, a
PIN-gated signing key, or a certificate chain held in card files — and no notion of describing a
card externally at all; the document structure it understands is ICAO's, fixed in code. See `NOTICE`
for the attribution history of files in this repository.

### open-eid/nfc-Android-lib and nfc-iOS-lib — MIT

Architecturally the closest thing that exists, and the reason to read them before writing anything.
They split transport from protocol exactly the way this library does, they handle NFC and USB
readers, and they are actively maintained under a licence that permits use.

They are also hard-wired to one country's cards. The file identifiers, the application structure,
the PIN semantics — all of it lives in code. That is entirely reasonable for a library with one
issuer to serve, and it is precisely the difference here: **their card knowledge is compiled in;
ours is a JSON file the host project owns.**

### Open eCard — GPL-3.0

The only shipping open-source implementation of genuinely declarative card profiles, via ISO/IEC
24727 and BSI TR-03112 CardInfo XML. It is the intellectual ancestor of the profile design in this
library.

What was taken is the *taxonomy* — the idea that file layout, key references and status-word meanings
are data, while cryptographic protocols are code registered by name. What was deliberately not taken
is the generality. Nor the code: the licence makes that impossible for a closed consuming
application.

### JMRTD — LGPL-3.0

Alive, mature, and it does implement PACE. Two problems. It offers nothing for an eID application —
no signing key, no certificate slots, no PIN change. And under LGPL, the moment you patch it for a
card quirk you have acquired a publication obligation. For a library whose entire purpose is
absorbing undocumented card quirks, that is the wrong licence to build on.

### YubiKit (Apache-2.0) and AusweisApp (EUPL + Qt LGPL)

Neither is a competitor; both are references.

YubiKit is the best-executed mirrored two-platform smart-card SDK in existence — `Connection` →
`SmartCardProtocol` → per-application `Session`. That layering is copied here more or less directly,
including the discipline of giving the Swift and Kotlin types identical names so the two codebases
read as translations of one another.

AusweisApp is an excellent TR-03110 reference implementation and is legally unusable for a closed
application on iOS, where it links statically. Read it; do not link it.

---

## What is actually different here

### 1. The card is described, not compiled in

Every library above encodes one card — or one document standard — in its source. EIDKit encodes
none. The consuming project keeps its own specification in its own repository and hands it over at
initialisation; there is no default, no bundled fallback, and no discovery. The template profile in
`Sources/EIDKit/Resources` is a complete worked example in which **every value is invented** — it is
the thing to copy, not the thing to run, and it names itself `template` so a host can refuse it at
start-up.

Two consequences worth stating separately. A card change is a data edit in the application rather
than a library release. And a project whose card specification is confidential can keep it entirely
outside this library — nothing about the card need ever appear in a dependency, in a build artifact,
or in a public repository.

### 2. The profile is data, not a program

The interpreter understands exactly these operations:

```
select · readBinary · mse · generalAuthenticate · verify · changeReferenceData · pso · native
```

plus per-step `expectSw`, `onSw` and `requires`. There are no loops. There is no expression
evaluator. When a step needs real logic — hashing a challenge, deriving a key — it names a
`native` operation registered in code; it does not attempt to describe the computation.

This is a deliberate limit, and it is the lesson of every project that tried to build a general smart
card DSL: they all ended up embedding a scripting language. The hard line drawn here is that **if a
proposed profile field would require the interpreter to grow a loop or an expression evaluator, it
belongs in code.**

Cryptography is on the code side of that line without exception. PACE, secure-messaging key
derivation and send-sequence-counter handling are parameterised by OIDs read from the card at
runtime — the card says which algorithm applies, and the profile may not override it.

### 3. ISO 7816-4 plumbing is a decorator chain

```
RawTransport
  └ ExtendedLengthAdapter      honours the link's real limits
    └ GetResponseWrapper       61xx chaining — bounded, see below
      └ WrongLengthRetryWrapper  6Cxx retry with the length the card asked for
        └ SecureMessagingWrapper installed once, after PACE succeeds
          └ LoggingWrapper / RecordingWrapper
```

Two things this buys that inline handling does not.

**Secure messaging becomes structurally impossible to forget.** The implementations this was
extracted from performed an optional check on every single send — if one call site omitted it, that
APDU went out in the clear. As a wrapper installed once, there is no call site to forget.

**Chunked reads become a transport concern.** The card layer asks for N bytes; the transport decides
the chunk size from the link's actual capabilities and degrades if the reader cannot sustain it.
Card logic does not branch on which kind of reader is attached.

The `61xx` chain is **bounded**. A card that keeps answering "more data available" forever cannot
hang a read: the wrapper abandons the chain and throws a typed error. The cap lives in the library
rather than being left to the caller, because a contactless session's own timeout is a property of
one platform, and this library is meant to have a twin that speaks to USB readers with no such
timeout.

### 4. Two platforms that are translations of each other

This project exists because two hand-maintained implementations of the same protocol drifted apart:
differing chunk sizes, differing error handling, a hardcoded key type on one side, a feature present
on one platform and missing on the other — and, most seriously, a response-integrity check that one
platform performed and the other only appeared to.

[`API-NAMES.md`](API-NAMES.md) records every public type and method name as a binding contract for
both platforms, and names every place they deliberately differ. Divergence is meant to become a
build failure rather than a field bug. The shared artefacts go further: the JSON Schema, the
template profile, [`CARD-PROFILE.md`](CARD-PROFILE.md) and the specification corpus are
byte-identical across the two repositories and pinned by SHA-256, so an edit on one side alone
fails the other side's build and names the file.

### 5. The cryptography is proven against specifications, not against hope

- Known-answer vectors from ICAO Doc 9303, BSI TR-03110, RFC 4493, NIST SP 800-38A and SP 800-38B —
  **none of them produced by the code under test**, and each trusted only where two independent
  sources agree.
- The published PACE worked example replayed end to end through the real ceremony, so the ORDER the
  data objects are exchanged in is pinned and not only the arithmetic.
- PACE Generic Mapping recomputed independently from the specification, not merely round-tripped.

What that evidence does NOT establish is written down beside it, in
[`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) §12: the groups with no published anchor, the
citations that are flagged rather than asserted, and the fact that none of it is card proof.

Where behaviour intentionally changed, the divergence is documented rather than absorbed. **No count
is written here**, because a number in prose beside a list that grows is a defect with a delay on
it: the divergences are enumerated in [`API-NAMES.md`](API-NAMES.md), each beside the reasoning that
produced it, and that list is the count. The changes that a caller can SEE — PACE-CAM refused instead of
downgraded, the signing digest taken out of the card's hands, `recordTranscripts` removed from
`EIDReader`, and a profile whose `establishSession` writes refused at load — are each written up
there and summarised in "What this is not" below.

---

## What this is not

A positioning document that only lists strengths is worth nothing. In plain terms:

**One real card has met this code, and it found a defect.** Every test is synthetic. The
cryptographic primitives are checked against published vectors and against the previous
implementation's bytes, which is meaningful, but the first real card still found what the suite
missed: secure messaging passed warning-status responses up without verifying them. That is fixed
and covered by tests, but the fixed build has not yet completed a session with physical hardware.
Treat this as unproven until it does.

**Finite-field PACE is out of scope.** The key-exchange step is elliptic-curve only, and that is a
decision rather than a gap. BSI TR-03110 makes Brainpool elliptic curves the default for eID, every
card this library is aimed at offers them, and carrying a second key-agreement path that no target
card exercises would be untested code on the most security-sensitive page of the ceremony. A card
offering only finite-field Diffie-Hellman is rejected at the key-exchange step with an error naming
that reason — not "failed to generate EC key", which is what the predecessor said and which sent
whoever hit it looking for a fault that was not there. It is not on a roadmap; if a real card ever
needs it, it is new work with its own known-answer vectors.

**There is no Chip Authentication, Terminal Authentication, or Passive Authentication.** The SOD
verification machinery was deleted deliberately. If your threat model requires verifying that the
data on the card was signed by a legitimate issuer, this library does not do that today, and you
should not assume otherwise because it says "PACE" somewhere.

**PACE-CAM is REFUSED, not performed — and it used to be silently downgraded.** Chip Authentication
Mapping performs Generic Mapping in step 2 and differs in step 4, where the chip returns encrypted
chip-authentication data alongside its authentication token. That object is what CAM exists for: it
is the evidence that the chip holds a genuine static key pair, and verifying it is the whole of the
difference between CAM and Generic Mapping. This library does not verify it — step 4 reads the
chip's public-key object and ignores the other one. So a card announcing CAM was run through the
Generic Mapping ceremony, secure messaging was installed, and PACE reported success while the one
property the card advertised CAM in order to prove had never been checked. It is now refused with
`CardError.unsupportedMappingType` before any command is sent, and Integrated Mapping is refused at
the same point. **A protocol that is not implemented must fail, not quietly become the weaker one
standing next to it.** If your card offers only CAM, this library will not talk to it, and that is
the correct outcome rather than a gap to work around.

**A host's signature is over the chosen digest of the challenge's UTF-8 octets, and nothing else.**
Nothing is prepended, no DigestInfo is constructed, and no encoding is applied to the challenge
first — your verifier recomputes the same digest over the same octets. `SigningDigest` offers
`sha256` (the default), `sha384` and `sha512`, and **has no SHA-1 case**, so the floor is the type
rather than a check that could be argued around. This is a change: the digest used to be derived
from the negotiated PACE cipher through ICAO 9303-11 §9.7.1, which is a key-derivation rule and
selects SHA-1 for Triple-DES and AES-128 — the commonest configuration in the field. A qualified
signing key was signing a SHA-1 digest, chosen by an object identifier read out of `EF.CardAccess`,
which is the untrusted peer. Key derivation still follows §9.7.1 unchanged; the two are decoupled,
not merged.

**iOS is contactless-only.** USB reader support is a property of the Android twin.

**There is no card-recognition tree.** The loader validates against exactly the profile it is handed.
Designing automatic card detection against a sample size of one would be guesswork; the schema leaves
room for it as an additive change later.

**Some deprecated OpenSSL calls are retained.** Where a modern replacement exists it was migrated and
proven byte-identical. Where none fits — the elliptic-curve key handling around the mapped generator
that PACE Generic Mapping requires, for which OpenSSL 3 offers no equivalent — the older call is
kept, and each retention names the API considered and the measured wrong output it produced.
`tools/openssl-deprecation-allowlist.txt` is the manifest and a gate holds the code to it; do not
try to audit this from compiler warnings, which appear only when a file is actually recompiled. The
argument is in [`ENGINEERING-DECISIONS.md`](ENGINEERING-DECISIONS.md) §1.

**Nothing is released yet.** `eidkit-android` is written — both modules, the same public surface,
the same shared artefacts held byte-identical and pinned by SHA-256 on both sides — and both
repositories are pushed, but neither is tagged or released. Neither has a card-proven build.

---

## Who should use this

Someone building an application against a specific eID card, who needs the eID application rather
than the passport application, who cannot accept a copyleft obligation, and who is prepared to write
and maintain the profile describing their own card — and to verify it against real hardware before
trusting it.

Anyone who needs passport reading with document verification is better served by the projects above.
