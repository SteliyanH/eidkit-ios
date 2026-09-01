# Why EIDKit exists

There are already good open-source libraries for reading electronic identity documents. Before using
this one, you should know what it does that they do not, and — more usefully — what it does not do
at all.

The short version: **the permissively licensed libraries are passport-only, and the ones that
understand national eID applications are copyleft or hard-wired to a single country's card.** EIDKit
sits in the gap: a permissively licensed engine that knows the protocols but knows nothing about any
particular card, because the card description is a data file the consuming project supplies.

---

## What already exists, and why none of it fit

### AndyQ/NFCPassportReader — MIT

**EIDKit is derived from it.** That is stated in `NOTICE`, in the per-file headers, and it is worth
stating here too: a substantial part of the PACE and secure-messaging implementation began as that
project's code.

What it is not is an eID library. It implements BAC and PACE-with-MRZ and reads ICAO data groups — a
passport, in other words. It has no concept of an eID application on the card, a PIN-gated signing
key, or a certificate chain stored in card files. Roughly a third of what this project inherited from
it was passport machinery — data groups, the SOD path, the document model, BAC, Active
Authentication — that was deleted here because it was never executed.

Keep the derivation, drop the passport. That is most of what happened in this repository's first
commit.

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

### 1. The engine ships no card knowledge at all

The library artifact contains the JSON Schema, a strict loader, a step interpreter, and the protocol
engines. It contains no file identifiers, no application identifiers, no key references, no
status-word overrides. The template profile shipped in `Sources/EIDKit/Resources` is **empty** — it
validates structurally and describes nothing.

The consuming project keeps its own profile in its own repository and hands it to the library at
initialisation. There is no default, no bundled fallback, and no discovery.

The practical consequence: when an issuer changes the card, that is a data edit in the application,
not a release of this library.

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

This project exists because two hand-maintained implementations of the same protocol drifted apart.
Eleven divergences were catalogued before work started — differing chunk sizes, differing error
handling, a hardcoded key type on one side, a feature present on one platform and missing on the
other. The extraction found a twelfth that nobody had catalogued, and it was the most serious of
them.

`docs/API-NAMES.md` records every public type and method name as a binding contract for the second
platform. Divergence is meant to become a build failure rather than a field bug.

### 5. The cryptography is proven against specifications, not against hope

- Known-answer vectors from the relevant technical guidelines and from RFC 4493 for CMAC.
- PACE Generic Mapping recomputed independently from the specification, not merely round-tripped.
- A byte-parity harness captured from the pre-migration implementation *before* any migration, so
  every substituted cryptographic primitive must reproduce the earlier bytes exactly.

Where behaviour intentionally changed, the divergence is documented rather than absorbed. There are
two, and both are bug fixes.

---

## What this is not

A positioning document that only lists strengths is worth nothing. In plain terms:

**No real card has ever touched this code.** Every test is synthetic. The cryptographic primitives
are checked against published vectors and against the previous implementation's bytes, which is
meaningful, but it is not the same as a successful session with physical hardware. Treat this as
unproven until that happens.

**Finite-field PACE stops partway.** The key-exchange step is elliptic-curve only. This is inherited,
not introduced, but it is real: a card offering only finite-field PACE will not complete.

**There is no Chip Authentication, Terminal Authentication, or Passive Authentication.** The SOD
verification machinery was deleted deliberately. If your threat model requires verifying that the
data on the card was signed by a legitimate issuer, this library does not do that today, and you
should not assume otherwise because it says "PACE" somewhere.

**iOS is contactless-only.** USB reader support is a property of the Android twin.

**There is no card-recognition tree.** The loader validates against exactly the profile it is handed.
Designing automatic card detection against a sample size of one would be guesswork; the schema leaves
room for it as an additive change later.

**Some deprecated OpenSSL calls are retained.** Where a modern replacement exists it was migrated and
proven byte-identical. Where none fits — most importantly the elliptic-curve point arithmetic that
Generic Mapping requires, for which no higher-level API exists — the older call is kept, and each
retention names the API considered and why it was rejected. Note that the OpenSSL distribution used
here emits no deprecation warnings at all, so the compiler will not help you audit this.

**The second platform does not exist yet.**

---

## Who should use this

Someone building an application against a specific eID card, who needs the eID application rather
than the passport application, who cannot accept a copyleft obligation, and who is prepared to write
and maintain the profile describing their own card — and to verify it against real hardware before
trusting it.

Anyone who needs passport reading with document verification is better served by the projects above.
