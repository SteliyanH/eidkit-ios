# The known-answer corpus — phase one of the crypto reimplementation

**Date:** 2026-09-07
**Squad:** Necromancer
**Scope:** vectors and tests only. Not one line of PACE, secure messaging, the
key derivation or the mapping was rewritten, and two defects found by this work
were deliberately LEFT UNFIXED. The reasons are below.

> **SUPERSEDED ON THE TWO DEFECTS, 2026-09-07.** The user ruled that both are
> fixed BEFORE the reimplementation, so that the rewrite starts from correct
> behaviour instead of inheriting a deviation. Both are now fixed and both
> tripwires have been inverted into assertions of the correct behaviour. See
> `.war-council/architecture/two-defects-before-the-rewrite.md`. The two
> sections below are kept as the record of what was found and why it was
> initially left; read them as history, not as the current state.

---

## Why this file exists, and why it came before the rewrite

PACE, secure messaging and key derivation are being reimplemented so that the
**published standard is the authority** for what this library does. TR-03110 and
ICAO Doc 9303 are public; the goal is code that is demonstrably correct against
them.

That rewrite discards the byte-parity harness, which has been the only thing
standing between this library and a silent cryptographic defect. It has caught
three. Replacing it and writing its replacement's expectations at the same time
is the failure this project has already suffered twice in another form: a wrong
check and wrong code agree, and both look green.

So the order was fixed: **build the vectors from the specifications, then run
them against the implementation while it still exists.** The working code is a
check on the vectors. The vectors are not a description of the working code.

---

## DECISION — three independent sources, and a vector is only trusted when at least two agree

Every value in `Tests/EIDKitTests/Fixtures/spec-known-answer-vectors.json` was
produced by at least two of these, and never by the code under test:

1. **The published document.** ICAO Doc 9303 Part 11, BSI TR-03110 Part 3,
   RFC 4493, RFC 5639, FIPS 186-4, NIST SP 800-38A and SP 800-38B.
2. **A reference written from the specification text**, in Python, over the
   `openssl` command line, sharing no code with this library.
3. **BouncyCastle 1.85.2**, driven from a small JVM harness. A mature,
   independent implementation of the same standards, and the crypto provider of
   the Android twin — so a vector it computes is one both platforms can be held
   to.

**The cost.** Three implementations is three chances to be wrong, and reconciling
them took most of the work. **What it bought** is the only thing that makes this
corpus an oracle rather than a mirror: a value that (2) and (3) agree on, and
that lands on a figure printed in a document, cannot be a shared misreading of
the specification, because two of the three never read it.

**Rejected alternative:** capture the vectors from the current implementation
and label them "baseline". That is the mirror this project has already shipped
once. It would have been an afternoon's work and worth nothing.

### How the published values were established, and why the method matters

The documents were not to hand. Rather than assert values from memory, each
recalled figure was **treated as a hypothesis and checked by computation**: the
chain was recomputed from its inputs and only kept where it landed on the
recalled figure. That is a real test, because the chains run through SHA-1,
elliptic-curve arithmetic and AES-CMAC. Landing on a remembered eight-octet
token with any step wrong is a one-in-2^64 event.

It worked, and it also **caught three of my own errors**, which is the useful
part:

* the Lc octet of two protected commands in the ICAO transcript — recalled as
  `1D`, computed as `15` and `0D`. The checksums over the bodies matched
  exactly, so the bodies were right and the recalled length octet was wrong.
* two octets missing from the tail of a DO'87' ciphertext. Recomputing it from
  the confirmed session key produced the recalled fragment **plus** the two
  missing octets, and the response checksum then matched.
* the appendix letters. See the honesty note below.

The full chain that closed: MRZ string → SHA-1 → seed → password-derived key →
encrypted nonce → mapping points → `G' = s.G + H` → ephemeral keys → shared
secret → session keys → **both authentication tokens**. Every intermediate value
matched, on the first attempt, from an independent implementation.

### Honesty note on citations, which the report also carries

Values are certain; three **subsection numbers** are not. The corpus records
this per vector in a `citationStatus` field rather than asserting a clause it
cannot stand behind:

* ICAO Doc 9303 Part 11 **Appendix D to Part 11** — the BAC worked example.
  Certain about the appendix and the example. The sub-numbering of "derivation
  of the basic access keys" versus "secure messaging" is recorded by TITLE, not
  by number.
* The PACE worked example — certain it is
  `PACE-ECDH-GM-AES-CBC-CMAC-128` over BrainpoolP256r1, certain of the clauses
  that DEFINE each step (TR-03110-3 §3.4.1 for the mapping, §A.2.3 for the key
  derivation, §3.4.3 for the token). The appendix letter it is tabulated under
  is marked to confirm.

A citation nobody can check is worse than a gap, so these are flagged rather
than smoothed over. Everything else is clause-cited outright.

---

## What the corpus covers, and the one place it does not

94 vectors. Of them **34 are published**, of which 19 are additionally
reproduced by BouncyCastle; **60 are BouncyCastle-computed** over a named
clause, filling in what nobody tabulated.

| Area | Covered by |
| --- | --- |
| AES-CMAC | RFC 4493 §4 and SP 800-38B D.1–D.3, plus every message length from 1 to 48 octets |
| AES-CBC / AES-ECB | SP 800-38A F.1 and F.2, all three key lengths |
| Key derivation | The BAC worked example (3DES), the PACE worked example (AES-128), and AES-192/256 |
| PACE Generic Mapping | The full published chain on BrainpoolP256r1, and the same procedure on NIST P-256 |
| Secure messaging | The complete published 3DES transcript — three commands, three responses, the counter at every step |
| Send sequence counter | The increment rule, proved by the transcript; the width, tested directly |

**THE ONE REAL GAP: there is no end-to-end replay of the PACE ceremony.**
`doPACE` generates a random ephemeral key, so a published transcript cannot be
driven through it. Every arithmetic and encoding step it performs is pinned; the
ORDER the data objects are exchanged in is not. Closing this needs a chip
simulator that answers from the published private keys, and it is the single
most valuable thing phase two could add.

Two smaller gaps, stated rather than left to be discovered:

* **No published AES secure-messaging transcript was found.** The corpus carries
  a BouncyCastle-computed one built on the PACE example's published session
  keys. Weaker evidence, and labelled as such in the fixture.
* **No published PACE worked example on a NIST curve.** The NIST P-256 vectors
  are BouncyCastle-computed. They prove curve-independence, not conformance.

---

## Two implementation defects, found and (at the time) LEFT UNFIXED

Both are recorded as tripwires: tests that pin what the code does today, assert
that it differs from the document, and fail the moment someone fixes it. They
are not fixed here because the baseline this corpus establishes must describe
the code as it actually is. A fix now, folded in with the measurement, would
leave the reimplementation with nothing honest to be compared against.

### 1. The 3DES key derivation omits the parity adjustment

ICAO Doc 9303 Part 11 §9.7.1.1 ends the 3DES derivation by adjusting the parity
bits of both halves, and the worked example prints the adjusted keys.
`SecureMessagingSessionKeyGenerator.deriveKey` returns the digest prefix and
stops, so its keys do not equal the published ones.

**Cost today: nothing observable.** DES discards those bits during key
scheduling, so the two keys encipher identically, and CommonCrypto, OpenSSL and
BouncyCastle all ignore them. **Cost if it moves:** anything that VALIDATES
parity refuses the key at import rather than mis-enciphering with it. Java's own
`DESedeKeySpec.isParityAdjusted` does, and so do hardware security modules. The
failure would be a flat refusal on some platforms and not others.

Pinned by `SpecKeyDerivationVectorTests.threeDESKeysDivergeFromTheDocumentByExactlyTheirParityBits`,
which also proved the divergence was *confined* to the parity bits.

**FIXED 2026-09-07.** `deriveKey` now ends on the adjustment and the test is
`threeDESKeysMatchTheDocumentIncludingTheirParityBits`, a plain equality against
the published value.

### 2. The send sequence counter is eight octets wide under AES, not sixteen

ICAO Doc 9303 Part 11 §9.8.7 makes the counter sixteen octets for AES.
`SecureMessaging` stores eight whatever the cipher and prefixes eight zeros at
the moment of use, so the stored value is a 64-bit counter in a 128-bit field
and `incSSC` wraps it. At 2^64 exchanges it returns to zero instead of carrying,
repeating an initialisation vector — the exact failure a counter exists to
prevent.

**It is also unreachable.** 2^64 exchanges over a contactless link is not a
number any card will see. Recorded as a conformance divergence with a
demonstrated consequence and a negligible exploit path.

Pinned by `SpecSendSequenceCounterTests.theCounterWrapsAtTheEighthOctetInsteadOfCarrying`.

**FIXED 2026-09-07.** The counter is stored at its cipher's width and the
increment carries across all of it; the test is
`theCounterCarriesPastTheEighthOctetInsteadOfWrapping`.

### And one thing that is NOT a defect, recorded so it is not "fixed" into one

`deriveKey` takes a password-reference parameter and never reads it. That is
**correct against the standard** — TR-03110-3 §A.2.3 makes the password key
`KDF(π, 3)`, with no reference in the hash input, and the published worked
example confirms it. The parameter is dead weight that reads like a contract.
The reimplementation should drop it, not honour it. Pinned so that a future
reader cannot mistake the omission for a bug.

---

## The derivation inventory

**This is engineering context, not a legal finding, and the distinction is the
point.** The evidence establishes that the predecessor application was copied
from **AndyQ/NFCPassportReader (MIT)**; the `NOTICE` and the per-file headers
already record that, and MIT attribution is a blocking gate before any push.
Any further claim about that project's own lineage is **unverified and is not
repeated here.**

The reason to have this inventory at all is narrower and more useful: knowing
which files carry a foreign shape tells the rewrite where to look. It does not
tell it what to delete.

### In scope for phase two — derived shape, and the crypto core

| File | Evidence |
| --- | --- |
| `SecureMessagingSessionKeyGenerator.swift` | The strongest tell in the tree: the method `inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation`, a cipher selected by the Java mnemonic string `"DESede"`, and a vestigial password-reference parameter. Java-lineage naming carried into Swift unchanged. |
| `SecureMessaging.swift` | Header says TRANSPLANTED, NOT REWRITTEN. `maskClassAndPad`, `padAndEncryptData`, `buildDO87/97/8E`, `incSSC` — helper decomposition preserved verbatim. |
| `PACEHandler.swift` / `PACEMapping.swift` | Header says TRANSPLANTED. Step decomposition, data-object tags and OpenSSL call sequence preserved, deprecated calls included. |
| `MessageAuthentication.swift` | Header says TRANSPLANTED. `desMAC` loop structure preserved. |
| `SymmetricCrypto.swift` | Header says TRANSPLANTED. Reproduces the 16-octet key extension and the `return []` on a CommonCrypto failure exactly. |
| `Bytes.swift` | `binToHexRep`, `binToHex`, `intToBin`, `wrapDO`, `unwrapDO`, `generateRandomUInt8Array` — a distinctive helper vocabulary, all still spelled as upstream. |

### NOT in scope — the same standard, independently expressed

Reimplementing these would be waste. Resemblance to a published standard is not
evidence of copying, and every one of them is the standard showing through:

* `Sources/EIDKit/Transport/` — the decorator chain, `CardTransportChain`, the
  wrappers. Original to this project.
* `Sources/EIDKit/Profile/` and `Schema/` — the card-profile schema, loader and
  step interpreter. Original.
* `Sources/EIDKit/Session/`, `Sources/EIDKit/Operations/` — original.
* `Core/CardError.swift`, `Core/StatusWord.swift`, `Core/TransportError.swift` —
  the typed error taxonomy, written for this library.
* `Core/ConstantTime.swift` — written here, for the two comparisons the
  transplanted code got wrong.
* The **ISO 7816-4 padding**, the **BER length rules**, the **secure-messaging
  data-object tags** and the **PACE object identifiers**. These are the same in
  every implementation on earth because the standard says so. They stay.

### The consequence for phase two

The six files in the first table are the rewrite's scope. The correct target is
not "different from the predecessor" but **"demonstrably right against the
document"** — and that is now a measurable property, because this corpus
measures it. A rewrite that passes all 94 vectors and both tripwires-turned-
equalities is done. One that merely looks different is not. Both tripwires have
since BECOME those equalities, ahead of the rewrite rather than after it.

---

## What was deliberately NOT done

* **No rewrite.** Not one line of the crypto core changed.
* **No fix for either defect.** See above — reversed the same day by the user's
  ruling; the fixes are their own commit, on top of this one.
* **No pre-existing test modified.** Every file added here is new.
* **BouncyCastle was not added as a dependency.** It is a vector GENERATOR run
  from a scratch JVM harness. It has no place in the iOS package.
* **No card constants.** Every octet in the corpus is from a public standard.
