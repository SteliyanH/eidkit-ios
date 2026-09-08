# The two defects, fixed before the rewrite rather than after it

**Date:** 2026-09-07
**Squad:** Necromancer
**Scope:** two behaviours in the crypto core, and the two tests that pinned
them. No rewrite; this is the correction the reimplementation will start from.

---

## Why the order changed

`spec-known-answer-corpus.md` recorded both defects and deliberately left them,
on the argument that a baseline must describe the code as it is. The user
overruled that, and the ruling is the better one: the corpus — not the code — is
the authority now, and it prints the correct answers for both. A rewrite that
starts from a deviation has to carry it until someone notices; a rewrite that
starts from the document has nothing to carry. The corpus needed no change to
make this possible, because it already held the published values.

Neither fix moves an observable byte in anything reachable. That is stated up
front because it is the reason both survived: **an invisible defect is still a
defect, and "no test failed" was never evidence.**

---

## DECISION — the counter's WIDTH belongs to the cipher, and `SecureMessaging` owns it

The competing design was to keep the eight-octet store and widen at the point of
use, fixing only the increment so that it carried into a synthesised upper half.
It was rejected: the upper half would then exist in the increment and nowhere
else, which is the same split that produced the bug. One value, stored at the
width §9.8.7 gives it, is the whole fix.

**The cost, in three lines.** `SecureMessaging.init` now NORMALISES whatever
counter it is handed — zero-extending a short one on the left, keeping the
low-order octets of an over-long one. That is silent coercion, and silent
coercion is how a wrong width becomes a wrong session instead of a compile
error. It is accepted because the alternative breaks every existing caller and
`init` cannot throw without changing an API the reimplementation is about to
replace anyway. `zeroedCounter(for:)` exists so no caller has to guess, and
`PACEHandler` uses it.

---

## 1. The 3DES key derivation now ends where the clause ends

`Sources/EIDKit/Protocols/SecureMessagingSessionKeyGenerator.swift`

ICAO Doc 9303 Part 11 §9.7.1.1 finishes the 3DES derivation with a parity
adjustment over every octet of the assembled key, and the worked example prints
the adjusted values. `deriveKey` returned `hashResult[0..<16] + hashResult[0..<8]`
— the raw SHA-1 digest prefix — and stopped. It now assembles E ‖ D ‖ E and
passes it through `oddParityAdjusted`, which sets the low bit of each octet for
odd parity.

* **Clause satisfied:** ICAO Doc 9303-11 §9.7.1.1, and with it the published
  Appendix D worked example, exactly.
* **What moved:** the KEY MATERIAL, and nothing else. DES discards the parity
  bits during key scheduling, so ciphertext is unchanged; every 3DES vector in
  the corpus supplies its session keys directly and is untouched.
* **What it buys:** `DESedeKeySpec.isParityAdjusted`, hardware security modules
  and middleware that validate parity accept the key instead of refusing it at
  import. That refusal is a flat failure on some platforms and not others,
  which is the worst shape an interop bug can take.

## 2. The send sequence counter carries instead of wrapping

`Sources/EIDKit/Protocols/SecureMessaging.swift`

§9.8.7 makes the counter eight octets under 3DES and SIXTEEN under AES. The
counter was stored eight octets wide whatever the cipher and zero-prefixed to
sixteen at each point of use, so `incSSC` folded it into a `UInt64`, incremented
with `&+`, and wrapped at 2^64 — returning to zero rather than carrying into a
half of the field that could never be reached. A wrapped session was then
byte-for-byte indistinguishable from a fresh one: same counter, same
initialisation vector, same checksum input.

It is now stored at `counterWidth(for:)` and `incSSC` increments the stored
octets with a carry across the whole width.

* **Clause satisfied:** ICAO Doc 9303-11 §9.8.7, for the width and for the
  increment.
* **Equivalence below the boundary:** zero-prefixing an eight-octet counter
  yields the same sixteen octets as storing sixteen, up to 2^64. Nothing in the
  corpus or in this repository goes near that, which is why no vector moved.

### Where the width change reached, beyond the two lines named

Seven places, not two:

| Site | Was | Is |
| --- | --- | --- |
| `protect` | zero-prefixed `paddedSSC` into the MAC input | the stored counter |
| `unprotect` | zero-prefixed `paddedSSC` into the MAC input | the stored counter |
| `padAndEncryptData` | AES IV over `[0×8] + ssc` | AES IV over the counter |
| `unprotect`, DO'87' decryption | AES IV over `[0×8] + ssc` | AES IV over the counter |
| `incSSC` | `binToHex` → `UInt64` → `&+` → eight octets | octet-wise carry across the full width |
| `init` | stored the argument as handed | normalises to the cipher's width |
| `PACEHandler.paceCompleted` | one `UInt64` zero for both ciphers | `SecureMessaging.zeroedCounter(for:)` per cipher |

The two IV sites are the ones worth naming twice: `incSSC` alone would have left
the initialisation vector derived from a differently-shaped value than the
checksum, which is a divergence no test in this repository was positioned to
see.

---

## The two tripwires, inverted

Both tests were written to fail the moment someone fixed the code. They now
assert the correct behaviour, are named for it, and were each proved to fail
against the restored defect before being kept.

* `SpecKeyDerivationVectorTests.threeDESKeysMatchTheDocumentIncludingTheirParityBits`
  — a published-vector equality, plus: not the digest prefix; differs from it in
  the parity bits ONLY; every octet odd-parity, which is the predicate
  `isParityAdjusted` applies. Against the unadjusted derivation: **6 failures.**
* `SpecSendSequenceCounterTests.theCounterCarriesPastTheEighthOctetInsteadOfWrapping`
  — the carried counter is `…0001…0000`; the protected command is enciphered
  under an IV recomputed in the test from that sixteen-octet literal; and the
  old test's own assertion, inverted. Against the wrapping counter: **3
  failures**, one of them the exact equality the tripwire used to assert.

Two tests were added rather than inverted, because the fix created behaviour
nothing was watching: `theThreeDESCounterIsEightOctetsAndWrapsThere` (the
widening is for AES only — the 3DES field really is eight octets and really does
wrap there) and `anEightOctetCounterIsWidenedIntoTheLowHalfUnderAES` (the
normalisation, which is the coercion the DECISION above accepted).

Suite: 54 XCTest + 212 Swift Testing = 266, from 264.

---

## What was NOT done

* **No rewrite.** The crypto core is still the transplant; this corrects two
  behaviours inside it.
* **No corpus edit.** All 94 vectors are unchanged. The fixture already carried
  `publishedHex` alongside `beforeParityAdjustmentHex`, which is why the flip
  cost nothing.
* **No pre-existing test modified** other than the two named tripwires.
* **No byte-parity vector moved.** `crypto-parity-vectors.json` holds no 3DES
  derivation and no counter, so neither fix can reach it; the AES-only
  `deriveKey` call in `DHSharedSecretParityTests` is unaffected by a 3DES
  branch. All parity suites pass unchanged.
