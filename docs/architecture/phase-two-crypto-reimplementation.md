# Phase two — the crypto core, reimplemented from the standards

**Date:** 2026-09-07
**Squad:** Necromancer
**Scope:** the six files the corpus inventory named. Six commits, one per
primitive, every gate green at each.

---

## The rationale, stated correctly

This is **not** a licensing exercise. The earlier JMRTD/LGPL framing was
unverified and has been withdrawn. PACE, secure messaging and key derivation are
**published standards**, and the goal is that they are implemented FROM
TR-03110 and ICAO 9303, with the specification as the authority and each step
traceable to a clause — rather than transplanted from a predecessor and trusted
because it worked.

"Done" therefore means *correct against the standard*, not *distant from some
other codebase*. A rewrite that merely looked different would be worth nothing.

MIT attribution to AndyQ/NFCPassportReader is **retained on every file**, and
that is deliberate and conservative: each file's history contains derived code,
and reimplementing it does not retroactively clear the record.

---

## DECISION — the corpus is the authority, and it was not touched

The 94-vector corpus built in phase one is the oracle. **Not one vector was
changed, and no expectation was relaxed.** Where a rewritten function disagreed
with a vector, the new code was wrong and was fixed.

The byte-parity harness against the pre-migration implementation was kept
running throughout as a second, independent check. It held on every commit.

**The cost:** three of the six files could have been made tidier by moving bytes
the corpus does not cover. **What it bought:** every byte that moved is named
below, with the clause that required it and the public API through which it is
reachable. Nothing moved because it was convenient.

---

## The order, and why

`MessageAuthentication` → `SymmetricCrypto` → key derivation → `SecureMessaging`
→ `PACEMapping` → `PACEHandler`. Most oracle earliest: RFC 4493 is unambiguous
and 58 of the 94 vectors are CMAC, so the first commit had the strongest check
available and everything after it inherited a checked primitive.

---

## The nine defects found by rewriting

Each has a test that fails against the implementation it replaces, except the
two marked as latent, which say so in the test.

| # | File | What was wrong | Reachable? |
| --- | --- | --- | --- |
| 1 | MessageAuthentication | Retail MAC computed `msg.count / 8` blocks and dropped the remainder: a checksum over a *prefix*, reported as a checksum over the message. Below one block it returned the constant `e_K(d_K'(0^64))`. | Not from this library — every caller pads first |
| 2 | SymmetricCrypto | Triple-DES passed CCCrypt a hardcoded 24-octet key length whatever the buffer held. An 8-octet key was a **16-octet out-of-bounds read over key material**, and it returned plausible ciphertext rather than failing | Any caller with a wrong key length |
| 3 | SymmetricCrypto | `desDecrypt` accepted an initialisation vector and passed CCCrypt `NULL`: every CBC decryption silently ran under a zero IV | Only caller uses ECB; a trap for the next one |
| 4 | SymmetricCrypto | `aesDecrypt` extended a 16-octet AES key to 24 by the two-key Triple-DES rule, then passed the original length | No — dead, and removed for that reason |
| 5 | Key derivation | Two cipher-name tables disagreed: the body accepted the spelling `3DES`, the digest table it called first did not, so that spelling failed with `unsupportedKeyLength` at a length that was supported | A card presenting that spelling |
| 6 | SecureMessaging | DO'97' built from the **last octet** of Le. An expected length of 1024 asked the card for 256, and the checksum covered a description of a command that had not been sent | `CardSession.overrideChunkSize`, public |
| 7 | SecureMessaging | Short/extended length form chosen from Le alone. A protected command with more than ~247 octets of data got a **short Lc into which two octets were written** — bytes that do not parse as an APDU | `CardSession.performSecurityOperation`, public |
| 8 | SecureMessaging | An Le of `0x00` was read as "no Le", dropping DO'97' — which §9.8.4 makes mandatory when Le is present. ISO 7816-4 §5.1 makes `0x00` mean 256 | A host-supplied raw command |
| 9 | PACEMapping | The mapped domain parameters were `EC_KEY_dup` of the mapping key, so the **mapping private scalar was copied into the returned value** and outlived the `defer` that frees the mapping key, by two card round trips | Every ECDH PACE run |

Two latent ones, fixed and stated as latent because no test can make them fire:

* `PACEMapping` read the group order and cofactor under `||` instead of `&&`,
  so a failed cofactor read would have installed a **zero** cofactor beside the
  mapped generator. Every curve here has cofactor 1 and neither read fails.
* `PACEHandler` step 4 only **warned** when the chip's token arrived under a tag
  other than DO'86', then compared it anyway. A comparison whose subject is
  unknown is not a check that passed; it is a check that was never defined. It
  now throws.

---

## Every byte that intentionally moved

Nothing this library sends today changed. Six of the nine defects above were
unreachable from this library's own call sites; the three that were reachable
(6, 7, 8) are all in `SecureMessaging` and all are named at the code that
implements them:

| Change | Clause | Old behaviour |
| --- | --- | --- |
| DO'97' encodes Le at full width | ISO 7816-4 §5.1, ICAO §9.8.4 | truncated 257…65535 to the low octet |
| Extended length chosen from the data field too | ISO 7816-4 §5.1 | malformed APDU above ~247 octets of data |
| `Le == 0` means 256 | ISO 7816-4 §5.1 | DO'97' dropped entirely |

Everything else is byte-identical, and that identity is asserted rather than
assumed: the ICAO Appendix D 3DES transcript, the BouncyCastle AES transcript,
the SP 800-38A mode vectors, the RFC 4493 / SP 800-38B CMAC vectors, the PACE
worked example on BrainpoolP256r1 and NIST P-256, both authentication tokens,
and the byte-parity harness.

---

## DECISION — the ephemeral-key seam, and its three safety properties

The corpus named one gap: `doPACE` draws two random private keys, so the
published ceremony could not be driven through it, and the **order** the data
objects are exchanged in was pinned by nothing.

`Sources/EIDKit/Protocols/PACEPrivateKeySource.swift` closes it. It supplies the
two — and only the two — values TR-03110-3 §3.2.2 and §3.2.3 require to be
random. It is safe for three reasons, each independently sufficient to answer a
different objection:

1. **Internal.** `PACEHandler.privateKeySource` is not public. No consumer of
   the package can reach it. A seam an application could set would be a way to
   destroy PACE from outside the library.
2. **The default is the CSPRNG and is what production runs.** `.random` returns
   nil for both roles, which is the pre-existing generate-at-random path,
   untouched. A test asserts the default, so the seam cannot quietly become a
   behaviour change.
3. **Using it is loud.** Every supplied scalar is logged at error level, by
   role, with no key material in the message.

**The password key is deliberately NOT in the seam.** It is derived from the
password by a published function and is already pinned by the corpus, so a seam
would reveal nothing about it and endanger everything.

**The tradeoff, in three lines.** The alternative was to leave `doPACE`
unreplayable and pin the ceremony's wiring by review alone. That is what phase
one did, and it is why the gap existed. A seam is a small permanent hazard
bought in exchange for a permanent check; the three properties above are the
price of making that trade honestly.

### What the replay actually proves

`SpecPACECeremonyReplayTests` drives the real `doPACE` against a scripted chip
answering with the document's values, and asserts the order (four GENERAL
AUTHENTICATE round trips after MSE:Set AT, the last one flagged), the terminal's
mapping public key in DO'81', its ephemeral public key in DO'83', its
authentication token in DO'85', and — through behaviour, since the keys are not
readable — that the session keys reaching secure messaging are the published
ones with the counter starting at zero.

Two mutations were tried and both are caught: the ephemeral key sent under a tag
other than DO'83', and a counter starting at one.

**One value is not the document's, and the test says so.** The published K_pi
comes from an MRZ password by way of a SHA-1 seed; `doPACE` derives its password
key from the password's UTF-8 octets, and a 20-octet digest is not a UTF-8
string. The chip therefore enciphers the document's nonce under the key the
chosen password actually derives. The published K_pi and its ciphertext are
pinned separately by `SpecPACEVectorTests`. From the recovered nonce onward
every value is the document's — and the DO'83' assertion proves the nonce was
recovered exactly, because the terminal's ephemeral public key can only equal
the published one if the generator was mapped from the published s.

---

## Two Java-lineage names kept on purpose — a contested point

`inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation` and the vestigial
`paceKeyReference` parameter are both called **by name** from tests that pre-date
this rewrite. The corpus note advised dropping the parameter; dropping it means
editing `SpecKeyDerivationVectorTests.thePasswordReferenceParameterHasNoEffect`,
and the rewrite's terms forbid editing the tests that check it.

Both are retained with the reason written at the declaration. **The name was
never the defect** — the second, independently drifting rule table behind it was,
and that is gone.

---

## What was NOT done

* **No vector adjusted, no expectation relaxed, no pre-existing test modified.**
* **No card constants.** The constants gate caught six real spec citations
  during this work and each was answered with a `spec-cite` marker naming the
  clause, never by widening a rule.
* **BouncyCastle was not added as a dependency.** It remains a vector generator
  in a scratch JVM harness.
* **Retained OpenSSL deprecations stay retained.** The allowlist grew from 13 to
  15 entries: `EC_KEY_dup` was replaced by `EC_KEY_new` in `PACEMapping` (defect
  9), and `EC_KEY_set_private_key` / `EC_KEY_set_public_key` were added in
  `PACEHandler` for the seam's fixed-scalar path. Each entry names what was
  considered and why it does not fit.
* **No card proof.** A green CI run is not card proof and must never be
  described as such.
