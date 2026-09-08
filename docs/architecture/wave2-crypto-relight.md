# Wave 2 — relighting the crypto

> **SUPERSEDED IN PART BY WAVE 3.** This note claims the Diffie-Hellman half of
> Generic Mapping could not be moved onto OSSL_PARAM. That claim was reasoned by
> analogy from the elliptic-curve case and was never measured; it is FALSE on
> OpenSSL 3.6.3, and `doDHMappingAgreement` now holds no deprecated call. The
> finding that the compiler emits no deprecation warnings is also no longer
> true. Read `.war-council/architecture/wave3-dh-deprecations.md` before
> trusting any DH statement below. The elliptic-curve retentions stand.

Mission: fix the secure-messaging integrity defect, build a byte-parity harness
against the wave-1 implementation, and migrate the OpenSSL families that have a
clean OpenSSL 3 substitution.

Baseline commit for every parity vector in this note: `b05558f`.

---

## 1. The DO'8E' verification defect (the twelfth divergence)

`SecureMessaging.unprotect` truncated `CC` — the checksum the CARD sent — and
assigned the slice to `CCb`, the locally computed one:

```
var CCb = mac(...)
if CCb.count > 8 { CCb = [UInt8](CC[0..<8]) }   // reads CC, writes CCb
guard CC == CCb else { throw }                  // compares CC to a slice of itself
```

Under AES the CMAC is 16 bytes, so the branch ALWAYS ran and the guard could
never fail. **Response integrity was not verified under AES secure messaging.**
An attacker on the contactless link could alter any response body and the
library would decrypt and return it.

Android does not have this bug: `CardSecureMessaging.checkMac` slices
`computedCheckSum` and compares. This is an **iOS-only divergence and the
twelfth**, absent from the eleven in EIDREADER_LIBRARY_ARCHITECTURE.md §2.4.

### Decision

Truncate `CCb`, guarded by `CC.count == 8` so the condition reads identically to
Android's, and compare with `constantTimeEquals` rather than `==`.

The comparison operand is attacker-influenced. `==` on `[UInt8]` returns on the
first differing byte, which turns the check into a timing oracle: an attacker
who can measure rejection latency recovers the expected checksum a byte at a
time — 8 x 256 trials instead of 2^64. `Core/ConstantTime.swift` wraps
`timingsafe_bcmp(3)` from libSystem. A hand-rolled accumulating XOR is correct
as written but carries no contract against an optimiser reintroducing the early
exit; `timingsafe_bcmp` does.

**Android carries the same weakness** — `contentEquals` is not constant time.
Recorded in `docs/API-NAMES.md` as an item for the Android mission. Not fixed
here; this repository does not write into the Android source.

### Cost

Behaviour changes, on purpose, and this is the ONE substitution in wave 2 that
is not byte-parity-preserving: responses that were silently accepted are now
rejected. Against a correctly behaving card nothing changes — the honest-path
tests pin that. Against a card that returns a malformed DO'8E' the session now
ends with `secureMessagingChecksumMismatch` instead of continuing on
unverified data.

Two remote crashes went with it: the old `CC[0..<8]` trapped on any DO'8E'
shorter than 8 bytes, including the two-byte `8E 00` a card can legally emit.

### Proof

`Tests/EIDKitTests/SecureMessagingIntegrityTests.swift`. Measured against
`b05558f` before the fix landed:

- `testEverySingleBitFlipInTheChecksumIsRejectedUnderAES` — all 64 single-bit
  alterations were ACCEPTED. Now all 64 throw.
- `testChecksumOfTheWrongLengthIsRejected` — lengths 0, 1, 4 and 7 crashed with
  `Fatal error: Array index is out of range`. Now they throw.
- `testTamperedCipherTextIsRejected` — one flipped ciphertext bit with the
  checksum left alone was accepted and decrypted. Now it throws.
- `testHonestChecksumIsAccepted{UnderAES,UnderTripleDES}` — the other half: a
  verifier that rejected everything would pass the tests above.

---

## 1b. The two unauthenticated returns — found on review, after the MAC fix

Fixing the checksum comparison was not enough. `unprotect` had TWO early
`return`s that jumped over the verification entirely, so an attacker who could
inject a response defeated secure messaging without touching the MAC at all.
The `needCC` flag was correctly enforced at the DO'8E' branch — and neither
early return ever reached it.

**The forgery.** Raw bytes `90 00 90 00`, a two-byte body under a success status
word, is too short to hold a DO'99'. The length guard therefore returned
`ResponseAPDU(data: [], sw1: rapduBin[offset+2], sw2: rapduBin[offset+3])` — a
success the card never authenticated, produced without one MAC computation. With
a DO'87' in front, `offset` is pushed into an attacker-supplied body and those
two bytes are **arbitrary**. Any operation whose outcome the caller reads from
the status word could be faked outright: PIN changed, card unblocked.

**The second return** fired on a malformed DO'99', again unauthenticated and
again with attacker-chosen status bytes. Its condition was
`do99[0] != 0x99 && do99[1] != 0x02` — wrong on its own terms, since it fired
only when BOTH the tag and the length were wrong, so `99 07` and `AA 02` walked
past validation.

### Decision

Both throw. Past the status-word guard, secure messaging is established and the
card reported success, so DO'99' and DO'8E' are mandatory. **Once secure
messaging is established there is no such thing as a valid unauthenticated
response.** The "DO'99' absent on a secure messaging error" case is already
handled: such errors arrive in the clear and are returned by the
`statusWord.isSuccess` guard at the top of the function. A protected response
that cannot be verified is a card that has already failed, not a success to pass
upward. `needCC` is gone — every path to DO'8E' now requires it.

### Cost

A non-conformant card that returns a bare `90 00` under secure messaging now
ends the session instead of appearing to succeed. That is the correct trade:
the alternative is accepting responses nobody authenticated. No card proof
exists yet either way.

### Proof

Measured against the commit before the remedy:
- **720 of the 1296** four-byte response bodies in
  `testNoSuccessfulResponseIsEverReturnedUnverified` were returned UNVERIFIED.
- `testAShortResponseCannotForgeAnUnauthenticatedSuccess` and
  `testAnArbitraryStatusWordCannotBeForgedBehindADO87` both returned normally.
- `SecureMessagingTests.testTruncatedResponseDoesNotTrap` **asserted the bug**.
  It required `unprotect` to return for exactly this input. "Does not trap" was
  the right instinct; "does not throw" was the wrong conclusion. Renamed and
  inverted.

### The lesson for the next council

A correct check that is never reached is not a check. The MAC fix was verified
in isolation, by tests that fed it well-formed data objects, and it was correct.
Nothing tested what happened on the paths that skipped it. When adding a
security check to transplanted code, enumerate every `return` between the
function entry and the check.

### Related, same review

- **DO'8E' had no length check.** Other lengths failed only as a side effect of
  `constantTimeEquals` seeing unequal sizes, and a full 16-byte CMAC was
  explicitly waved through — so the accepted set was undefined, and no test
  could distinguish rejection-for-length from rejection-for-content. Eight bytes
  is now enforced explicitly, matching ISO 7816-4, ICAO 9303 and Android's
  strict `check(length == 8)` in `CardSecureMessaging.readDO8E`. The test now
  offers the CORRECT untruncated 16-byte CMAC — right content, wrong length —
  and requires rejection.
- **The PACE card authentication token was compared with `==`.** Same shape as
  DO'8E': an eight-byte MAC over card-supplied data, compared against a value
  chosen by whoever controls the link. Now `constantTimeEquals`.
- **The Generic Mapping tests read metadata, not mathematics.** They checked the
  generator stored in the key's group, which a key generated over the standard
  generator with mapped metadata attached would pass. Now the private scalar is
  extracted and `Q == d.G'` is checked directly, with a negative control that
  builds that exact impostor and shows the metadata assertion accepting it while
  the new one rejects it.

---

## 2. The parity harness (proof-ladder rung 1)

`Tests/EIDKitTests/CryptoParityTests.swift` plus committed fixtures under
`Tests/Fixtures/`.

### Decision

Golden vectors are captured from the pre-migration implementation at `b05558f`
and committed as JSON. Every migrated function must reproduce those bytes
EXACTLY. The generator that produced them is committed alongside so the capture
is reproducible and auditable, not a magic constant.

Only DETERMINISTIC functions can be pinned this way. The OpenSSL surface splits
in three, and the harness treats each differently:

| shape | example | what is pinned |
| --- | --- | --- |
| deterministic, fixed input | `generateAESCMAC` | exact output bytes |
| deterministic given fixed keys | `getPublicKeyData`, `computeSharedSecret` | exact output bytes, with the keys themselves fixed in the fixture |
| randomised | `createMappingKey`, ephemeral keygen | structural invariants and round-trip identity, NOT bytes |

For the randomised third the harness asserts what a byte comparison would have:
that a key generated by the migrated code, encoded and decoded through
`getPublicKeyData`/`decodePublicKeyFromBytes`, agrees on a shared secret with a
key generated by the pre-migration code. Cross-implementation agreement is the
strongest available statement when the input is a fresh random scalar.

### Cost

Fixing keys means the test target needs to build EVP_PKEY values from fixed
bytes, which needs OpenSSL in the test target. `Package.swift` gains the
OpenSSL product on `EIDKitTests` only. This does not change the library's
dependency surface, but it does mean test code can reach OpenSSL directly —
which is confined to one file, `Tests/EIDKitTests/OpenSSLTestKeys.swift`.

---

## 3. The OpenSSL 3 migration

Governing rule, from `war-council.yaml`: a retained deprecation with a stated
reason is CORRECT; a mangled rewrite that avoids one is a defect.

### Decision, per family

- **CMAC_\* -> EVP_MAC. MIGRATED.** `EVP_MAC_fetch(nil, "CMAC", nil)` with
  `OSSL_MAC_PARAM_CIPHER` = `AES-{128,192,256}-CBC`. The hottest path in the
  library — every APDU after PACE. A clean, total substitution: same input, same
  16 bytes, pinned by both golden vectors and the RFC 4493 known-answer vectors.
  The migration also FIXES a silent failure the old code had: `CMAC_Init` was
  never called for a key of unsupported length, and `CMAC_Update`/`CMAC_Final`
  were then invoked on an uninitialised context. The new code returns empty for
  an unsupported key length, which is what every caller already tolerates.

- **RSA raw -> EVP_PKEY_verify_recover. NOT APPLICABLE.** There is no RSA in
  this library. `grep -r 'RSA_' Sources/` is empty: the passive-authentication
  surface (PKCS#7, CMS, master-list verification, signature recovery) was
  deleted in wave 1 along with the data-group path. Nothing to migrate.

- **DH RFC5114 named groups -> OSSL_PARAM. MIGRATED.**
  `DH_get_1024_160` / `DH_get_2048_224` / `DH_get_2048_256` become
  `EVP_PKEY_CTX_new_from_name(nil, "DH", nil)` with
  `OSSL_PKEY_PARAM_GROUP_NAME` = `dh_1024_160` / `dh_2048_224` / `dh_2048_256`,
  then `EVP_PKEY_generate`. This replaces THREE deprecated calls at once —
  the group getter, `DH_generate_key` and `EVP_PKEY_set1_DH` — and produces the
  EVP_PKEY the rest of the ceremony wants without ever holding a raw `DH*`.
  Parity: the generated group's p, q and g must equal the deprecated call's,
  byte for byte. That is what the fixture pins.

- **EC_KEY_\* -> EVP_PKEY_fromdata / EVP_PKEY_generate. MIGRATED where the
  operation is key HANDLING; RETAINED where it is the mapping arithmetic.**
  See the split below — this is the decision that matters most.

- **DH handle family (EVP_PKEY_get1_DH / get0_DH / set1_DH). MIGRATED for
  reading and constructing keys** (`EVP_PKEY_get_bn_param`,
  `EVP_PKEY_fromdata`), **RETAINED inside `doDHMappingAgreement`.** See below.

### The split, and why it is where it is

`war-council.yaml` and the mission both say: EVP_PKEY for key handling and
derivation, EC_POINT/EC_GROUP for the mapping math, bridged via octet strings.
Applied literally, the boundary falls here:

**Migrated — key handling.** Anything that turns bytes into a key, a key into
bytes, or two keys into a shared secret. `OpenSSLUtils.getPublicKeyData`,
`decodePublicKeyFromBytes`, `computeSharedSecret`, `PACEInfo.createMappingKey`,
and the ephemeral keygen in `PACEHandler.doStep3KeyExchange`. All of these have
exact OSSL_PARAM equivalents and are pinned by golden vectors.

**Retained — the mapping arithmetic.** `doECDHMappingAgreement` computes
`G' = s.G + H` and then INSTALLS `G'` as the generator of a modified group. That
requires `EC_GROUP_set_generator`, which has no EVP-level equivalent — OpenSSL 3
exposes no way to hand `EVP_PKEY_fromdata` a curve whose generator you chose.
`EC_GROUP_*` and `EC_POINT_*` are not deprecated, so the arithmetic itself is
fine; but `EC_KEY_dup`, `EC_KEY_set_group` and `EVP_PKEY_set1_EC_KEY` around it
ARE deprecated and stay, because the only way to carry a custom-generator group
into an EVP_PKEY is through an `EC_KEY`. Considered and rejected:
`EVP_PKEY_fromdata` with explicit curve parameters (`OSSL_PKEY_PARAM_EC_P`,
`_A`, `_B`, `_GENERATOR`, ...) — it works only for `EC_GROUP_new_curve_GFp`
groups and silently drops Brainpool's named-curve encoding, which TR-03110
makes the default. That is a mangled rewrite.

Same reasoning for `doDHMappingAgreement`: it computes `g' = g^s . H mod p` and
installs `g'` with `DH_set0_pqg`. There is no OSSL_PARAM route to a DH group
with a caller-chosen generator that is not one of the named RFC groups.

> **WRONG — corrected in wave 3.** Measured on OpenSSL 3.6.3:
> `EVP_PKEY_fromdata` on `DHX` stores explicit `p`, `q` and a caller-chosen `g`
> verbatim, reads them back identical, and `EVP_PKEY_generate` over them keeps
> that generator. The elliptic-curve half of this paragraph is measured and
> correct; the finite-field half was inferred from it and is not. Finite-field
> domain parameters are three integers and carry no named encoding to lose.

`computeECDHMappingKeyPoint` multiplies a private scalar by a peer point and
must return an `EC_POINT`, not an octet string — `EVP_PKEY_derive` returns the
x-coordinate only and throws away the y, which the mapping needs. Retained,
with the private scalar now read through `EVP_PKEY_get_bn_param` instead of
`EC_KEY_get0_private_key`.

### The DH zero-stripping hazard

`DH_compute_key` strips leading zero bytes; `EVP_PKEY_derive` does not.

The wave-1 code is worse than that summary suggests. It sizes the buffer at
`DH_size(dh)`, calls `DH_compute_key`, and then **ignores the returned length**,
handing back the whole buffer. When the shared secret has a leading zero the
result is the stripped secret LEFT-aligned with a trailing zero — not the
secret, and not a zero-padded secret either. Roughly one PACE run in 256 over
DH derives session keys from a garbage seed.

`EVP_PKEY_derive` returns the fixed-length, left-zero-padded big-endian
representation, which is what TR-03110 §A.2.3 and RFC 5114 mean by Z, and what
BouncyCastle produces on Android. So the migration is also the fix.

**This is the second intended divergence from the wave-1 baseline** and it is
recorded as such. `Tests/EIDKitTests/DHSharedSecretParityTests.swift` searches
for a short-shared-secret case deliberately and asserts the difference rather
than papering over it.

---

## What was MEASURED, and what changed as a result

Three claims this note originally carried turned out to be wrong when tested.
They are recorded because the next council will be tempted to make the same
assumptions.

**1. `EVP_PKEY_derive` does NOT pad by default.** The mission brief and
`war-council.yaml` both state that `DH_compute_key` strips leading zeros while
`EVP_PKEY_derive` does not. Measured: OpenSSL 3's DH exchange calls
`DH_compute_key` unless `OSSL_EXCHANGE_PARAM_PAD` is set, so the naive
substitution reproduces the hazard exactly. The pad must be set explicitly.

**2. The wave-1 DH code was worse than "strips a byte".** It ignored the length
`DH_compute_key` returned and handed back the whole `DH_size` buffer, so a short
secret came out LEFT-ALIGNED with trailing zeros — neither the stripped value
nor the padded one. Measured on the searched-for vector: `935D…ADB8 00` where
the truth is `00 935D…ADB8`. The same mistake appears a second time in
`doDHMappingAgreement`, where it corrupts H and therefore the mapped generator.
Both are fixed.

**3. `EVP_PKEY_keygen` over mapped parameters DESTROYS the mapping.** Tried for
the step 3 ephemeral key. It re-materialises the group from its curve NAME and
silently restores the curve's STANDARD generator. The resulting key is on the
right curve, the right length, and useless. Reverted; the deprecated
`EC_KEY_set_group` path is retained because it copies the `EC_GROUP` structure,
custom generator and all. This is the clearest example in the whole migration of
why "a mangled rewrite that avoids a deprecation is a defect".

**4. The compiler will not help.** The OpenSSL-Package binary distribution's
headers do not carry deprecation attributes through to the library target, so
`xcodebuild build` reports ZERO deprecation warnings even with the deprecated
families in use. Anyone auditing this by watching for warnings will conclude the
migration is complete when it is not. Grep, do not trust the build log.

> **NO LONGER TRUE, and possibly never was.** At wave 3, with no build setting
> changed, `xcodebuild build` reports exactly the nine remaining OpenSSL
> deprecations by name. Grep is still the sound method — warnings depend on
> target, toolchain and package version — but the build log is now a second
> witness and it agreed with the grep on every count.

**5. The OSSL_PARAM lifetime trap.** An `OSSL_PARAM` borrows the pointers to its
name and value. `OSSL_PARAM_construct_utf8_string("cipher", …)` hands OpenSSL
the address of a Swift temporary that is freed on return. Nothing crashes,
nothing is logged, `set_params` returns 1 because it matched nothing, and the
operation fails later with an EMPTY error queue. `Core`-adjacent seam
`Sources/EIDKit/OpenSSL/OSSLParameters.swift` manages the lifetime once so this
is never open-coded again.

**6. Finite-field PACE stops at step 3.** `doStep3KeyExchange` is
elliptic-curve only and always has been — it calls `EVP_PKEY_get0_EC_KEY` on the
mapped parameters unconditionally. Step 2 will happily map a DH nonce and then
the ceremony dead-ends. The error message now says so instead of blaming key
generation. NOT IMPLEMENTED, not broken by this wave; flagged for whoever needs
DH-based PACE.

---

## Retained deprecations, with reasons


Every one of these is listed in `docs/API-NAMES.md` too, so the manifest and
this note cannot drift.

All of them are in `Sources/EIDKit/Protocols/PACEMapping.swift`, except one
fallback in `OpenSSLUtils.getPublicKeyData`. That file was split out of
`PACEHandler.swift` precisely so the retention is auditable in one place.

| call | where | API considered | why it does not fit |
| --- | --- | --- | --- |
| `EC_KEY_new`, `EC_KEY_set_group`, `EC_KEY_generate_key`, `EVP_PKEY_get0_EC_KEY`, `EVP_PKEY_set1_EC_KEY` | `PACEHandler.generateEphemeralKeyPair` | `EVP_PKEY_keygen` over the mapped parameters | MEASURED WRONG: restores the curve's standard generator and discards the mapped one |
| `EVP_PKEY_get1_EC_KEY`, `EC_KEY_dup`, `EC_KEY_set_group`, `EVP_PKEY_set1_EC_KEY` | `doECDHMappingAgreement` | `EVP_PKEY_fromdata` with explicit curve parameters | builds only `EC_GROUP_new_curve_GFp` groups; drops the named-curve encoding TR-03110 defaults to for Brainpool |
| ~~`EVP_PKEY_get1_DH`, `DHparams_dup`, `DH_get0_pqg`, `DH_set0_pqg`, `EVP_PKEY_set1_DH`~~ | ~~`doDHMappingAgreement`~~ | — | **MIGRATED IN WAVE 3.** The stated reason was false: `EVP_PKEY_fromdata` on `DHX` does carry a caller-chosen generator |
| ~~`DH_compute_key`, `DH_size`, `DH_free`~~ | ~~`doDHMappingAgreement`~~ | — | **MIGRATED IN WAVE 3** to a padded `EVP_PKEY_derive`. `BN_bin2bn` reads padded and stripped octets to the same H, so the substitution is byte-exact |
| ~~`EVP_PKEY_get0_DH`, `DH_get0_key`~~ | ~~`getPublicKeyData`, fallback only~~ | — | **MIGRATED IN WAVE 3.** `OSSL_PKEY_PARAM_PUB_KEY` was measured readable from a `set1_DH` key too, so the fallback was redundant; and the mapping no longer returns a legacy key |

`EC_POINT_*`, `EC_GROUP_*`, `BN_*`, `BIO_*`, `X509_*`, `PEM_*`, `ASN1_*`,
`OBJ_*`, `EVP_MD_CTX_*` and `EVP_PKEY_derive*` are NOT deprecated and were left
alone, as instructed.

---

## Not attempted

**Priority 4, `SimpleASN1DumpParser` to swift-asn1.** Out of scope by
instruction. It still parses EF.CardAccess by scraping OpenSSL's
`ASN1_parse_dump` TEXT OUTPUT, and it still feeds PACE parameter selection. The
test that would prove a replacement is written down in the file's own header:
parse the same fixtures both ways and compare the resulting SecurityInfo set.
`syntheticCardAccess` in `Tests/EIDKitTests/OpenSSLTestKeys.swift` now builds
EF.CardAccess fixtures, so that comparison has an input generator waiting for it.
