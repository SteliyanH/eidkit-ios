# Engineering decisions

The places where this library does something a reader would not expect, with the
argument for each. Every one of them is also written at the code it governs; this
document exists so you can find them all in one sitting, and so that a decision
already argued once is not reopened from scratch.

If you are deciding whether to adopt EIDKit, read
[`POSITIONING.md`](POSITIONING.md) first — it says what this is and what it is
not. This document is the layer below: why the surprising parts are shaped the
way they are.

---

## 1. Some deprecated OpenSSL calls are retained, and that is the correct outcome

**The rule.** A retained deprecation with a stated reason is correct. A rewrite
that contorts itself to avoid a deprecation, and changes behaviour doing so, is
a defect. Every retention here names the modern API that was considered and the
measured wrong output it produced.

**What is retained.** Elliptic-curve key handling in two functions —
`PACEHandler.generateEphemeralKeyPair` and `PACEMapping.doECDHMappingAgreement`
— and nothing else. `tools/openssl-deprecation-allowlist.txt` is the manifest:
one line per symbol per file, each naming its reason. `tools/no-deprecated-openssl.sh`
reads the deprecation markers out of the shipped headers and fails if `Sources/`
calls a deprecated symbol that is not on it, so the list cannot drift away from
the code.

**Why no modern API fits.** PACE Generic Mapping computes a new generator
`G' = s.G + H` and then has to build a key over a curve whose generator is that
value rather than the curve's standard one. Two replacements were tried and
measured:

* `EVP_PKEY_keygen` over the mapped parameters re-materialises the group from
  its curve NAME and silently restores the curve's standard generator. The
  resulting key is on the right curve, is the right length, and is useless — the
  mapping is gone and nothing reports it.
* `EVP_PKEY_fromdata` with explicit curve parameters builds only
  `EC_GROUP_new_curve_GFp` groups, which drops the named-curve encoding that BSI
  TR-03110 makes the default for Brainpool. Silently changing how a curve is
  encoded on the wire is exactly the "mangled rewrite" the rule forbids.

OpenSSL 3 exposes no way to hand `EVP_PKEY_fromdata` a curve whose generator you
chose, so an `EC_KEY` remains the only carrier for a custom-generator group, and
the deprecated calls that build and wrap one stay with it. The arithmetic itself
is not deprecated: `EC_POINT_*`, `EC_GROUP_*` and `BN_*` are current API and are
used directly.

One more shape is retained for a different reason. The mapping must multiply a
private scalar by a peer point and get back a POINT: `EVP_PKEY_derive` returns
the x-coordinate only and discards the y, which the mapping needs.

**Finite-field Diffie-Hellman is NOT in this category, and the difference is
structural.** It is tempting to reason by analogy from the curve case and
conclude that a caller-chosen generator cannot survive `EVP_PKEY_fromdata`
there either. It can, and the finite-field mapping holds no deprecated call:

| | elliptic curve | finite field |
|---|---|---|
| domain parameters are | a curve, which OpenSSL may encode by NAME | three integers |
| a named-curve encoding | exists, and TR-03110 makes it the default for Brainpool | does not exist |
| `EVP_PKEY_fromdata` with explicit parameters | builds only `EC_GROUP_new_curve_GFp` groups; drops the named encoding | stores the parameters verbatim |
| generating over them | restores the STANDARD generator | keeps the CALLER'S generator |

The general form of that lesson is worth carrying: a deprecation retained for a
reason that was inferred rather than measured is a deprecation retained for no
reason. That is why each allowlist entry describes an output somebody observed.

**Do not audit this by watching for compiler warnings.** They appear only when a
file is actually recompiled, so an incremental build shows none while the calls
are still there. The gate above is the sound method; the build log is at best a
second witness.

**One consequence for anyone who later implements finite-field PACE.** The
mapped finite-field parameters are a provider-native key carrying explicit
parameters and no group NAME. `OpenSSLUtils.decodePublicKeyFromBytes` identifies
a group by name and would need an explicit-parameter path;
`OpenSSLUtils.finiteFieldKey` is the piece it would use, and already exists.
Nothing reaches that code today, because the key exchange refuses finite-field
Diffie-Hellman before it.

---

## 2. Padding a derived secret to a fixed width is not cosmetic

`DH_compute_key` strips leading zero bytes from a shared secret, and
`EVP_PKEY_derive` does too by default. So a naive substitution of the second for
the first preserves the hazard rather than removing it: about one exchange in
two hundred and fifty-six produces a secret whose octet string is a byte shorter
than the modulus.

`computeSharedSecret` sets `OSSL_EXCHANGE_PARAM_PAD`, so what comes back is the
fixed-length, left-zero-padded big-endian value that TR-03110 and RFC 5114 mean
by Z, and that BouncyCastle produces on the Android twin.

Where the secret is only ever read into a big integer, padded and stripped give
the same number and the pad changes no answer. It is set anyway: **an octet
string whose LENGTH depends on its VALUE is a hazard waiting for the next
caller**, and the next caller will not have read this paragraph. Everything that
needs a shared secret goes through that one function rather than open-coding a
derivation.

A short shared secret cannot be chosen, only searched for, so the test vectors
that exercise this were found by search in each of the three RFC 5114 groups —
a vector that is short in one group says nothing about another.

---

## 3. The send sequence counter is sixteen octets under AES

ICAO Doc 9303 Part 11 §9.8.7 makes the counter eight octets under Triple-DES and
sixteen under AES. `SecureMessaging` stores it at the width its cipher gives it,
and `incSSC` increments the stored octets with a carry across the whole width.

**Why the obvious shortcut is wrong.** Storing eight octets whatever the cipher
and zero-prefixing to sixteen at each point of use looks equivalent, and below
2^64 it is. It is not equivalent at the boundary: an eight-octet store folded
into a 64-bit integer wraps back to zero instead of carrying into a half of the
field it can never reach. A wrapped session is then byte-for-byte
indistinguishable from a fresh one — same counter, same initialisation vector,
same checksum input. That is precisely the failure a counter exists to prevent.

The competing design was to keep the narrow store and widen only the increment.
It was rejected because the upper half would then exist in the increment and
nowhere else, which is the same split that produced the problem. One value,
stored at the width the clause gives it, is the whole fix — and it matters that
the AES initialisation vector is derived from the same stored value as the
checksum, because deriving them from differently-shaped values is a divergence
no test is positioned to see.

**The cost, stated plainly.** `SecureMessaging.init` NORMALISES whatever counter
it is handed: a short one is zero-extended on the left, an over-long one keeps
its low-order octets. That is silent coercion, and silent coercion is how a wrong
width becomes a wrong session instead of a compile error. It is accepted because
`init` cannot throw without breaking every caller. **Use
`SecureMessaging.zeroedCounter(for:)`** and you never have to guess;
`PACEHandler` does.

Nothing below the boundary moved, which is why no known-answer vector changed.

---

## 4. Triple-DES session keys carry a parity adjustment

ICAO Doc 9303 Part 11 §9.7.1.1 does not end the Triple-DES derivation at the
digest prefix. It assembles the key halves and then adjusts the parity bit of
every octet, and the published worked example prints the adjusted values.
`deriveKey` therefore ends on `oddParityAdjusted`.

**What moves is the key material and nothing else.** DES discards parity bits
during key scheduling, so the ciphertext is identical either way, and every
implementation that matters — CommonCrypto, OpenSSL, BouncyCastle — ignores
them.

**What it buys is interoperability at the edges.** Anything that VALIDATES
parity refuses an unadjusted key at import rather than mis-enciphering with it:
Java's own `DESedeKeySpec.isParityAdjusted` does, and so do hardware security
modules and the middleware in front of them. That failure is a flat refusal on
some platforms and not others, which is the worst shape an interoperability bug
can take — it looks like a broken card.

---

## 5. The PACE mapping returns domain parameters, never a key

TR-03110-3 §3.4.1 makes the output of Generic Mapping a set of DOMAIN
PARAMETERS. `doECDHMappingAgreement` builds a KEYLESS carrier and installs the
mapped generator on it; the ephemeral key pair over those parameters is a
separate value produced by a separate step.

**Why the distinction is enforced rather than merely observed.** The natural
implementation duplicates the mapping key and swaps its group, and that copies
the mapping PRIVATE SCALAR into the value the function returns — where it
outlives the scope that frees the mapping key, by two card round trips, on every
elliptic-curve PACE run. It is not reachable from outside the library, and it is
still a private scalar living somewhere nobody put it deliberately.

The remedy is a type, not a check: a value that has no field a scalar could live
in cannot carry one. The Android twin makes the same guarantee and asserts it BY
TYPE — its test enumerates the mapped parameters' declared fields and requires
each to be a public curve parameter, so a future field that could hold a scalar
fails the build rather than the review.

`tools/openssl-deprecation-allowlist.txt` records the same reasoning against the
call that builds the keyless carrier, so the two cannot drift apart.

---

## 6. Two comparisons are constant-time, and one library primitive backs both

The secure-messaging checksum and the PACE chip authentication token are both
short MACs over card-supplied data, compared against a value chosen by whoever
controls the contactless link. Swift's `==` on a byte array returns at the first
differing byte, which turns either comparison into a timing oracle: an attacker
who can measure rejection latency recovers the expected value one byte at a
time, which is a few thousand trials instead of an exhaustive search.

Both go through `constantTimeEquals` in `Core/ConstantTime.swift`, which wraps
`timingsafe_bcmp(3)` from libSystem. A hand-rolled accumulating XOR is correct as
written and carries no contract against an optimiser reintroducing the early
exit; `timingsafe_bcmp` carries exactly that contract. The Android twin uses
`MessageDigest.isEqual` for the same two comparisons.

---

## 7. Once secure messaging is established, there is no valid unauthenticated response

Past the point where the card reports success under secure messaging, the status
data object and the checksum data object are both mandatory, and a response that
does not carry them ends the session rather than being returned.

**The case this rules out.** A protected response body too short to hold a
status data object, or carrying a malformed one, is attacker-supplied — and a
library that returns a status word out of those bytes has authenticated nothing.
With an encrypted data object in front of it the status bytes are entirely
arbitrary, so any operation whose outcome the caller reads from the status word
could be reported as a success the card never gave: PIN changed, card unblocked.
A correct checksum check that some code path jumps over is not a check.

The genuine "no status object" case is unaffected: a secure-messaging error
arrives in the clear — with no data objects at all — and is handled before any
of this, by the shape guard at the top of the function. That guard used to test
the status word instead of the shape, and the first real card this library met
proved the difference: a warning status word over a body of data objects is a
protected response, mirrored trailer and all, and is verified like any other.
The guard's own comment carries the account.

**The checksum data object is exactly eight octets**, per ISO 7816-4 and ICAO
9303, and a full untruncated CMAC is rejected for its length even though its
content is right. Without an explicit length check the accepted set is undefined,
and no test can tell rejection-for-length from rejection-for-content.

**The cost, and it is a real one.** A non-conformant card that answers a
protected command with a bare success status word and no data objects now ends
the session, where it previously appeared to succeed. That is the correct trade:
the alternative is accepting responses nobody authenticated. No card evidence
exists either way.

---

## 8. The expected-length field is encoded at full width

Three encoding rules in secure messaging are worth knowing because a host can
reach all three through the public API, and each was wrong in the implementation
this was extracted from:

| Rule | Clause | What the naive version does |
|---|---|---|
| the expected length is encoded at its full width | ISO 7816-4 §5.1, ICAO 9303-11 §9.8.4 | keeps only the low octet, so a request for a large response asks the card for a small one — and the checksum then covers a description of a command that was not sent |
| the short/extended length form is chosen from the data field as well as the expected length | ISO 7816-4 §5.1 | writes a two-octet length into a one-octet field once the body is large, producing bytes that do not parse as an APDU at all |
| an expected length of zero means the maximum | ISO 7816-4 §5.1 | reads it as "no expected length" and drops the data object that §9.8.4 makes mandatory whenever one is present |

`CardSession.overrideChunkSize` and `CardSession.performSecurityOperation` are
the public surfaces that reach these, and a host-supplied raw command reaches the
third.

---

## 9. `SecureMessaging` does not claim to be shareable, and that is a refusal

`SecureMessaging` is not `Sendable`, deliberately, on both platforms. Locking its
fields individually would buy memory safety and advertise a thread safety it
would still not have: two overlapping protect operations would emit commands
carrying consecutive counter values in an order nobody chose — memory-safe and
protocol-dead. **A type that is safe to SHARE but not safe to USE concurrently
should not claim the guarantee.**

The assertion lands one level up instead, on `SecureMessagingWrapper`, which is
the thing that actually crosses a concurrency boundary. That wrapper CONSTRUCTS
AND OWNS its `SecureMessaging` and never hands the instance out, so nothing
outside it can obtain the object it is using. It also refuses a second concurrent
exchange itself, with `TransportError.sessionAlreadyInProgress`, rather than
resting on a collaborator a caller is free not to use.

The same refusal applies to `CardSession`, `StepInterpreter` and `PACEHandler`:
each is built inside one operation, used by one task, and destroyed when that
operation returns. Claiming shareability would invite a host to store a session
and reuse it across operations, and their state — established credentials, a PACE
handler — describes one authenticated session with one card.

`docs/API-NAMES.md` §1.1 is the full contract, type by type, including the two
places where the platform makes the guarantee unprovable and what is asserted
there instead.

---

## 10. The library will not tell you whether an operation writes to the card

There is no read/write flag on an operation, and `CardSessionStatus` has no
read/write pair — it reports `running(operation:)`, carrying the operation's own
name.

**Because the library cannot know.** Operations are named by the PROFILE, which
the host supplies and may define freely. A read/write split would have to be
declared in configuration and then TRUSTED by the library, for the sake of a
progress message. The operation's name is already at the call site, it is what
the host asked for, and it stays true for operations this library has never heard
of.

**What it does instead is name an owner.** `CardMutation` has four cases —
`none`, `writes`, `profileDecided`, `hostDefined` — and each names WHO knows,
rather than how confident the library is. This replaced a boolean, and the reason
is the whole point: **a boolean has no spelling for "I cannot know"**, so `false`
was returned where the library meant "not decidable", and a pre-write barrier
read that as "this step leaves the card as it found it". That was untrue of two
step kinds whose behaviour is chosen by parameters the profile supplies.

From those cases the library derives what it may legitimately act on: which steps
it refuses at load, and whether a `beforeWriting` barrier is offered and where it
fires. A write is defined as a command that EXISTS IN ORDER TO alter data the
card keeps after the session ends, determinable from the step kind alone. It
deliberately excludes retry counters — otherwise every operation would be a
writing operation, since PACE runs in all of them, and the barrier would mean
nothing — and volatile session state.

`docs/API-NAMES.md` §4.3 and §6.3 carry the full definition and the seam.

---

## 11. The profile is data with a fixed vocabulary, and there is no expression language

The step interpreter understands a closed set of operations plus per-step
`expectSw`, `onSw` and `requires`. There are no loops and no expression
evaluator. A step that needs real computation names a `native` operation
registered in code; it does not attempt to describe the computation.

**The line, stated so a proposal can be judged against it:** if a proposed
profile field would require the interpreter to grow a loop or an expression
evaluator, it belongs in code. This is the lesson of every project that set out
to build a general smart-card DSL — they all ended up embedding a scripting
language, and then owning its security surface.

Cryptography is on the code side of that line without exception. PACE, key
derivation and counter handling are parameterised by object identifiers the card
supplies at runtime; the card says which algorithm applies and **the profile may
not override it**.

### The consequence a profile author feels: some things are refused at LOAD

A profile is data, and data supplied by the host decides what commands the card
sees. So the claims this library makes ABOUT that data have to be enforced at
load rather than hoped for.

The clearest case is the signing claim. README says the card signs this
library's own digest of the challenge's UTF-8 octets and nothing else. That is a
statement about a step list the PROFILE writes, made by the library that runs
it — and three profiles could satisfy every structural rule and break it
completely:

* one that hashes AFTER the signing command, so the card signs bytes an earlier
  step read off a card file;
* one with no signing command at all, returning an authentication step's output
  over the holder's PIN as the signature;
* one that returns bytes read off a card file directly.

`CardProfileLoader` therefore binds the OUTPUT: the step that writes the key the
method returns must be the signing command, must send this library's own digest
of the challenge, and must run after that digest is computed. The sentence in
README is refused at load rather than hoped for.

### And then a load-time rule was the wrong shape, five times running

**THAT REFUSAL WAS REWRITTEN FIVE TIMES, AND EVERY VERSION WAS CORRECT AND
INCOMPLETE.** It saw only `establishSession`; then only `changeReferenceData`
counted as a write; then four conditions bound the INSTRUMENTS and left the
output free; then ordering was free; then it compared the DECLARED `into`. Each
fix answered exactly what the previous review found, and each was evaded by
something one layer deeper.

The pattern is worth naming, because it is not a story about carelessness. **A
rule read out of a profile is a PREDICTION about what the interpreter will do,
and the interpreter has semantics a profile cannot show:**

* the key a step writes is `step.into ?? ContextKey.hashedChallenge`, so a second
  `hashChallenge` with no `into` writes the digest key while a scan comparing
  declared keys compares `nil`. With `credential: "pin"` the card signs the
  HOLDER'S PIN and the host is handed it as a signature — an offline
  PIN-guessing oracle;
* a dotted reference resolves against PROFILE METADATA before the operation
  context, so a digest key spelled `keys.signing.ref` makes every name in the
  profile agree while the signing command is sent a key reference byte;
* `pso` P1/P2 are the profile's, so two PERFORM SECURITY OPERATIONs over the same
  digest satisfy every rule and the wrong one's answer comes back.

### So the sixth answer is not a sixth rule

**The property is checked where it is a fact: at the moment the value is handed
back.** Every value in an operation context is stamped, by the code that produced
it, with where it came from — the branch that read the file, sent the command, or
resolved the reference. `signChallenge` returns only the card's answer to a
signing command carrying this library's own digest, taken with the algorithm the
caller chose, of the challenge the caller supplied, and only when exactly one such
answer was kept during the operation. `readCertificateChain` returns only octets
read out of a card file.

This is not a new mechanism. Transcript redaction already works this way: the
layer that KNOWS a value is a credential says so, and the recorder blanks anything
carrying it. This is the same idea travelling the other way.

**The stamp is not in the value, and that is the whole of why a profile cannot
forge one.** A profile can decide what a context entry CONTAINS; the stamp lives
beside the value, in a map only the library writes, in a closed vocabulary no
profile field can name. Host code reaches one write — the public subscript — and
it records the host operation by name, which `signChallenge` refuses.

**THE LOAD-TIME REFUSALS STAY.** They fail earlier, they fail more cheaply, they
fail without a card, and they stop the ceremony being RUN at all. The return-time
check cannot un-ask a card that has already answered; what it stops is the result
being BELIEVED. Neither is the other's replacement.

**What is still not bound is which operation the profile asks the card to
perform.** The parameter bytes come from the profile, and this library will not
read meaning into a card's parameter bytes — that is the same boundary it holds
everywhere else. What the return-time check adds is a refusal to GUESS: two kept
card answers to one digest make it undecidable which is the signature, so it
throws rather than picking. A single signing command with whatever parameters the
profile likes is still accepted, and that is the honest floor — the chain of
custody of the octets, not a pretence of card semantics. Nor is it a claim that a
signature VERIFIES: this library holds no public key and performs no
verification.

[`CARD-PROFILE.md`](CARD-PROFILE.md) documents the vocabulary and the shape each
standard operation must have; `Sources/EIDKit/Profile/ProfileRefusals.swift`
states each refusal and what it is for, and
`Sources/EIDKit/Profile/ValueProvenance.swift` states the return-time check and
the argument that its stamp cannot be forged from a profile.

---

## 12. What the specification corpus pins, and what it cannot prove

The cryptographic core is judged against a corpus of known-answer vectors in
`Tests/EIDKitTests/Fixtures/spec-known-answer-vectors.json`. It is worth
understanding what kind of evidence that is, because "we have test vectors" is a
claim people make about mirrors.

**No vector was produced by the code under test.** Every value came from at least
two of three independent sources, and is trusted only where two agree:

1. **The published document** — ICAO Doc 9303 Part 11, BSI TR-03110 Part 3,
   RFC 4493, RFC 5639, FIPS 186-4, NIST SP 800-38A and SP 800-38B.
2. **A reference written from the specification text**, in Python over the
   `openssl` command line, sharing no code with this library.
3. **BouncyCastle**, driven from a small JVM harness — a mature independent
   implementation of the same standards, and the crypto provider of the Android
   twin, so a vector it computes is one both platforms can be held to.

A value that (2) and (3) agree on, and that lands on a figure printed in a
document, cannot be a shared misreading of the specification, because two of the
three never read it. **The rejected alternative was to capture vectors from the
implementation and label them "baseline"**, which would have been an afternoon's
work and worth nothing: a mirror is not an oracle.

**What is covered, and from where:**

| Area | Anchored by |
|---|---|
| AES-CMAC | RFC 4493 §4 and SP 800-38B D.1–D.3, plus every message length across a block boundary |
| AES-CBC and AES-ECB | SP 800-38A F.1 and F.2, all three key lengths |
| Key derivation | the published BAC worked example (Triple-DES), the published PACE worked example (AES-128), and the longer AES key lengths |
| PACE Generic Mapping | the full published chain on BrainpoolP256r1, and the same procedure on NIST P-256 |
| Secure messaging | the complete published Triple-DES transcript — commands, responses and the counter at every step |
| Send sequence counter | the increment rule, proved by that transcript; the width, tested directly |
| The PACE ceremony end to end | the published worked example replayed through the real `doPACE` |

**What it does NOT prove, stated rather than left to be discovered:**

* **No published AES secure-messaging transcript was found.** That group is
  computed by BouncyCastle over the PACE example's published session keys, and it
  is the one group in the corpus with no published anchor at all. Every vector in
  it says so in its own `example` field — `"no published worked example for AES
  secure messaging"` — and carries `"provenance": "bouncycastle"`, so the weaker
  evidence is labelled at each vector rather than inferred. The Android twin goes
  one further and asserts by test that this is the ONLY such group, which stops a
  second appearing quietly; that control does not exist on this side.
* **No published PACE worked example on a NIST curve exists.** Those vectors are
  computed. They prove curve-independence, not conformance.
* **Three subsection numbers are uncertain, and the corpus says so per vector**
  in a `citationStatus` field rather than asserting a clause it cannot stand
  behind. The values are certain and the appendices are identified by title; it
  is the sub-numbering that is flagged. A citation nobody can check is worse than
  a gap.
* **None of it is card proof.** A green CI run is not card proof and must never
  be described as one.

**The corpus is one file on both platforms.** The Android twin holds a
byte-identical copy and pins its SHA-256; two implementations that agree with
each other can be wrong together, and only a spec-derived oracle that is the SAME
FILE on both sides says otherwise. A corpus that drifts is worse than no corpus,
because it still looks like a check. Changing a vector means changing it in both
repositories in one review, at which point both pins fail until both are updated.

### The internal seam that makes the end-to-end replay possible

`doPACE` draws two random private keys, so a published ceremony cannot be driven
through it unmodified — which for a long time left the ARITHMETIC pinned and the
ORDER the data objects are exchanged in pinned by nothing.
`Sources/EIDKit/Protocols/PACEPrivateKeySource.swift` supplies those two values
and only those two — the two TR-03110-3 §3.2.2 and §3.2.3 require to be random.

It is safe for three reasons, each independently answering a different objection:

1. **It is internal.** `PACEHandler.privateKeySource` is not public and no
   consumer of this package can reach it. A seam an application could set would
   be a way to destroy PACE from outside the library.
2. **The default is the CSPRNG and is what production runs**, and a test asserts
   the default, so the seam cannot quietly become a behaviour change.
3. **Using it is loud.** Every supplied scalar is logged at error level, by role,
   with no key material in the message.

**The password key is deliberately not in the seam.** It is derived from the
password by a published function and is already pinned by the corpus, so a seam
there would reveal nothing and endanger everything.

The replay asserts the round-trip count and their order, which data object each
value is carried in, and — through behaviour, since the keys are not readable —
that the session keys reaching secure messaging are the published ones with the
counter starting at zero. One value in it is deliberately not the document's, and
the test says so: the published password key comes from an MRZ by way of a digest
seed, while `doPACE` derives from the password's own octets. From the recovered
nonce onward every value is the document's, and the published password key and
its ciphertext are pinned separately.

---

## 13. Not implemented, and why each is a boundary rather than a gap

[`POSITIONING.md`](POSITIONING.md) lists these for someone deciding whether to
adopt the library. The engineering reason for each, in one line:

* **One real card, and the fix it forced is not yet re-proven.** Every test is
  synthetic. The one real card this library has met found a defect the whole
  suite missed (§7, the shape guard in `unprotect`); the fix has not yet
  been run against a card. This is the limit that matters most and no amount of
  green CI moves it.
* **Finite-field PACE.** The key exchange is elliptic-curve only. TR-03110 makes
  Brainpool curves the default for eID and every target card offers them;
  carrying a second key-agreement path no card exercises would be untested code
  on the most security-sensitive page of the ceremony. A card offering only
  finite-field Diffie-Hellman is refused with an error naming that reason.
* **No Chip Authentication, Terminal Authentication or Passive Authentication.**
  The document-security-object machinery was removed deliberately. If your threat
  model requires proving the data on the card was signed by a legitimate issuer,
  this library does not do that.
* **PACE-CAM and Integrated Mapping are REFUSED, not downgraded.** CAM differs
  from Generic Mapping only in step 4, where the chip returns encrypted
  chip-authentication data — which is the entire point of CAM and is the thing
  this library cannot verify. Running a CAM card through the Generic Mapping
  ceremony and reporting success would report a property that was never checked.
  A protocol that is not implemented must fail, not quietly become the weaker one
  standing next to it.
* **iOS is contactless-only.** USB CCID reader support is a capability of the
  Android twin, and no layer above the transport asks which kind of reader is
  attached.
* **There is no card-recognition tree.** The loader validates exactly the profile
  it is handed. Designing automatic detection against a sample size of one would
  be guesswork; the schema leaves room for it as an additive change.
