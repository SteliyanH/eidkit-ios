# Wave 3 — finishing the Diffie-Hellman deprecations

Mission: retire the DH family of OpenSSL 3 deprecations left behind by wave 2,
proving every substitution byte-identical against the pre-migration output.

Baseline commit for the new parity vectors in this note: `bf52a8f`.
Pre-existing vectors remain those of `b05558f`, unchanged.

---

## 1. The decision, and its cost

**DECISION.** Move `doDHMappingAgreement` and the `getPublicKeyData` fallback
entirely onto the OpenSSL 3 parameter interface — `EVP_PKEY_todata`,
`EVP_PKEY_derive` with `OSSL_EXCHANGE_PARAM_PAD`, `EVP_PKEY_fromdata` — and
retain the nine `EC_KEY`/`EVP_PKEY_*_EC_KEY` deprecations unchanged.

**COST.** The mapped finite-field parameters are now a provider-native `DHX`
key carrying explicit `p`, `q`, `g'` and **no group name**. Anything downstream
that identifies a group by NAME sees nothing for it. Exactly one function does:
`OpenSSLUtils.decodePublicKeyFromBytes`, which is unreachable on the
finite-field path because `generateEphemeralKeyPair` refuses DH before it.
Recorded in §5 rather than fixed, because fixing it would change a function the
parity fixture pins for a case nothing can reach.

---

## 2. What the previous council got wrong, and why it was easy to get wrong

The wave 2 note stated, of `doDHMappingAgreement`:

> There is no OSSL_PARAM route to a DH group with a caller-chosen generator
> that is not one of the named RFC groups.

**That is false on OpenSSL 3.6.3, and it was never measured.** It was reasoned
by ANALOGY from the elliptic-curve case, which *was* measured and *is* true:
`EVP_PKEY_keygen` over mapped EC parameters re-materialises the group from its
curve name and silently restores the standard generator.

The analogy does not hold, and the reason it does not is structural:

| | elliptic curve | finite field |
| --- | --- | --- |
| domain parameters are | a curve, which OpenSSL may encode by NAME | three integers |
| a named-curve encoding | exists, and TR-03110 makes it the default for Brainpool | does not exist |
| `EVP_PKEY_fromdata` with explicit parameters | builds only `EC_GROUP_new_curve_GFp` groups; drops the named encoding | stores `p`, `q`, `g` verbatim |
| `EVP_PKEY_generate` over them | **restores the standard generator** | **keeps the caller's generator** |

Measured on 3.6.3 (`scratchpad/probe.c`, `probe3.c`):

```
[5] fromdata DHX with explicit p,q,custom g
    DHX : fromdata=1
    DHX : read back p=1 q=1 g=1 | p same=1 q same=1 g same=1
    DHX : group name ok=0 (expect NOT a named group)
    DHX : keygen over explicit params init=1 gen=1
    DHX : generated key's g == custom g: 1
```

The lesson: **a deprecation retained for a reason that was inferred rather than
measured is a deprecation retained for no reason.** Wave 2's EC retentions carry
the word MEASURED and a description of the wrong output. Its DH retention did
not, and that is the tell that should have been read.

---

## 3. The three substitutions, and the trap in each

### `EVP_PKEY_get1_DH` + `DH_get0_pqg` -> `EVP_PKEY_todata`

The obvious substitution is `EVP_PKEY_get_bn_param(key, "p", …)`, matching how
`getPublicKeyData` already reads `"pub"`. **It does not work.** Measured on a
key built through `EVP_PKEY_set1_DH`:

```
get_bn_param(p   ) = 0   err: get_dh_dsa_payload_p: unsupported key type
get_bn_param(q   ) = 0
get_bn_param(g   ) = 0
get_bn_param(pub ) = 1
```

The same key answers `"pub"` and refuses `"p"`. `EVP_PKEY_todata` exports both
legacy and provider-native keys and returns all five, so it is the only reader
that works on every shape this library can be handed. The test fixtures build
legacy keys ON PURPOSE — so the migration does not move when the library does —
which makes this not a hypothetical shape.

### `DH_size` + `DH_compute_key` -> `EVP_PKEY_derive`

`EVP_PKEY_derive` needs a peer `EVP_PKEY`, and the peer must be built from the
mapping key's OWN `p`, `q`, `g` rather than from a group name — the mapping key
may carry explicit parameters and no name.

**Its type name must match the private key's.** Measured:

```
derive(legacy DHX priv, DHX peer, pad=0): len=127 first=93  H matches: 1
derive(legacy DHX priv, DHX peer, pad=1): len=128 first=00  H matches: 1
derive(legacy DHX priv, DH  peer      ): FAILED
    EVP_PKEY_derive_set_peer_ex: operation not supported for this keytype
```

So the name is taken from `EVP_PKEY_get_base_id`, not from
`EVP_PKEY_get0_type_name` — which answers the legacy ASN.1 method's name,
`"X9.42 DH"` with a space, for a `set1_DH` key.

### `DHparams_dup` + `DH_set0_pqg` + `EVP_PKEY_set1_DH` + `DH_free` -> `EVP_PKEY_fromdata`

Four calls become one, and the ephemeral group never exists as a raw `DH*` that
has to be freed on every error path.

---

## 4. The zero-stripping hazard, third encounter

`DH_compute_key` strips leading zero bytes. **So does `EVP_PKEY_derive`**, by
default, on a DH key — measured above: `pad=0` returns 127 bytes where the
modulus is 128. The naive substitution reproduces the hazard.

Here the pad turns out not to change the ANSWER, and the reason is worth
writing down so nobody mistakes it for luck: `H` is wanted as a BIGNUM, and
`BN_bin2bn` reads `00 93 5D …` and `93 5D …` to the same value. Padded and
stripped give the identical `H`.

**The pad is set anyway.** An octet string whose LENGTH depends on its VALUE is
a hazard waiting for the next caller, and the next caller will not read this
paragraph. `computeSharedSecret` already sets it (`OpenSSLUtils.swift`), and
the mapping goes through that function rather than open-coding a derive.

### The vectors

A short shared secret cannot be chosen, only searched for, and it happens about
once in 256. Wave 2 searched `dh_1024_160` only. Wave 3 searches **all three**
RFC 5114 groups — a vector short in one group says nothing about another, and
TR-03110 Table 6 allows all three:

| group | exponent found | true secret | modulus |
| --- | --- | --- | --- |
| `dh_1024_160` | `…0010311A` | 127 | 128 |
| `dh_2048_224` | `…00163BC8` | 255 | 256 |
| `dh_2048_256` | `…000BD77E` | 255 | 256 |

---

## 5. Proof

`Tests/EIDKitTests/Fixtures/crypto-parity-vectors.json` gains a
`dhMappedGenerator` section: `p`, `q` and the mapped `g'` for six vectors,
captured at `bf52a8f` from `doDHMappingAgreement` BEFORE the substitution, by
the committed generator.

The shared-secret inputs are **frozen and kept separate**. Their
`baselineSecretHex` records wave-1 behaviour, including the corrupt
`935D…ADB8 00`, and re-running the capture must not be able to overwrite that
record with a later implementation's output. Re-running the generator at
`bf52a8f` reproduced every wave-1 section byte for byte, which is how the
separation was checked.

Three assertions, in `DHGenericMappingTests`:

- `testTheMappedGeneratorReproducesTheCapturedBaselineExactly` — byte parity for
  all six, with `p` and `q` asserted beside `g'`, so a substitution that
  silently re-derived the group cannot pass.
- `testTheMappedGeneratorIsCorrectInEveryGroupWhenTheSecretIsShort` — the three
  short vectors recomputed from TR-03110 §3.4.1, because byte parity alone
  would be satisfied by faithfully reproducing a WRONG baseline.
- `testTheShortSecretVectorsAreActuallyShort` — so the two above cannot pass
  vacuously on vectors that never exercised the hazard.

**Negative control, run before this was believed.** The wave-1 defect was
reintroduced deliberately — strip the leading zeros, left-align in a full-width
buffer — and the suite was re-run:

```
testTheMappedGeneratorReproducesTheCapturedBaselineExactly   FAILED
testTheMappedGeneratorIsCorrectInEveryGroupWhenTheSecretIsShort  FAILED
testTheMappedGeneratorIsCorrectWhenTheMappingSecretIsShort   FAILED
testTheMappedGeneratorIsCorrectForEveryFixtureVector         FAILED   (8 assertions)
testBothPartiesMapToTheSameGenerator                         passed
testTheMappingAcceptsAFreshlyGeneratedMappingKey             passed
```

The last two lines are the point. **A symmetric-agreement test cannot see this
defect**, because both parties make the same mistake and agree on the wrong
generator; and a test over randomly generated keys sees it once in 256 runs, as
a flake. Only the searched-for vectors bite every time.

---

## 6. What is left, and why

Nine deprecated symbols, fourteen call sites, **all elliptic curve**,
header-verified against `OSSL_DEPRECATEDIN_3_*` in the shipped 3.6.3 headers:

| symbol | where |
| --- | --- |
| `EC_KEY_new`, `EC_KEY_free`, `EC_KEY_get0_group`, `EC_KEY_set_group`, `EC_KEY_generate_key`, `EVP_PKEY_get0_EC_KEY`, `EVP_PKEY_set1_EC_KEY` | `PACEHandler.generateEphemeralKeyPair` |
| `EVP_PKEY_get1_EC_KEY`, `EC_KEY_dup`, `EC_KEY_free`, `EC_KEY_get0_group`, `EC_KEY_set_group`, `EVP_PKEY_set1_EC_KEY` | `PACEMapping.doECDHMappingAgreement` |

Retained for the reason in §2, which for the curve case IS measured. Not
relitigated.

### The compiler CAN see them

Wave 2 recorded, as finding 4: *"The OpenSSL-Package binary distribution's
headers do not carry deprecation attributes through to the library target, so
`xcodebuild build` reports ZERO deprecation warnings … Grep, do not trust the
build log."*

**That is no longer true, and may never have been.** `xcodebuild build` at this
commit reports exactly nine distinct OpenSSL deprecation warnings, and they are
exactly the nine above. No build setting was changed to make that happen. Grep
remains the sound method — a warning-based audit depends on which target,
toolchain and package version are in play — but the build log is now a second
independent witness, and it agreed with the grep on every count.

---

## 7. Not done, and left for whoever needs it

- **`decodePublicKeyFromBytes` identifies a group by NAME.** The mapped
  finite-field parameters now have none. Unreachable today, because
  `generateEphemeralKeyPair` refuses DH before it, and finite-field PACE is a
  declared scope boundary. Whoever implements finite-field PACE must give that
  function an explicit-parameter path; `OpenSSLUtils.finiteFieldKey` is the
  piece it needs and already exists.
- **`tools/openssl-deprecation-allowlist.txt` carries nine stale entries** for
  the DH symbols this wave removed. The gate reports them as "no longer called
  (safe to remove)" and passes. That file belongs to the squad that built the
  gate; it is named here rather than edited.
- The wave 2 note claims its retained-deprecation table is mirrored in
  `docs/API-NAMES.md`. It is not — the manifest was rewritten at `64e336c` and
  carries no deprecation table. The allowlist above is now the real manifest.
