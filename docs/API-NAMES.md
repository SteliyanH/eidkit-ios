# EIDKit — API name manifest

**Status:** binding for `eidkit-ios`; binding on `eidkit-android` when it is written.
**Schema version covered:** 1.x
**Last verified against the source tree:** 2026-09-01

---

## Why this document exists

The two platform libraries must read as translations of each other. That is not
an aesthetic preference — it is the mechanism that keeps them from diverging the
way their predecessors did. `EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4 lists
eleven concrete disagreements between the Android and iOS implementations of the
same protocol, several of which existed only because the two codebases had
different names for the same idea and nobody noticed they had drifted apart.

YubiKit is the precedent: `yubikit-ios` and `yubikit-android` share a type
vocabulary, and a reviewer who knows one can review the other.

**A rename after `eidkit-android` exists is a cross-repository change.** Getting
these names right now costs nothing; getting them wrong costs a coordinated
rename across two repositories and every application that consumes them.

### The rules

1. **Type names are identical across Swift and Kotlin.** No `I` prefix, no
   `Impl` suffix, no platform decoration.
2. **Method names are identical**, in `lowerCamelCase`, which both languages
   use.
3. **Enum case names are identical**, in `lowerCamelCase`. Kotlin's convention
   is `SCREAMING_SNAKE_CASE` for enum entries; **EIDKit does not follow it**,
   because a case name that differs between platforms is a case name someone
   will mistranslate. Kotlin sealed-class subtypes are `UpperCamelCase` by
   necessity and map to the Swift case of the same name.
4. **Profile keys, operation names, native operation names and context variable
   names are wire format.** They appear in JSON that both platforms parse, so
   they are identical by definition, not by convention.
5. **Where a platform difference is unavoidable it is recorded below**, with the
   reason. There are exactly four.

---

## 1. Transport

| Name | Kind | Notes |
|---|---|---|
| `CardTransport` | protocol / interface | `transceive(_:)` is the only requirement. |
| `CardTransportCapabilities` | struct / data class | `maxCommandLength`, `maxResponseLength`, `supportsExtendedLength`, `isRemovable`. |
| `CardTransportWrapper` | protocol / interface | Has a `base`. |
| `CardTransportChain` | struct / class | Assembles the decorator stack. |
| `ExtendedLengthAdapter` | class | |
| `GetResponseWrapper` | class | `61xx`. |
| `WrongLengthRetryWrapper` | class | `6Cxx`. |
| `SecureMessagingWrapper` | class | `install(_:)`, `remove()`, `isEstablished`. |
| `RecordingWrapper` | class | `transcript`, `reset()`. |
| `LoggingWrapper` | class | |
| `ReplayTransport` | class | Replays a `TranscriptEntry` list. |
| `TranscriptEntry` | struct / data class | `command`, `response`. |
| `CommandAPDU` | struct / data class | `cla`, `ins`, `p1`, `p2`, `data`, `le`, `rawEncoding`, `serialize()`. |
| `ResponseAPDU` | struct / data class | `data`, `statusWord`, `sw1`, `sw2`, `rawEncoding`. |
| `StatusWord` | struct / data class | `sw1`, `sw2`, `value`, `isSuccess`, `hasMoreDataAvailable`, `indicatesWrongLength`, `hexString`. |
| `NFCCardTransport` | class | **iOS only.** |

**Divergence 1 — the transceive signature.** The architecture document sketches
`transceive(ByteArray) -> ByteArray`, and Android's existing `IEIDDevice` has
that shape. EIDKit's is `transceive(CommandAPDU) -> ResponseAPDU`.

The reason is byte parity, not taste. On iOS the command bytes that reach the
card are produced by CoreNFC from `NFCISO7816APDU`, exactly as the
pre-extraction implementation produced them. Routing everything through a
byte-array signature would have put EIDKit's own encoder in that path and made
the extraction capable of changing what a card sees. `CommandAPDU` therefore
carries the logical fields, and additionally carries `rawEncoding` for the
finished byte strings secure messaging emits.

Android should adopt the same typed signature, keeping `transceiveData(ByteArray)`
as the raw device interface underneath it. That is also what YubiKit does.

---

## 2. Card session

| Name | Kind | Notes |
|---|---|---|
| `CardSession` | class | |
| `CardConnection` | protocol / interface | `withTransport(_:)`, `report(_:)`. |
| `CardSessionStatus` | enum / sealed class | `waitingForCard`, `connected`, `establishingSecureChannel`, `readingCard`, `writingCard`, `success`, `failed`. |
| `DirectCardConnection` | class | Over an already-open transport. |
| `NFCCardConnection` | class | **iOS only.** `StatusMessageProvider` is `@Sendable`; see below. |
| `ChunkedReadPolicy` | struct / data class | `chunkSize`, `degradedChunkSize`, `degrade()`. |

### `CardConnection` is deliberately NOT actor-isolated

Both platforms keep it unisolated. `withTransport` takes a body that is not
`Sendable` and returns a generic `T`; isolating the protocol to an actor or to
the main actor would force every caller of the public API to move values across
a boundary they cannot cross, and would put a threading model into a contract
that is meant to describe names.

Implementations synchronise themselves instead. `NFCCardConnection` guards its
reader session and its pending connect with one lock, and funnels every path
that can complete a connect through a single claim so the continuation is
resumed exactly once. Android's counterpart faces the same shape — `IsoDep`
callbacks arrive off the main thread — and should solve it the same way rather
than by isolating the interface.

`NFCCardConnection.StatusMessageProvider` is `@Sendable`. The closure is called
both from `report(_:)`, on the card session's executor, and from inside CoreNFC
delegate callbacks, on CoreNFC's queue. It always was; the annotation only makes
the host aware of it. Kotlin has no equivalent annotation, so the Android
counterpart carries the requirement in its documentation instead — **the fourth
recorded platform difference**, and one of form only.

`CardSession` commands, one per ISO instruction:

| Method | Instruction |
|---|---|
| `transmit(_:accepting:overrides:)` | — |
| `select(file:accepting:overrides:)` | SELECT |
| `readBinary()` | READ BINARY, chunked |
| `readBinaryWholeFile()` | READ BINARY, one extended-length command |
| `reduceReadChunkSize()` | — |
| `manageSecurityEnvironment(p1:p2:keyReference:)` | MSE |
| `verify(credential:value:)` | VERIFY |
| `changeReferenceData(p1:p2:data:)` | CHANGE REFERENCE DATA |
| `performSecurityOperation(p1:p2:data:le:)` | PSO |
| `setAuthenticationTemplate(oid:keyReference:domainId:)` | MSE:Set AT, for PACE |
| `generalAuthenticate(data:expectedLength:isLast:)` | GENERAL AUTHENTICATE |

---

## 3. Errors

Three enums. Kotlin models each as a sealed class with `UpperCamelCase`
subtypes of the same names.

### `CardError`

`wrongPin(attemptsLeft:)` · `authenticationMethodBlocked` ·
`conditionsOfUseNotSatisfied` · `securityStatusNotSatisfied` · `fileNotFound` ·
`verificationFailed` · `profileDefined(name:statusWord:)` ·
`unexpectedStatusWord(_:)` · `malformedResponse(reason:)` ·
`cannotDecodeASN1Length` · `invalidASN1Value(expectedTag:)` ·
`malformedCertificate` · `secureMessagingDataObjectMalformed(tag:)` ·
`secureMessagingChecksumMismatch` · `secureMessagingMissingMandatoryObject` ·
`secureMessagingWrapFailed(reason:)` · `paceFailed(step:reason:)` ·
`paceNotSupported` · `unsupportedCipherAlgorithm(_:)` ·
`unsupportedKeyAgreementAlgorithm(_:)` · `unsupportedMappingType(_:)` ·
`unsupportedDomainParameters(_:)` · `unsupportedDigestAlgorithm(_:)` ·
`unsupportedKeyLength(cipher:keyLength:)` · `transport(_:)` · `profile(_:)` ·
`openSSL(_:)`

The last one is `openSSL` on iOS and will be `bouncyCastle` on Android — the
only case name that legitimately differs, because it names the underlying
provider. Everything else is identical.

### `TransportError`

`notConnected` · `connectionLost` · `communicationFailed` ·
`moreThanOneCardFound` · `unsupportedCard` · `commandTooLong(length:maximum:)` ·
`truncatedResponse(byteCount:)` · `malformedCommand(reason:)` · `cancelled` ·
`readingUnavailable` · `getResponseChainTooLong(exchanges:)` ·
`sessionAlreadyInProgress`

`getResponseChainTooLong(exchanges:)` was missing from this list and is not new;
it is raised by the `61 xx` chain bound in `GetResponseWrapper`.

`sessionAlreadyInProgress` IS new. A connection may hold one reader session at a
time, and a second concurrent `withTransport` now says so instead of orphaning
the first caller on a continuation that will never be resumed. Android's
counterpart must raise the same case for the same reason: `IsoDep` is equally
single-session.

### `ProfileError`

`notValidJSON(_:)` · `missingRequiredField(path:)` · `wrongType(path:expected:)` ·
`unknownField(path:)` · `invalidValue(path:reason:)` ·
`unsupportedSchemaVersion(found:supported:)` · `danglingReference(path:name:)` ·
`unresolvedVariable(_:)` · `undefinedOperation(_:)` ·
`requiredCapabilityMissing(_:)` · `unregisteredNativeOperation(_:)` ·
`unexpectedStatusWord(operation:step:statusWord:)`

### `PACEStep`

`setAuthenticationTemplate` · `encryptedNonce` · `mapNonce` · `keyExchange` ·
`keyAgreement` · `completion`

**None of these carry a meaning in their message text.** No code on either
platform may branch on an error's description. That pattern is what this
taxonomy exists to delete.

---

## 4. Profile

| Name | Kind |
|---|---|
| `CardProfile` | struct / data class |
| `CardProfileLoader` | namespace / object |
| `ProfileFile` | struct / data class |
| `ProfileCredential` | struct / data class |
| `ProfileKey` | struct / data class |
| `ProfileKeySlot` | struct / data class |
| `ProfileOperation` | struct / data class |
| `ProfileStep` | struct / data class |
| `ProfileValue` | enum / sealed class |
| `ProfileStepKind` | enum |
| `FileSelectionMode` | enum |
| `CredentialKind` | enum |
| `CardKeyType` | enum |
| `StatusWordPattern` | struct / data class |
| `StatusWordMapping` | enum / sealed class |
| `StatusWordTable` | struct / class |
| `StepInterpreter` | class |
| `OperationContext` | struct / data class |
| `RuntimeValue` | enum / sealed class |
| `NativeOperation` | typealias / fun interface |

`CardProfile` members: `schemaVersion`, `profileVersion`, `cardIdentifier`,
`cardName`, `files`, `fileGroups`, `credentials`, `keys`, `statusWords`,
`operations`, `isTemplate`, `validate(requiringOperations:)`,
`operation(named:)`, `file(named:)`, `credential(named:)`, `key(named:)`.

`CardProfileLoader` members: `load(data:)`, `load(contentsOf:)`, `template()`.
On Android `load(contentsOf:)` becomes `load(stream:)` — **divergence 2**, and
an unavoidable one: Android reads profiles from APK assets, which are streams
and not files. Neither platform exposes a URL-taking overload, so neither has a
place to grow network loading behind.

`CardKeyType` cases: `rsa`, `ec`. **It carries no byte value.** Which reference
byte identifies an RSA or an EC key is card knowledge and lives in the
profile's `keys` section. The predecessor put it in the enum's raw value and
then hard-coded `.rsa` at both call sites.

### Wire format — identical by definition

Profile section keys:
`schemaVersion` · `profileVersion` · `card` · `files` · `fileGroups` ·
`credentials` · `keys` · `statusWords` · `operations`

Step keys:
`op` · `file` · `wholeFile` · `into` · `p1` · `p2` · `keyRef` · `data` · `le` ·
`credential` · `native` · `expectSw` · `onSw`

Step operations:
`select` · `readBinary` · `mse` · `generalAuthenticate` · `verify` ·
`changeReferenceData` · `pso` · `native`

Status word mapping values:
`wrongPin` · `authenticationMethodBlocked` · `conditionsOfUseNotSatisfied` ·
`securityStatusNotSatisfied` · `fileNotFound` · `verificationFailed` · `custom`

File selection modes: `MF` · `FID` · `DF` · `PATH`
Credential kinds: `PACE`
Key slot names: `rsa` · `ec`

Variable references are `$` followed by a dotted name. The resolvable profile
paths are `$keys.<name>.ref`, `$keys.<name>.signatureLength`,
`$credentials.<name>.keyRef` and `$credentials.<name>.length`. Anything else
resolves against the operation context. **There is no expression language.**

---

## 5. Protocol engines

| Name | Kind |
|---|---|
| `PACEHandler` | class |
| `PACEChannel` | protocol / interface |
| `PACEInfo` | class |
| `PACEMappingType` | enum — `gm`, `im`, `cam` |
| `SecurityInfo` | class |
| `CardAccess` | class |
| `SecureMessaging` | class |
| `SecureMessagingAlgorithm` | enum — `des`, `aes` |
| `SecureMessagingSessionKeyGenerator` | struct / class |
| `SecureMessagingSessionKeyGenerator.Mode` | enum — `encryption`, `mac`, `pace` |
| `HashAlgorithm` | enum — `sha1`, `sha256`, `sha384`, `sha512` |

`constantTimeEquals(_:_:)`: a free function on both platforms. Not decoration —
it is the comparison `SecureMessaging` uses to verify DO'8E', and naming it
identically is how a reviewer confirms both platforms verify the same way.

### OPEN ITEM FOR THE ANDROID MISSION

`CardSecureMessaging.checkMac` compares with `ByteArray.contentEquals`, which
returns on the first differing byte. The checksum it compares is chosen by
whoever controls the contactless link, so that comparison is a timing oracle:
rejection latency leaks the expected checksum a byte at a time, reducing a
forgery from 2^64 to roughly 8 x 256 trials. Android must grow the same
`constantTimeEquals` (`MessageDigest.isEqual` is the JDK primitive) and use it
there.

Android's `checkMac` is otherwise CORRECT and was the reference for the iOS
fix: it slices the COMPUTED checksum, where iOS sliced the card's. **This is a
twelfth divergence, iOS-only, and is not in the eleven listed in
`EIDREADER_LIBRARY_ARCHITECTURE.md` §2.4.** Full write-up in
`.war-council/architecture/wave2-crypto-relight.md`.

`PACEHandler`: `init(cardAccess:channel:)`, `doPACE(password:keyReference:)`,
`hashChallenge(_:)`.

`PACEChannel`: `setAuthenticationTemplate(oid:keyReference:domainId:)`,
`generalAuthenticate(data:expectedLength:isLast:)`,
`installSecureMessaging(_:)`.

`PACEInfo` retains its `getX()` accessors — `getObjectIdentifier()`,
`getProtocolOIDString()`, `getMappingType()`, `getKeyAgreementAlgorithm()`,
`getCipherAlgorithm()`, `getDigestAlgorithm()`, `getKeyLength()`,
`getDomainId()`, `getParameterSpec()`, `createMappingKey()` — rather than
becoming Swift properties. **Divergence 3**, and a deliberate one: these names
match the Android implementation and JMRTD, which is what a reviewer checking
this code against TR-03110 will have open beside it. Idiomatic Swift would
prefer properties; correspondence with the specification and the twin
implementation wins.

---

## 6. Operations — the public API

| Name | Kind |
|---|---|
| `EIDReader` | class |
| `SignedChallenge` | struct / data class |
| `CertificateChain` | struct / data class |
| `StandardOperation` | namespace / object |
| `NativeOperationName` | namespace / object |
| `ContextKey` | namespace / object |
| `StandardNativeOperations` | namespace / object |

```
EIDReader(profile:connection:recordTranscripts:)
    signChallenge(challenge:pin:can:keyType:) -> SignedChallenge
    changePin(oldPin:newPin:can:)
    unblockCard(puk:newPin:can:)
    readCertificateChain(pin:can:) -> CertificateChain
    run(operationNamed:context:)
```

`newPin` on `unblockCard` is a parameter with no default. The predecessor wrote
a fixed literal into the card there.

`keyType` on `signChallenge` is a parameter with no default. The predecessor
hard-coded it at both call sites.

`StandardOperation`: `establishSession` · `signChallenge` · `changePin` ·
`unblockCard` · `readCertificateChain`

`NativeOperationName`: `parseCardAccess` · `pace` · `hashChallenge`

`ContextKey`: `can` · `pin` · `puk` · `newPin` · `challenge` · `cardAccess` ·
`hashedChallenge` · `signedChallenge` · `certificate` · `certificateChain`

`SignedChallenge`: `signature`, `certificate`, `certificateChain`, and the
Base64 conveniences `signatureBase64`, `certificateBase64`,
`certificateChainBase64`.

`CertificateChain`: `certificate`, `chain`, `certificateBase64`, `chainBase64`.

---

## 7. Certificates and cryptographic support

| Name | Kind | Notes |
|---|---|---|
| `X509Wrapper` | class | `fields()`, `pemString()`, `fingerprint`, `issuerName`, `subjectName`, `serialNumber`, `signatureAlgorithm`, `publicKeyAlgorithm`, `notBefore`, `notAfter`. |
| `CertificateField` | enum | `fingerprint`, `issuerName`, `subjectName`, `serialNumber`, `signatureAlgorithm`, `publicKeyAlgorithm`, `notBefore`, `notAfter`. |
| `OpenSSLUtils` | namespace / object | **iOS only**; Android's counterpart is BouncyCastle-backed and is not part of the shared surface. |
| `OpenSSLError` | enum | **iOS only.** |
| `OSSLParameter` | enum | **iOS only.** OSSL_PARAM lifetime management; meaningless on Android. |

`ASN1Item` and `SimpleASN1DumpParser` were REMOVED from this manifest and from
the library. They were a tree of nodes scraped out of the text that OpenSSL's
`ASN1_parse_dump` prints for human readers, and they parsed EF.CardAccess —
meaning an OpenSSL release that reformatted a line could have changed which
curve PACE negotiated. EF.CardAccess is now decoded as DER with `swift-asn1`,
and the two names never need to exist on Android. Android's counterpart should
decode with BouncyCastle's ASN.1 layer and must NOT grow an equivalent.

### The parity fixture is a SHARED artefact

`Tests/EIDKitTests/Fixtures/crypto-parity-vectors.json` is not iOS-only.
It holds AES-CMAC outputs, elliptic-curve public key encodings, ECDH and DH
shared secrets, the three RFC 5114 group parameters and the DER encodings of the
PACE object identifiers, captured from the pre-migration implementation.

**eidkit-android should run the same file through BouncyCastle.** Two libraries
that agree on it are translations of each other in the only sense that matters,
and a divergence in any row is a divergence a real card would eventually find.

Two rows carry deliberate divergences and are marked in the file:

1. `dh_1024_160-SHORT-SECRET` has both a `baselineSecretHex` and a
   `trueSecretHex`. The baseline is the wave-1 iOS bug; the true value is the
   fixed-length left-zero-padded integer TR-03110 calls Z, which is what
   BouncyCastle already produces. **Android is the correct one here** and needs
   no change.
2. The DO'8E' verification, described below.

`X509Wrapper` deliberately offers **no** country- or issuer-specific accessor.
The predecessor had one that split the subject on a hard-coded national
prefix, and an identity check that read the host application's user session
from inside the reader. Callers match identity themselves, against
`subjectName`.

---

## 8. Platform-only surface, complete list

Anything not on this list must exist on both platforms with the same name.

**iOS only:** `NFCCardTransport`, `NFCCardConnection`, `OpenSSLUtils`,
`OpenSSLError`, `CardTransportCapabilities.contactlessDefault`.

**Android only, anticipated:** `CCIDCardTransport`, `NFCCardTransport`
(its own implementation of the shared protocol), a BouncyCastle-backed
equivalent of `OpenSSLUtils`, and `CardProfileLoader.load(stream:)`.

USB CCID readers are Android-only. Per `war-council.yaml` that is modelled as a
capability the transport advertises — `CardTransportCapabilities.isRemovable`
and the length fields — and never as an assumption made by a layer above.

---

## Changing a name

Once `eidkit-android` exists, a change here is a change in two repositories and
in every application that consumes either. Before renaming anything:

1. Check whether the name appears in the wire format above. If it does, it is a
   **schema change**, and `schemaVersion` moves with it.
2. Change both repositories in the same review.
3. Update this document in the same commit as the code.
