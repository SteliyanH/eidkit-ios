# EIDKit — API name manifest

**Status:** binding for `eidkit-ios`; binding on `eidkit-android` when it is written.
**Schema version covered:** 1.x
**Last verified against the source tree:** 2026-09-01, after the API-shaping pass
(swift-certificates, typed throws, the reader-session seam, finite-field PACE scope).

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
   reason. There are exactly five.

### What the Kotlin twin must mirror, in one list

Everything in this document, but these are the ones with a shape and not just a
name, and the ones a translator is most likely to get wrong:

- **The reader-session seam** (§2.1). Six types and eight rules, of which rule 8
  — THE CONNECT LIFECYCLE AS ONE VALUE — is the one three consecutive reviews of
  the iOS implementation were spent arriving at. Android has the identical
  untestability problem with `IsoDep` and must solve it the same way.
- **`CardCertificate`** (§7) and its three field FORMATS. **One certificate
  reader, one rendering** — the reasoning in §7.1 applies to Android too.
- **The typed-throws map** (§3.1), including the five places that are
  deliberately untyped.
- **`TransportError.sessionAlreadyInProgress`** — `IsoDep` is equally
  single-session.
- **`constantTimeEquals`** (§5) — and Android must start using it in `checkMac`.
- **Finite-field PACE is out of scope** (§5) on both platforms.
- **The parity fixture** (§7.2), which is a shared artefact, not an iOS one.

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
| `NFCCardConnection` | class | **iOS only** as a name; its logic is now platform-neutral — see §2.1. |
| `ChunkedReadPolicy` | struct / data class | `chunkSize`, `degradedChunkSize`, `degrade()`. |

### 2.1 The reader-session seam — MIRROR THIS SHAPE

**This is the most important addition in this revision.** `NFCTagReaderSession`
cannot be constructed on a simulator, so before this seam existed **not one** of
the seven delegate paths through `NFCCardConnection` had ever been executed by a
test. The exactly-once resume guarantee was proven on `OneShotContinuation` in
isolation, while the WIRING into it was verified by reading — and four real bugs
were found in that wiring the moment the invariant was written down.

**Android has the identical problem.** `IsoDep` needs a physical tag and
`NfcAdapter.ReaderCallback` needs an `Activity`, so its callbacks are equally
unreachable from a JVM test. It must adopt this shape, not merely a shape.

| Name | Kind | Members |
|---|---|---|
| `CardReaderSession` | protocol / interface | `delegate`, `alertMessage`, `begin()`, `invalidate()`, `invalidate(errorMessage:)`, `connect(to:completionHandler:)` |
| `CardReaderSessionDelegate` | protocol / interface | `readerSessionDidBecomeActive(_:)`, `readerSession(_:didInvalidateWith:)`, `readerSession(_:didDetect:)` |
| `CardReaderSessionFactory` | protocol / interface | `isReadingAvailable`, `makeSession()` |
| `DetectedCard` | protocol / interface | `makeTransport() -> CardTransport?` |
| `ReaderSessionInvalidation` | enum / sealed class | `userCancelled`, `failed(reason:)` |
| `NFCReaderSessionFactory` | struct / class | **iOS only.** The CoreNFC implementation of the factory. |
| `ConnectLifecycle` | class | Internal to the connection, and NOT iOS-only. `claim()`, `release()`, `install(_:)`, `adopt(_:)`, `isAwaitingCard(on:)`, `takeForCard(on:)`, `takeForFailure(of:)`, `takeForReaderEnd(of:)`, `takeForAbandonment()`, `takeForFinish()`. See rule 8. |

Eight rules go with the shape, and each exists because breaking it produced a
concrete failure — four in the design, four found in review afterwards. RULE 8
SUBSUMES 5, 6 AND 7: those three are stated separately because each names a real
defect, but a translator who implements 5, 6 and 7 as three more ordering rules
will reproduce the iOS implementation's history, which was three consecutive
reviews each finding a new race in the seams between individually correct
critical sections.

1. **`delegate` is set AFTER the session is created, never at construction.**
   The owner records which session it is waiting on before any callback can
   arrive, because every callback is matched against that record. A callback
   from a not-yet-adopted session is indistinguishable from one belonging to an
   already-torn-down session, and is dropped — so a reader that called back
   synchronously from its constructor would resume nothing and hang the awaiting
   task forever. This was found by a test, not by reading: the first version of
   the seam passed the delegate to `makeSession()` and deadlocked.
2. **`makeSession()` returns null when the platform refuses.** That is one of
   the paths that must resume the awaiting task, and it is the one with no
   callback at all.
3. **`makeTransport()` is asked BEFORE connecting.** A card that does not speak
   ISO 7816-4 is refused without a connect attempt. Returning null is how
   "unsupported card" is expressed; it is not an error case.
4. **The platform's error taxonomy is translated at the edge**, into
   `ReaderSessionInvalidation`. `NFCReaderError` on iOS, and `TagLostException`
   and friends on Android, never reach the logic that decides what to do about
   them. Two cases is all the caller ever needed: the user closed the sheet, or
   something else happened.
5. **"A call is in flight" is EXPLICIT STATE, never derived from the
   continuation.** This is the one that bit hardest. The guard was
   `pendingConnect?.isPending`, and the continuation is not installed until
   inside the suspension — after the guard has run. A second caller arriving in
   that window passed the guard and overwrote the pending connect, and since a
   claim only ever reaches the CURRENT one, the first caller's continuation
   became unreachable and its task hung forever: the exact failure the seam
   exists to prevent. The same guard also went false again the moment a card was
   found, admitting a second connect while the first call's body was still
   running. A flag taken before the connect begins and released when the whole
   call ends closes both. **Android's `isPending` equivalent has the identical
   trap.**
6. **Teardown is IDENTITY-CHECKED.** A connect completion belonging to a session
   that has already been abandoned arrives whenever the reader gets round to it.
   An identity-blind teardown invalidates whichever session is current at that
   moment — so a stale completion from call #1 kills call #2's live session.
   Every teardown reached from a delegate callback must first confirm the
   session is still the current one.
7. **Cancellation is a resume path.** Cancelling the awaiting task must claim
   the continuation and invalidate the reader. Without a cancellation handler it
   is a ZERO-resume path: the task stays suspended until the reader happens to
   fire something, with the system sheet still on screen. A path that resumes
   zero times is exactly as bad as one that resumes twice, and the one-shot box
   only ever guarded the second. On iOS this is `withTaskCancellationHandler`;
   on Android, `suspendCancellableCoroutine`'s `invokeOnCancellation`.
8. **THE CONNECT LIFECYCLE IS ONE VALUE UNDER ONE LOCK, and claiming the
   continuation is the SAME TRANSITION as detaching the session it owns.** This
   is the rule the other three were converging on, and it is the one to
   implement.

   The iOS class kept three independent fields — an in-flight flag, the current
   session, the pending connect — each mutated in its own small, individually
   correct critical section. Three consecutive independent reviews each found a
   new defect in it, and every one of them had the same shape: A CONTINUATION WAS
   RESUMED WHILE THE SESSION IT OWNED WAS STILL REACHABLE BY SOMETHING ELSE.

     * cancellation resumed the caller in one critical section and invalidated
       the session in the next. The resumed task could throw out of the connect,
       release the slot, and let a NEW call adopt a NEW session in between — and
       the teardown, reaching for "the current session", took down the new one.
     * cancellation landing after the continuation was installed and before the
       session was adopted found nothing to tear down, resumed the caller, and
       left the connect closure to adopt, attach and begin a reader nobody was
       holding. On a phone that is a system sheet the user cannot dismiss.

   The remedy is not a fourth ordering rule. It is a state machine — `idle`,
   `claimed`, `connecting(continuation, session?)`, `running(session?)`, `spent`
   — in which the continuation exists ONLY inside `connecting`, beside the
   session it owns, and every transition that ends the wait removes both in the
   same critical section and returns them together. There is then no operation
   that yields a continuation without also yielding, or deliberately forgetting,
   its session: "resumed but not detached" stops being a sequence to avoid and
   becomes a value the type cannot hold.

   Two further properties fall out of it and should be copied:

     * `adopt` REFUSES when the operation is already over, which is what makes
       the caller — the only thing holding a session it has just created — end
       it rather than orphan it.
     * releasing the slot at the end of the call hands back any session no path
       took away, so "no session outlives the operation that created it" is a
       property of the type rather than of an argument that every path was
       covered. Three reviews were lost to that kind of argument.

   Kotlin has everything needed: a sealed class for the state, one `Mutex` or
   `synchronized` block, and `invokeOnCancellation` calling the same
   take-everything transition. **A `CancellableContinuation` and an `IsoDep`
   handle held in two separate fields is the same bug, and it will be found by
   the same third review.**
9. **A status message is addressed to the session the callback belongs to, never
   to "the current session".** The late-completion guard was on the resume only,
   so a connect that succeeded long after its session was abandoned still ran the
   status report — and the report addressed whichever session was current, so
   call #1's "connected" text appeared on call #2's sheet. Every message sent
   from a delegate callback goes to the session named in that callback, after the
   transition has confirmed it is still the operation's.

The seven delegate paths, all now executed on iOS by
`NFCCardConnectionSeamTests`, and all of which Android must execute too:

| Path | Result |
|---|---|
| became active | nothing; it is a progress notification |
| invalidated, user cancelled | `TransportError.cancelled` |
| invalidated, anything else | `TransportError.communicationFailed` |
| detected zero cards | `TransportError.moreThanOneCardFound` |
| detected two or more cards | `TransportError.moreThanOneCardFound` |
| detected a non-ISO 7816 card | `TransportError.unsupportedCard` |
| connect failed | `TransportError.connectionLost` |
| connect succeeded | the `CardTransport` |

Plus four that are not delegate paths but complete the same call: session
creation refused, reading unavailable, a second concurrent `withTransport`, and
**task cancellation**.

**What this class throws, exactly. Two spellings, and the line between them is
WHERE the failure is raised.**

| Path | Error |
|---|---|
| reading unavailable on this device | `TransportError.readingUnavailable` |
| a call is already in flight | `TransportError.sessionAlreadyInProgress` |
| the reader refused to make a session | `TransportError.readingUnavailable` |
| anything a reader session completes, task cancellation included | `CardError.transport(...)` |

The first three are raised before any reader session can deliver a callback, and
they are BARE `TransportError`s. A revision of this document briefly claimed the
taxonomy was uniform and the implementation was changed to match it — every
failure `CardError.transport(...)`. That was wrong, and it contradicted this
manifest two sections below: the widening is legal, because `CardError` contains
`TransportError`, but it changes the VALUE a caller catches, from
`TransportError.readingUnavailable` to `CardError.transport(.readingUnavailable)`.
§3.1 rules exactly that out for `transceive`, in those words. **Widening is an
API change with a migration, not a refactor**, and inconsistent-but-compatible
beats consistent-and-breaking. It was reverted.

The tests assert the EXACT type on every path, in both directions — a bare
`TransportError` is asserted not to be a `CardError` and the reverse — because an
assertion that accepts either spelling is what let the drift go unnoticed in the
first place. **Android must record the same split**, and must not tidy it away on
one platform only.

Errors thrown by the caller's body pass through untouched.

**Zero cards and two cards deliberately produce the same error.** Both are "not
exactly one card". Android must not invent a third case.

**The exactly-once claim is proven by executing every path with every callback
delivered twice**, including double invalidation and a late callback from a
finished session. A second resume of a checked continuation traps the process,
so a test run that completes has proven there was no second resume. Android
should state and test the same claim; the JVM equivalent of the trap is an
`IllegalStateException` from resuming a completed `CancellableContinuation`.

### `CardConnection` is deliberately NOT actor-isolated

Both platforms keep it unisolated. `withTransport` takes a body that is not
`Sendable` and returns a generic `T`; isolating the protocol to an actor or to
the main actor would force every caller of the public API to move values across
a boundary they cannot cross, and would put a threading model into a contract
that is meant to describe names.

Implementations synchronise themselves instead. `NFCCardConnection` guards its
reader session and its pending connect with one lock, and funnels every path
that can complete a connect through a single claim so the continuation is
resumed exactly once. Android's counterpart faces the same shape and should
solve it the same way rather than by isolating the interface.

`NFCCardConnection.StatusMessageProvider` is `@Sendable`. The closure is called
both from `report(_:)`, on the card session's executor, and from inside reader
delegate callbacks, on the reader's queue. It always was; the annotation only
makes the host aware of it. Kotlin has no equivalent annotation, so the Android
counterpart carries the requirement in its documentation instead — **the fourth
recorded platform difference**, and one of form only.

`NFCCardConnection` has two initialisers. `init(sessionFactory:messageProvider:)`
is the general one and is what a test uses; `init(messageProvider:)` is a CoreNFC
convenience and exists only where CoreNFC does.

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

### 3.1 Typed throws — WHICH FUNCTIONS CARRY WHICH DOMAIN

Swift 6 typed throws (`throws(CardError)`) has no Kotlin equivalent: the JVM has
no checked-exception story worth adopting and Kotlin removed the one it had. So
**Android expresses this map in its KDoc `@throws`, not in its signatures** —
the fifth platform difference, and the only one that cannot be made to
disappear.

It still has to be expressed, because it is the answer to the question this
library exists to settle. Two implementations disagreed about errors; the
signature now carries the ruling, and a caller can switch exhaustively over the
taxonomy.

**Typed, and exhaustively switchable:**

| Domain | Functions |
|---|---|
| `ProfileError` | `CardProfileLoader.load(data:)`; every `CardProfile` accessor — `validate(requiringOperations:)`, `operation(named:)`, `file(named:)`, `credential(named:)`, `key(named:)`; and the whole profile parser beneath them |
| `TransportError` | `CommandAPDU.init(rawEncoding:)`, `CommandAPDU.serialize()`, `ResponseAPDU.init(rawEncoding:)` |
| `CardError` | `CardCertificate.init(derEncoded:)` and `init(pemEncoded:)`; `CardAccess.init(_:)`; `SecureMessaging.unprotect(rapdu:)`; every `PACEInfo` accessor and static converter; `PACEHandler.init(cardAccess:channel:)` and `hashChallenge(_:)`; `SecureMessagingSessionKeyGenerator.deriveKey(...)` and `getHash(algo:dataElements:)`; the byte helpers `unpad`, `asn1Length`, `toAsn1Length`, `unwrapDO`, `calcHash` |

**Deliberately UNTYPED, with the reason. Android must not "fix" these either.**

| Function | Why it stays untyped |
|---|---|
| `CardTransport.transceive(_:)` | Genuinely spans two domains. `SecureMessagingWrapper` sits inside the decorator chain and raises `CardError.secureMessagingChecksumMismatch`, which is not a transport failure — so `throws(TransportError)` would be false. `throws(CardError)` is the legal widening, since `CardError` contains `TransportError`, but it would change the VALUE a caller catches, from `TransportError.commandTooLong` to `CardError.transport(.commandTooLong)`. Tests exist specifically to assert that a `TransportError` reaches the caller UNCHANGED. Widening is an API change with its own migration, not a refactor. |
| `CardConnection.withTransport(_:)` | `body` belongs to the CALLER. Its failures are in the caller's error domain and must come back unchanged. |
| `NativeOperation` | Supplied by the host, same reason; and it reaches the card through `CardSession`, which sits above `transceive`. |
| `SecureMessaging.protect(apdu:)` | Every failure it raises itself is a `CardError`, but its last statement re-encodes through `CommandAPDU(rawEncoding:)`, which is `throws(TransportError)`. Widening would rewrap it. `unprotect` IS typed, because it raises nothing but `CardError`. |
| `CardProfileLoader.load(contentsOf:)`, `.template()` | They do FILE I/O. "The file is not there" is not a statement about a card profile, and forcing it into `ProfileError` would mean inventing a case or flattening it into `notValidJSON`, which would be a lie. `load(data:)` beside them IS typed. |

Everything above `transceive` — `CardSession`, `StepInterpreter`, `EIDReader` —
is untyped for the reason in the first row. **No union error type was invented
anywhere, and no existing enum was widened, merged or weakened to make an
annotation possible.**

#### State this plainly, because it is the kind of thing that becomes divergence #13

**`EIDReader` can throw THREE types**: `CardError`, `TransportError` and
`ProfileError`. A host catching only `CardError` will miss the other two. That is
a known and accepted limitation of this revision, not an oversight, and the
reason is the row above: making it one type means rewrapping a `TransportError`
as `CardError.transport(...)`, which changes the value callers already catch.

**Android must make the SAME decision and document it the same way.** If one
platform quietly normalises `EIDReader` to a single error type and the other does
not, a host written against one will silently mishandle failures on the other —
which is precisely the class of divergence `EIDREADER_LIBRARY_ARCHITECTURE.md`
§2.4 catalogues. If this is ever changed, it changes on both platforms, in the
same review, with a major version.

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

`malformedCertificate` is now load-bearing: it is what `CardCertificate` raises
for every kind of unreadable certificate, and §7.1 is the negative matrix behind
it.

### `TransportError`

`notConnected` · `connectionLost` · `communicationFailed` ·
`moreThanOneCardFound` · `unsupportedCard` · `commandTooLong(length:maximum:)` ·
`truncatedResponse(byteCount:)` · `malformedCommand(reason:)` · `cancelled` ·
`readingUnavailable` · `getResponseChainTooLong(exchanges:)` ·
`sessionAlreadyInProgress`

`getResponseChainTooLong(exchanges:)` is raised by the `61 xx` chain bound in
`GetResponseWrapper`.

`sessionAlreadyInProgress`: a connection may hold one reader session at a time,
and a second concurrent `withTransport` says so instead of orphaning the first
caller on a continuation that will never be resumed. **Android's counterpart
must raise the same case for the same reason: `IsoDep` is equally
single-session.**

`readingUnavailable` covers two paths that are worth distinguishing in a log but
not in the taxonomy: the device cannot read at all, and the reader refused to
create a session. Both are thrown BARE, as is `sessionAlreadyInProgress` — see
the table in §2.1 for which paths through a connection throw a bare
`TransportError` and which throw `CardError.transport(...)`, and why that split
is not tidied up.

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

`JSONCursor` and `JSONValue` are INTERNAL on both platforms. They are the
loader's parsing vocabulary, not API.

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
it is the comparison `SecureMessaging` uses to verify DO'8E' and the one that
checks the PACE authentication token, and naming it identically is how a
reviewer confirms both platforms verify the same way.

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

### Finite-field PACE is OUT OF SCOPE on both platforms

The key exchange is elliptic-curve only. `PACEHandler` rejects a card offering
finite-field Diffie-Hellman at the key-exchange step with
`CardError.paceFailed(step: .keyExchange, reason:)`, and the reason names the
real cause — the key exchange is implemented for elliptic curves only — rather
than blaming key generation, which is what the predecessor's "failed to generate
EC key" did to whoever hit it.

This is a declared boundary, not an unfinished branch. TR-03110 makes Brainpool
elliptic curves the default for eID, every target card offers them, and a second
key-agreement path that no target card exercises would be untested code on the
most security-sensitive page of the ceremony. **Android must make the same
declaration and must not implement it "for symmetry".** If a real card ever
needs it, it is new work on both platforms with its own known-answer vectors.

Note that the finite-field MAPPING (`doDHMappingAgreement`, `g' = g^s · H mod p`)
IS implemented and tested. It is only the key exchange that stops.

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

**These carry DER bytes, not parsed certificates**, and deliberately: the
operations layer returns what the card gave it. A host that wants fields hands
those bytes to `CardCertificate`.

---

## 7. Certificates and cryptographic support

| Name | Kind | Notes |
|---|---|---|
| `CardCertificate` | struct / data class | Replaces `X509Wrapper`. |
| `CertificateField` | enum | `fingerprint`, `issuerName`, `subjectName`, `serialNumber`, `signatureAlgorithm`, `publicKeyAlgorithm`, `notBefore`, `notAfter`. |
| `OpenSSLUtils` | namespace / object | **iOS only**; Android's counterpart is BouncyCastle-backed and is not part of the shared surface. |
| `OpenSSLError` | enum | **iOS only.** |
| `OSSLParameter` | enum | **iOS only.** OSSL_PARAM lifetime management; meaningless on Android. |

`X509Wrapper` IS GONE. It was a class that published a raw `OpaquePointer`,
freed it in `deinit`, and answered every field with `String?` — so a caller
could not tell "absent" from "unrenderable", and could not move one across a
concurrency boundary at all. **Android must not grow an equivalent.**
`CardCertificate` is a value: every field is extracted once, at initialisation,
the underlying certificate is freed before the value is returned, and there are
no lifetime rules for a caller to get wrong. It is `Sendable`, and its
initialisers throw `CardError` — never a parser's own error type.

`CardCertificate` members:

| Member | Type | Notes |
|---|---|---|
| `init(derEncoded:)` | `throws(CardError)` | |
| `init(pemEncoded:)` | `throws(CardError)` | |
| `derBytes` | bytes | exactly as received |
| `subjectName` | string | most-specific attribute first, comma separated |
| `issuerName` | string | same shape |
| `serialNumber` | string | **uppercase hex, no separators, most significant octet first** |
| `notBefore` | instant | UTC |
| `notAfter` | instant | UTC |
| `signatureAlgorithm` | string | |
| `publicKeyAlgorithm` | string | |
| `fingerprint` | string | SHA-1 of `derBytes`, uppercase hex, colon separated |
| `pemString` | string | |
| `fields()` | map | every field as display text |

It deliberately offers **no** country- or issuer-specific accessor. The
predecessor had one that split the subject on a hard-coded national prefix, and
an identity check that read the host application's user session from inside the
reader. Both are gone: the prefix is card knowledge, which belongs in the profile
or the caller, and a library must not read its host's state. Callers match
identity themselves, against `subjectName`.

**Three format decisions Android must copy exactly**, because a user comparing a
certificate between an iPhone and an Android phone must see the same strings:

1. `serialNumber` is the **signed magnitude in uppercase hex with no
   separators** — what `openssl x509 -serial` prints: `01`, `-01`, `00`,
   `-D1E2`. It is NOT decimal.

   **The sign must be read separately from the magnitude.** A BIGNUM decoded
   from an `ASN1_INTEGER` carries its sign in its own field, and the
   bignum-to-octets call writes the magnitude ONLY — so a reader that ignores
   the sign renders serial -1 and serial +1 identically, and renders serial 0 as
   the EMPTY STRING because a zero magnitude has no octets. This is the
   identifier a host shows a user as identity, on data that arrives from a card
   nobody controls; two distinct certificates must never render the same string.
   RFC 5280 §4.1.2.2 forbids negative and zero serials, but real authorities have
   issued both, so they are rendered unambiguously rather than rejected — a card
   that works today should not stop working. BouncyCastle's `BigInteger` has the
   same magnitude/sign split and the same trap. The
   predecessor rendered it with `ASN1_INTEGER_get`, which returns a C `long` and
   returns **-1** for anything above 63 bits — that is to say, for essentially
   every real certificate, since RFC 5280 §4.1.2.2 permits twenty octets and
   public CAs are required to use at least eight of entropy. Users were shown
   "-1" as the serial number of their own certificate. A test demonstrates the
   old behaviour on a twenty-octet serial rather than describing it.
2. `notBefore` and `notAfter` are **instants, not strings**. The predecessor
   handed back the English text `ASN1_TIME_print` produces
   (`"Sep  1 19:46:31 2026 GMT"`), which no caller could compare, sort or
   localise. `fields()` renders them as ISO 8601 in UTC — the library does not
   own the user's language and does not invent a localised format on their
   behalf.
3. `subjectName` and `issuerName` are RFC 4514 shaped: most specific first,
   bare comma separator, short type names, commas inside a value escaped, and
   **non-ASCII characters NOT escaped**. The predecessor's OpenSSL flags
   included `ASN1_STRFLGS_ESC_MSB`, which renders "Ünicode Hølder" as
   `\C3\9Cnicode H\C3\B8lder` — on a national eID whose holders' names are
   Cyrillic, that is every name, shown to its owner as unreadable hexadecimal.
   Dropping that one flag is the fix.

   **Attribute types with no short name are rendered by their LONG name, not as
   dotted object identifiers.** `organizationIdentifier` (2.5.4.97) and
   `serialNumber` (2.5.4.5) both appear in eIDAS citizen certificates and both
   must read as names. `testEIDASAttributeTypesAreNamedNotNumbered` asserts it,
   because an earlier draft of this work lost it and shipped `2.5.4.97=`.

### 7.1 ONE READER, ONE RENDERING — and why swift-certificates is test-only

Certificates are read through **OpenSSL, and only OpenSSL**. There is no second
parser in the shipped library and no `parsedBy` for a caller to branch on.

apple/swift-certificates was evaluated for this role and rejected. Two findings,
in order of weight:

**1. It cannot read a Brainpool certificate at all.** `Certificate(derEncoded:)`
decodes the subject public key EAGERLY inside `TBSCertificate.init(derEncoded:)`
and throws `CertificateError.unsupportedPublicKeyAlgorithm` for any key that is
not P-256, P-384, P-521, RSA or Ed25519. Not one field is readable — not the
subject, not the validity, not the serial. BSI TR-03110 makes Brainpool the
default domain parameter family for eID, so on the cards this library is
actually for, it reads nothing.

**2. Using it with OpenSSL behind it would have shipped TWO renderings.** That
was the shape of an earlier draft, and it is the decisive objection. The two
implementations render a distinguished name differently — swift-certificates
names only nine attribute types and prints dotted OIDs for the rest. So a card
holder's name would have been displayed one way or the other **depending on
which curve their key happened to use**. This library exists BECAUSE two
implementations of the same protocol diverged; shipping two renderings inside
one library is that same mistake at a smaller scale.
`testTheRenderingDoesNotDependOnTheKeyAlgorithm` now holds the property that
replaced it.

**Android must reach the same conclusion, though the finding will not repeat.**
BouncyCastle parses Brainpool perfectly well, so the first objection does not
apply there — but the second one does, and it is the one that matters: **one
certificate reader, one rendering, no algorithm-dependent display.** Do not
introduce a second parser as a fallback for anything.

#### It remains a TEST dependency, deliberately

swift-certificates is linked into the **test target only**. It costs the shipped
artefact nothing and it is what FOUND three real defects — an independent
implementation, written by other people, disagreeing with ours is the signal.
`CertificateParityTests` runs it as an **oracle** over every certificate it can
parse (RSA, P-256, P-384), corroborating the subject, issuer, serial and validity
fields on every test run.

`testSwiftCertificatesCannotReadABrainpoolCertificate` asserts the refusal
directly. It documents why the dependency is test-only, and **it will fail if a
future release fixes Brainpool** — at which point the decision should be
revisited rather than rediscovered. Android should keep an equivalent oracle if a
second implementation is available to it.

#### The three defects the comparison found

All three are fixed in the OpenSSL reader and each is demonstrated against the
frozen original in `LegacyX509Oracle`, on the same footing as
`LegacyASN1DumpOracle` for EF.CardAccess:

1. **The serial number.** See format decision 1 above.
2. **The name encoding.** See format decision 3 above.
3. **Trailing bytes.** `d2i_X509` decodes the first certificate in a buffer and
   ignores whatever follows it, so a card that appends bytes to a real
   certificate got a successful parse — the fields coming from the prefix while
   `derBytes`, and therefore `fingerprint` and `pemString`, carried the whole
   thing. A caller would have displayed one certificate and forwarded another to
   a verifier. The parse now requires the cursor to land exactly at the end of
   the buffer. **Android must make the same check**; the equivalent BouncyCastle
   hazard is `ASN1InputStream` leaving trailing data unread.

#### Negative behaviour Android must match

Certificates come off a card nobody controls, over a link nobody controls. Empty
input, a bare tag, a length claiming two gigabytes in nine bytes of input,
indefinite BER length, truncation at any depth, all-zero and all-`0xFF` buffers,
and every single-octet corruption must produce a typed error and never a crash.
`fingerprint` is a digest of the received bytes with no parser in its path, so it
is available even for a certificate the reader rejects.

### 7.2 The parity fixture is a SHARED artefact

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
2. The DO'8E' verification, described in §5.

There are **no committed certificate fixtures**, and there should be none on
Android either. `SynthesisedCertificates` builds every certificate the tests
need at run time from a freshly generated key. A committed certificate is a few
hundred octets of random key material sitting in a repository whose first gate
scans for card constants in nine spellings; there is no reason to make that gate
reason about random moduli.

---

## 8. Platform-only surface, complete list

Anything not on this list must exist on both platforms with the same name.

**iOS only:** `NFCCardTransport`, `NFCCardConnection`, `NFCReaderSessionFactory`,
`OpenSSLUtils`, `OpenSSLError`, `OSSLParameter`,
`CardTransportCapabilities.contactlessDefault`.

**Android only, anticipated:** `CCIDCardTransport`, `NFCCardTransport`
(its own implementation of the shared protocol), an `NfcAdapter`-backed
`CardReaderSessionFactory`, a BouncyCastle-backed equivalent of `OpenSSLUtils`,
and `CardProfileLoader.load(stream:)`.

USB CCID readers are Android-only. Per `war-council.yaml` that is modelled as a
capability the transport advertises — `CardTransportCapabilities.isRemovable`
and the length fields — and never as an assumption made by a layer above.

**The reader-session seam itself is NOT platform-only.** `CardReaderSession`,
`CardReaderSessionDelegate`, `CardReaderSessionFactory`, `DetectedCard`,
`ReaderSessionInvalidation` and `ConnectLifecycle` are shared names with shared
shapes. Only the concrete factory differs.

`ASN1Item` and `SimpleASN1DumpParser` were REMOVED from this manifest and from
the library. They were a tree of nodes scraped out of the text that OpenSSL's
`ASN1_parse_dump` prints for human readers, and they parsed EF.CardAccess —
meaning an OpenSSL release that reformatted a line could have changed which
curve PACE negotiated. EF.CardAccess is now decoded as DER with `swift-asn1`,
and the two names never need to exist on Android. Android's counterpart should
decode with BouncyCastle's ASN.1 layer and must NOT grow an equivalent.

### The five recorded platform differences

1. `transceive(CommandAPDU) -> ResponseAPDU` rather than the byte-array
   signature the architecture document sketched (§1).
2. `CardProfileLoader.load(contentsOf:)` becomes `load(stream:)` (§4).
3. `PACEInfo` keeps `getX()` accessors rather than becoming properties (§5).
4. `StatusMessageProvider` is `@Sendable`; Kotlin states the requirement in
   documentation instead (§2.1).
5. Typed throws has no Kotlin equivalent, so Android expresses the domain map in
   KDoc `@throws` (§3.1). The map itself, including which functions stay
   untyped and the fact that `EIDReader` throws three types, is identical.

---

## Changing a name

Once `eidkit-android` exists, a change here is a change in two repositories and
in every application that consumes either. Before renaming anything:

1. Check whether the name appears in the wire format above. If it does, it is a
   **schema change**, and `schemaVersion` moves with it.
2. Change both repositories in the same review.
3. Update this document in the same commit as the code.
