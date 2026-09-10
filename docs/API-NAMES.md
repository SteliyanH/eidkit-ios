# EIDKit — API name manifest

**Status:** binding for `eidkit-ios`; binding on `eidkit-android` when it is written.
**Schema version covered:** 1.x
**Last verified against the source tree:** 2026-09-08 (the security remediation:
§1.1's overlap contract, §5.1 `SigningDigest` and the PACE-CAM refusal, §6's
initialiser and `signChallenge` signature, and §6.3's load-time refusal of a
writing `establishSession`).

> **MAJOR API CHANGE, 2026-09-06 — §2.1.** The library no longer owns a reader
> session on either platform. The host owns `NFCTagReaderSession` on iOS and
> `IsoDep`/CCID on Android, exactly as the existing Android application already
> does. `NFCCardConnection`, the six-type reader-session seam a previous
> revision made binding, and `OneShotContinuation` are deleted. The mirrored
> surface is `CardTransport` + `CardConnection` + `EIDReader`.
>
> **CONTRACT ADDITION, 2026-09-07 — §1.1.** `CardTransport` and
> `CardConnection` are now `Sendable`, and so are `EIDReader` and every shipped
> conformer. That is a THREAD-SAFETY CONTRACT, not an iOS annotation: these are
> the values that cross from the thread the host is handed a tag on to the
> coroutine or task that runs the operation, and both platforms owe the
> guarantee. Kotlin has no `Sendable`, so §1.1 states the obligation in words,
> per type, including the two types that carry an assertion the compiler cannot
> check and the four types that deliberately do NOT carry the guarantee.
>
> **CONTRACT ADDITION, 2026-09-10 — §1.1.** `OperationContext` joins them.
> Reported by the FIRST HOST EVER WRITTEN AGAINST THIS LIBRARY, which is the
> first evidence `docs/HOST-NFC-SESSION.md` is a document somebody actually
> followed. A host seeds the context on the main actor — the challenge and the
> PIN come off a text field — and the operation reads it in the work task, so it
> makes the same crossing the transport and the connection do and it did not
> carry the same guarantee. On iOS it is now `Sendable`, CHECKED and not
> asserted, because all six stored properties are value types that already
> conformed. On Android it is a mutable class and cannot claim the same thing;
> §1.1 states what it CAN claim there, which is narrower and is written out in
> the terms a host can act on. **This is the first entry in this contract that
> is not a transport or a connection**, and it is here because the boundary a
> value crosses is the host's, not the library's.
>
> Why, briefly: `NFCTagReaderSession` cannot be constructed on a simulator, so
> the seam could execute fakes but never the real path. Four consecutive
> independent reviews each found a blocking defect in the component behind it,
> each created by the previous round's fix. A component the platform makes
> untestable does not belong in a library whose whole claim is that it is
> verified. **Android must not implement the seam in order to match iOS;
> matching iOS now means deleting it.** Full reasoning in §2.1.

---

## Why this document exists

The two platform libraries must read as translations of each other. That is not
an aesthetic preference — it is the mechanism that keeps them from diverging the
way their predecessors did. Those predecessors accumulated a catalogue of
concrete disagreements between the Android and iOS implementations of the same
protocol — differing chunk sizes, differing error handling, a hardcoded key type
on one side, a feature present on one platform and missing on the other — and
several of them existed only because the two codebases had different names for
the same idea and nobody noticed they had drifted apart.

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
   reason. They are enumerated in §8, and that list is the count — a number
   written here as well would be a second place for it to go stale.
6. **THE PUBLISHING COORDINATES ARE SETTLED, AND THEY ARE PART OF THE PUBLIC
   API.** Kotlin package `io.github.steliyanh.eidkit`; Maven group
   `io.github.steliyanh`; Swift package `github.com/SteliyanH/eidkit-ios`;
   shared-artefact `$id` host `raw.githubusercontent.com/SteliyanH/`. **What
   settled them, 2026-09-08:** the `io.github.<org>` convention resolves to the
   account whose ownership can be PROVEN when publishing, and that account is
   the personal `github.com/SteliyanH`. The previous coordinates named an
   `eidkit` GitHub organisation that had been inferred from a schema `$id` and
   **is not owned**, so every coordinate derived from it was unprovable. `eidkit`
   survives as the trailing package segment and as the module names
   `eidkit-core` / `eidkit-android`: there it is the library's NAME, not a claim
   of ownership. A package name is an `import` in every consumer, so this was
   done before either repository had ever been published, when it cost nothing;
   after publication it would have cost every consumer a rewrite.

### What the Kotlin twin must mirror, in one list

Everything in this document, but these are the ones with a shape and not just a
name, and the ones a translator is most likely to get wrong:

- **THAT THE HOST OWNS THE READER SESSION** (§2.1). The library owns no
  `NFCTagReaderSession` and no `IsoDep`. This REPLACES the reader-session seam a
  previous revision made binding; that seam and its six types are deleted, and
  Android must not implement them. The mirrored surface is `CardTransport` +
  `CardConnection` + `EIDReader`.
- **`CardCertificate`** (§7) and its three field FORMATS. **One certificate
  reader, one rendering** — the reasoning in §7.1 applies to Android too.
- **The typed-throws map** (§3.1), including the five places that are
  deliberately untyped.
- **The reader `TransportError` cases the HOST now raises** (§2.1), and that
  zero cards and two cards are the same `moreThanOneCardFound`. **The twelve
  shared cases are identical; Android additionally has `protocolViolation(reason:)`,
  which is Android-only and which iOS must NOT mirror** — §3 says why, and the
  reason is that CCID is a framing protocol only that platform speaks.
- **THAT A CONNECTION CARRIES ONE OPERATION AT A TIME, AND THAT THE STATEFUL
  TRANSPORTS REFUSE OVERLAP THEMSELVES** (§2.1, §1.1). Not host advice:
  `DirectCardConnection` refuses a second concurrent `withTransport` with
  `sessionAlreadyInProgress`, AND `SecureMessagingWrapper` and
  `NFCCardTransport` each refuse a second concurrent `transceive` with the same
  case, because both are publicly constructible and a host need never reach
  them through a connection. `IsoDep` is equally single-session.
- **THE THREAD-SAFETY CONTRACT** (§1.1). Which types may be published to
  another thread, what each owes in return, which ones carry an assertion no
  compiler checks, and which four must NOT claim it. iOS spells it `Sendable`;
  Kotlin has no such word, so the obligation is written out and Android owes
  the behaviour, not the keyword. **The assertion count is per repository and
  the two differ: two on iOS, three on Android**, the third being
  `UsbCCIDBulkLink`, which iOS has no counterpart for and must not grow one.
- **`CardSessionStatus` is two cases** (§2.2), and the other five are deleted
  on both platforms.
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
| `SecureMessagingWrapper` | class | `install(algorithm:ksenc:ksmac:ssc:)`, `remove()`, `isEstablished`. OWNS the `SecureMessaging` it builds and never hands it out — §1.1. |
| `RecordingWrapper` | class | `transcript`, `reset()`, `redactValue(_:)`. Redacts by PROVENANCE — §1.2. |
| `LoggingWrapper` | class | |
| `ReplayTransport` | class | Replays a `TranscriptEntry` list. |
| `TranscriptEntry` | struct / data class | `command`, `response`. |
| `CommandAPDU` | struct / data class | `cla`, `ins`, `p1`, `p2`, `data`, `le`, `rawEncoding`, `serialize()`. |
| `ResponseAPDU` | struct / data class | `data`, `statusWord`, `sw1`, `sw2`, `rawEncoding`. |
| `StatusWord` | struct / data class | `sw1`, `sw2`, `value`, `isSuccess`, `hasMoreDataAvailable`, `indicatesWrongLength`, `hexString`. |
| `NFCCardTransport` | class | **iOS only.** Carries the one unavoidable unchecked thread-safety assertion — §1.1. |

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

### 1.1 THE THREAD-SAFETY CONTRACT — MIRROR THE OBLIGATION, NOT THE KEYWORD

On iOS this is spelled `Sendable`: `CardTransport` and `CardConnection` refine
it, so every conformer owes it and the compiler collects the debt. Kotlin has no
`Sendable`, and there is nothing to name-match. What Android must mirror is the
BEHAVIOUR, and the behaviour is checkable by review on both platforms.

#### Why this is a contract and not an annotation

A transport is **born in one concurrency domain and used in another, on the only
integration path either library documents.** The host is handed a tag on a
callback thread — CoreNFC's delegate queue on iOS, the NFC dispatch on
Android — wraps it, and passes it to `EIDReader`, which runs asynchronously on
some other thread. That crossing is not an edge case; it is the shape of every
real integration, and both platforms had it in their own example code.

iOS found this the hard way. Both protocols were bare `AnyObject`, so a
connection could not legally cross a domain, and Xcode 26.3 rejected the capture
outright ("passing closure as a 'sending' parameter risks causing data races")
where 26.6 had let it pass. The library's own host example had to write
`nonisolated(unsafe)` to compile — a library asking its hosts to assert what the
library should guarantee. That marker is now deleted from
`docs/HOST-NFC-SESSION.md`.

Android has the identical hazard and no compiler that will ever mention it. The
JVM will happily publish a half-constructed object to another thread. **This is
therefore the section Android is most likely to skip and least able to afford
to.**

#### What "may be published" means on each platform

| | iOS | Android |
|---|---|---|
| the guarantee | `Sendable` conformance | safe publication + no unguarded mutable state |
| how it is stated | in the type declaration | in KDoc on the type, in these words |
| how it is checked | by the compiler | **by review only** |
| the escape hatch | `@unchecked Sendable`, twice, argued | a comment, twice, with the same argument |

The mechanical rule on the Kotlin side, which gets most types for free: **a
class whose every property is a `val` of an immutable or already-safe type is
safe to publish**, because the JMM guarantees visibility of final fields after
construction. A class with a `var`, or with a `val` pointing at a mutable
collection, is not, and must guard it.

#### Type by type — what each one owes

**`CardTransport` (interface).** May be published to another thread. An
implementation owes exactly two things:

1. **No unguarded mutable state.** All-`val` implementations owe nothing
   further.
2. **`transceive` may be CALLED from any thread. Two OVERLAPPING calls are
   REFUSED, not undefined.** This used to read "NOT required to be correct when
   two calls OVERLAP … overlap is refused one layer up by `CardConnection`",
   and that sentence has been wrong since the two shipped conformers that carry
   an assertion started claiming the exchange themselves. **A conformer that
   holds state a second concurrent call would corrupt must refuse that call
   with `TransportError.sessionAlreadyInProgress` — the same value, and the
   same meaning, `DirectCardConnection` uses — rather than leave the outcome
   undefined.** `SecureMessagingWrapper` and `NFCCardTransport` both do; the
   four pure decorators hold nothing to corrupt and simply forward, so the
   refusal reaches the caller from whichever stage in the chain owns state.
   Why it moved: `init` and `transceive` are public on both, so a host may
   build either one and never put a `CardConnection` anywhere near it, and an
   assertion may not rest on a collaborator the caller can decline to use.
   Memory safety and protocol reentrancy are still two different claims and
   must not be conflated — but "undefined under overlap" is no longer the
   answer to the second one. A card is a single-session device and nothing here
   changes that.

**`CardTransportWrapper` (interface).** Inherits both. A chain of wrappers is
one value the host hands across a boundary; one non-publishable wrapper sinks
the whole stack.

**`ExtendedLengthAdapter`, `GetResponseWrapper`, `WrongLengthRetryWrapper`,
`LoggingWrapper`.** Nothing owed and nothing to write. Each stores only its
`base`. On iOS the conformance is checked and free; on Kotlin, keep every
property a `val` and it stays free.

**`RecordingWrapper`, `ReplayTransport`.** Both have real mutable state — a
transcript and a replay cursor. Both put it behind a lock, and `transcript`
hands back a COPY rather than the live list, so a reader on another thread
cannot see it mutate underneath them. Android owes the same two properties: a
guarded mutation, and a snapshot on the way out. `ReplayTransport`'s cursor is
claimed and advanced as ONE step, and it still advances before the
transcript-divergence check, so a diverging replay stops in the same place it
always did.

**`SecureMessagingWrapper`, and this one is the interesting case.** It is
publishable, and it carries an assertion the compiler cannot check. Two claims,
which must be kept apart:

* *Memory safety is guaranteed outright.* Its single mutable field — the
  installed `SecureMessaging`, or none — is read and written only under its
  lock, at all four sites (`install`, `remove`, `isEstablished`, `transceive`).
  Nothing a caller does can produce a torn read.
* *Protocol safety RESTS ON THIS TYPE NOW, AND IT USED TO REST ON ANOTHER.*
  This bullet said the `SecureMessaging` it holds "is never re-entered because
  `DirectCardConnection` refuses a second concurrent `withTransport`". That was
  true of the library's own call graph and false as a public promise, and it
  was worse than loose: `protect` and `unprotect` mutate a `var` array outside
  the wrapper's lock, so two overlapping calls were a data race and not merely
  a counter advancing in an order nobody chose. `init(base:)` and `transceive`
  are both public. **The wrapper now CLAIMS the exchange under its own lock and
  refuses a second concurrent `transceive` with
  `TransportError.sessionAlreadyInProgress`** — the same value
  `DirectCardConnection` raises, so a host meets one rule and not two. The
  pass-through path before PACE is claimed as well, deliberately: a rule that
  applies only sometimes is one a caller cannot reason about. Queueing was the
  alternative and is worse — it would ACCEPT two commands in an order nobody
  chose, which is the thing that breaks a card, with a lock around it.
* *AND THAT FIX WAS STILL UNSOUND, INSIDE ITSELF.* **The fourth repair in this
  project to carry the defect it repaired.** The bullet above moved the exclusion
  to "the type that needs it" and put the flag on the WRAPPER, while the state it
  protects — the send sequence counter — lived in a `SecureMessaging` the wrapper
  did not own. `install` was public and took an externally supplied reference, and
  on Android `doPACE` additionally RETURNED the object it had just installed. So
  ONE `SecureMessaging` could reach TWO wrappers; each consulted its own flag,
  each was satisfied, and both then mutated one counter. **THE STATE IS NOW
  UNSHAREABLE AND THE WRAPPER OWNS IT OUTRIGHT.** `install` takes SESSION KEY
  MATERIAL — `install(algorithm:ksenc:ksmac:ssc:)` on both platforms — and the
  wrapper constructs the object it will use, under its lock, keeping the only
  reference in existence. `PACEChannel.installSecureMessaging` takes the same four
  and Android's `doPACE` now returns nothing, matching iOS. Two wrappers given the
  same keys hold two independent counters: a protocol mistake by whoever did it,
  not a data race. **The choice was stated: put the exclusion where the state is,
  or make the state unshareable.** The first cannot work — the unit that must be
  exclusive is protect → send → unprotect, a span containing an await on a card,
  which `SecureMessaging` never sees, so a lock inside it would make each half
  atomic and still let two exchanges interleave between the halves. That is
  memory-safe and protocol-dead, which is the very outcome the paragraph below
  gives as the reason `SecureMessaging` must not claim shareability. Both suites
  assert that two wrappers built from one set of keys emit BYTE-IDENTICAL first
  protected commands, which the old shape could not produce.

**`SecureMessaging` itself must NOT claim to be shareable, on either platform,
and this is a deliberate refusal rather than an omission.** Locking its fields
individually would buy memory safety and advertise a thread safety it would
still not have: two overlapping protects would emit commands carrying SSC n+1
and n+2 in an order nobody chose — memory-safe and protocol-dead. A type that is
safe to SHARE but not safe to USE concurrently should not claim the guarantee.
So it does not, and the assertion lands one level up, on the wrapper that
actually carries it across a boundary — and is now backed by nothing outside that
wrapper being able to obtain the instance the wrapper is using.

**`NFCCardTransport` (iOS) / the `IsoDep` transport (Android).** The one place
where the platform makes the guarantee unprovable. **CoreNFC declares no
`Sendable` conformances on any type**; `NFCISO7816Tag` is an `@objc` protocol
that predates the annotation and has never been audited. There is no supported
way to obtain a shareable handle to a detected tag and no wrapper that can
manufacture a guarantee the framework does not make. This is the same
irreducible limit the deleted reader-session code hit.

The limit does not go away — the only question is who writes the assertion.
Writing it once inside the library, beside the argument, is strictly better than
every host writing it in application code. The argument, in three independently
checkable claims:

1. the class adds **no mutable state of its own** (both properties are `val`,
   and the capabilities are an immutable value);
2. the tag has **exactly one user from the moment it is wrapped** — the host
   receives it, connects, hands it over, and does not read it again;
3. **at most one exchange is in flight, AND THE TRANSPORT ITSELF IS WHAT
   GUARANTEES IT.** This claim used to read "because the connection refuses
   overlap". `init(tag:)` and `transceive` are both public and a host is under
   no obligation to reach the class through `DirectCardConnection`, so the
   claim rested on a collaborator the caller could decline to use. A second
   concurrent `transceive` is now refused BY THIS CLASS, under its own lock,
   with `TransportError.sessionAlreadyInProgress` — the same refusal
   `DirectCardConnection` makes, with the same meaning. It remains a card
   requirement before it is a threading one.

The residual risk is exactly one thing, and it is worth stating to a host: a
host that keeps its own reference to the tag and uses it alongside an operation.
That host has a bug against the platform's own single-tag model too. `IsoDep` is
in the same position — an ordinary Java object with no thread-safety
documentation — so **Android carries the identical comment with the identical
three claims, including the refusal**, and gets no compiler help in keeping it
true.

**THE REFUSAL IS PROVED ON ANDROID AND NOT HERE, AND THAT ASYMMETRY IS
DELIBERATE.** `NFCISO7816Tag` is a CoreNFC `@objc` protocol with no
constructible conformer, so nothing in this package can drive `NFCCardTransport`
at all — the same reason the reader-session code was deleted rather than fixed.
The twin drives its transport through a `FakeNFCLink` and asserts the refusal
directly; here the identical claim is exercised by `SecureMessagingWrapper`,
over a base a test CAN supply.

**`CardConnection` (interface) and `DirectCardConnection`.** Publishable. An
implementation owes no unguarded mutable state, a `withTransport` callable from
any thread, and — the part that is a REFUSAL rather than a guarantee — rejection
of a second concurrent call with `sessionAlreadyInProgress`. That refusal is
what allows `transceive` to decline to be reentrant. `DirectCardConnection`'s
flag and its recorded statuses live under one lock, and `statuses` returns a
copy.

**`EIDReader`.** Publishable, with nothing asserted. This is the object a host
stores in a view model or a coordinator and calls from a task or a coroutine.
Stopping the chain one layer below it would have left the host with the same
error at a different line, which is the whole reason the transport contract had
to be a contract.

**`OperationContext`. Publishable on iOS with nothing asserted; publishable on
Android UNDER A CONDITION THE HOST MUST MEET, and the two are not the same
sentence.** This is the one type in this section whose guarantee genuinely
differs between the platforms, and writing one sentence for both would have been
a lie on one of them.

*iOS.* `Sendable`, and CHECKED. All six stored properties are value types that
already carried the conformance on their own declarations —
`[String: RuntimeValue]`, `[String: ValueProvenance]`, `[ValueProvenance]`,
`ValueProvenance?`, `CardKeyType`, `SigningDigest` — so the conformance is
additive, non-breaking and asserts nothing. **There is no `@unchecked` and there
must never be one**: adding a stored property that does not conform must fail
the build rather than be waved through, which is exactly the unsound assertion
this project has removed twice. Because it is a value, a crossing is a COPY: the
host keeps its own and the far side gets another, and neither observes the
other's writes.

*Android.* It is a MUTABLE CLASS there — `storage`, `origins` and `answers` are
mutable collections and `currentStepAttribution` is a `var`, none of them
guarded — so it cannot claim what the iOS twin claims and must not pretend to.
What it CAN claim, and what the KDoc on the type now says in these words:
**safe to HAND OFF, never safe to SHARE.** Constructing it on one thread and
using it on another is safe provided the hand-off carries a happens-before edge,
which every ordinary one does — starting a coroutine, `withContext`, a
`launch`/`await`, submitting to an executor, `Thread.start()`. Two threads
touching one instance CONCURRENTLY is not safe and no edge fixes it. That is not
a defect, because it is exactly how the library itself uses the type — one
interpreter, one coroutine, inside one `withTransport` body — but it WAS
undocumented, and the KDoc previously said "NOT publishable", which is stricter
than the truth and would have sent a host to build a lock it does not need. A
host that wants the iOS guarantee on Android takes a `snapshot()`-shaped copy of
its own; the library's `snapshot()` is internal because a check observes rather
than takes.

*And the one place the difference reaches a SIGNATURE.* `EIDReader.run` takes
`context: inout OperationContext` here and RETURNS an `OperationContext` on
Android, and **that divergence is DELIBERATE — the shapes must not be
reconciled.** This contract mirrors name for name, so a future reader will meet
the pair and reach for the tidy-up; what is mirrored is the GUARANTEE, and it is
identical on both platforms: the interpreter never leaves a host-visible object
in a partial state, so a concurrent read of one is impossible. Each language
spells that with the mechanism it actually enforces. Here `OperationContext` is
a `Sendable` VALUE and `inout` gives the call exclusive access to the caller's
variable for its whole duration, CHECKED BY THE COMPILER — a concurrent access
does not compile, and the variable holds the results when `run` returns, so a
return value would add nothing exclusivity does not already give. On Android
`OperationContext` is a mutable CLASS and the JVM has no exclusivity checking,
so a `context` parameter is a shared reference; `run` there used to write into
the host's own object, which was a genuine data race while `run` was suspended,
and it now snapshots the context, runs against the copy — provenance map and
kept-answer ledger included — and returns it. **Matching the shapes would break
one side or the other**: giving Android this signature's write-into-the-argument
reintroduces the race Kotlin cannot annotate; giving this platform a return it
does not need trades a compiler-checked property for a convention. Recorded on
both `run` declarations, in the twin's §1.1 and §6, and in `war-council.yaml`
on both sides.

Both platforms are pinned by a test that crosses a boundary:
`CardConnectionTests.testAHostSessionObjectCanHoldAnOperationContext` and
`testAnOperationContextCrossesIntoTheWorkTaskAndTheHostKeepsItsOwn` on iOS,
`ThreadSafetyContractTest` on Android — `anOperationContextBuiltOnOneThreadIsFullyVisibleOnAnother` and
`aContextSeededOnOneDispatcherCarriesItsOutputsBack`.

**`CardSession`, `StepInterpreter`, `PACEHandler`, `SecureMessaging`: NOT
publishable, deliberately, on both platforms.** Each is constructed inside a
`withTransport` body, used by one interpreter on one task, and destroyed when
the body returns. They never cross a boundary, so they owe no guarantee, and
claiming one would invite a host to store a session and reuse it across
operations. Their state says why that is wrong: `establishedCredentials` and
`paceHandler` describe ONE authenticated session with ONE card.

#### The count, so drift is visible — TWO ON iOS, THREE ON ANDROID

**The count is PER REPOSITORY and the two numbers differ. Both are stated here,
because a single number that is wrong on one platform is exactly the drift the
count exists to make visible.**

| Repository | Assertions | Which |
|---|---|---|
| `eidkit-ios` | **two** | `NFCCardTransport`, `SecureMessagingWrapper` |
| `eidkit-android` | **three** | `NFCCardTransport`, `SecureMessagingWrapper`, `UsbCCIDBulkLink` |

Two assertions in the shipped iOS library and no more:
`NFCCardTransport` (CoreNFC has no `Sendable`, argued above) and
`SecureMessagingWrapper` (guards a type that must not claim shareability).
Everything else is compiler-checked, including all four pure decorators, both
stateful wrappers, `DirectCardConnection`, `EIDReader` and the test doubles.
`Tests/EIDKitTests/CardConnectionTests.swift` pins the list, so removing a
conformance breaks the build and names the type. `OperationContext` is on that
list too, and the file additionally holds the two crossings a host makes with
it, because a generic constraint proves a conformance EXISTS and only a crossing
proves it is USABLE.

**THE THIRD IS ON ANDROID ONLY, AND IT WAS RAISED FOR REVIEW BEFORE IT WAS
TAKEN.** `UsbCCIDBulkLink` holds a `UsbDeviceConnection`, which has no
thread-safety documentation of any kind. A further assertion is a review question
and not an implementation detail, which is why it was put rather than assumed.
It is approved. **The reason is the SAME one that justifies the other two, not a
new licence:**

1. `UsbDeviceConnection` has no documented thread safety, exactly as `IsoDep`
   and `NFCISO7816Tag` have none. That is a platform fact, not a choice.
2. The seam confines it: `UsbCCIDBulkLink` holds three `val`s and nothing else;
   `CCIDCardTransport` above it holds no platform handle and makes no claim.
3. One owner at a time. **THIS IS THE ONE CLAIM OF THE THREE THAT IS NOT YET
   OWNED BY THE TYPE THAT MAKES IT, AND IT IS RECORDED AS AN OPEN ITEM RATHER
   THAN AS SETTLED.** The other two assertions stopped resting on
   `DirectCardConnection` when each transport began claiming its own exchange.
   This one still rests on it, plus `CCIDCardTransport`'s atomic `bSeq` source
   and its sequence check, which turn an interleaving into a named
   `protocolViolation` rather than into a wrong answer. That is "fails
   differently", and failing differently is not being safe.
   **Why it was not simply given the same treatment**, on reading the code: the
   other two are `CardTransport`s whose `transceive` IS one exchange, so the
   unit they can claim is exactly the unit that must not overlap.
   `UsbCCIDBulkLink` is a bulk-transfer seam — two methods, `write` and `read`
   — and one APDU exchange is many of them: chained command blocks, chained
   response blocks and time extensions. A flag on those two methods would
   refuse two SIMULTANEOUS transfers while still permitting two interleaved
   EXCHANGES, which is the failure that already exists; it would read like the
   other two and guarantee strictly less, which is precisely the shape of
   record this manifest exists to keep out. The exchange-level claim belongs on
   `CCIDCardTransport.transceive`, which is the type whose method is one
   exchange, and moving it there is a code change with its own review — not a
   documentation edit. `ThreadSafetyAssertionCountTest` additionally pins
   `UsbCCIDBulkLink` at three `val`s and no mutable field, because the
   twenty-line confined seam IS claim 2; adding a lock and a flag there would
   fail that test and would retire claim 2 to buy a weaker version of claim 3.

The argument is written beside the code, in `UsbCCIDBulkLink`'s KDoc, in the
same three-claim shape `NFCCardTransport` uses on both platforms, and the KDoc
carries this open item in the same words.

**iOS DOES NOT GET A THIRD AND MUST NOT GROW ONE TO MATCH.** There is no CCID
transport here to carry it: CoreNFC is contactless-only and USB CCID is an
Android-only capability (§8). Mirroring the NUMBER rather than the REASON would
mean inventing an assertion with nothing behind it.

**A FOURTH ASSERTION APPEARING IN EITHER REPOSITORY IS A REVIEW QUESTION, NOT A
DETAIL.**

---

### 1.2 A TRANSCRIPT NEVER CARRIES A CREDENTIAL, AND IT IS PROVENANCE THAT DECIDES

`RecordingWrapper` sits ABOVE `SecureMessagingWrapper`, which is what makes a
transcript replayable and is also what exposes it: a password in a data field is
plaintext by the time the recorder sees it. The data field of a command that
carries a credential is BLANKED before the entry is built; the header, the
parameters and the LENGTH survive, so the transcript stays structurally faithful.

**IT WAS A DENYLIST OF THREE INSTRUCTION BYTES, AND THAT IS THE SHAPE THIS
PROJECT'S LAW FORBIDS.** It was the last one in either repository. It was also
wrong in three ways, which is the argument rather than the principle:

  * **It missed what the profile can do.** A profile may put `$pin` into the data
    field of a `pso`, an `mse` or a `generalAuthenticate` step. Three different
    instructions, none on the list, PIN recorded verbatim. The library was
    deciding what a command CONTAINS from what a command IS — the same mistake
    as §4.3's, in a third place.
  * **It missed what the standard does.** ISO 7816-4 gives VERIFY a second
    instruction byte and the list named one of the two.
  * **It over-redacted.** Any command sharing an instruction byte with the list
    lost its body whether or not it carried a password.

**REDACTION IS BY PROVENANCE.** The layers that KNOW say so, and they are the
only ones that can:

| Who | How it knows | Mirrored name |
|---|---|---|
| `CardSession.verify` | BY CONSTRUCTION — the argument IS the verification data | — |
| `CardSession.changeReferenceData` | BY CONSTRUCTION — the argument IS the reference data | — |
| `StepInterpreter` | the value came out of the context under a credential's name | `ContextKey.credentialBearing` |

`ContextKey.credentialBearing` is `can`, `pin`, `puk`, `newPin` on both
platforms — the names this library's own conveniences write a password under.
**It is not the whole list at run time and must not be read as one**: a profile
names its own credentials and `verify` and `pace` look their password up under
the CREDENTIAL'S name, so `StepInterpreter` takes the UNION of it and the
profile's own `credentials` keys.

`RecordingWrapper.redactValue(_:)` is public on both platforms. It is the seam
for the case the library cannot see — a host that reaches a `CardSession` command
directly and puts a password somewhere unexpected.

**THE MATCH IS "CARRIES", NOT "EQUALS".** A profile may wrap a credential in a
template, and `generalAuthenticate` does exactly that before sending: the data
field is not the password, it CONTAINS it. Both suites assert this on the real
step rather than on a synthetic body.

**WHAT IT COSTS, RECORDED RATHER THAN LEFT TO BE FOUND.** The recorder now HOLDS
the credential octets for the life of the session in order to recognise them.
Bounded: the same octets are already resident in the `OperationContext` and in
the `CommandAPDU` about to be sent, the set is session-scoped, `reset()` clears
it WITH the transcript, and nothing hands it back. The alternative — a provenance
flag threaded through every command-building method — was rejected because a flag
is a thing a new call site can forget, and forgetting is the failure this change
exists to remove.

---

## 2. Card session

| Name | Kind | Notes |
|---|---|---|
| `CardSession` | class | |
| `CardConnection` | protocol / interface | `withTransport(_:)`, `report(_:)`. |
| `CardSessionStatus` | enum / sealed class | `establishingSecureChannel`, `running(operation:)`. **Two cases, and they are the two the library emits** — see §2.2. |
| `DirectCardConnection` | class | Over an already-open transport. **The host path** — see §2.1. |
| `ChunkedReadPolicy` | struct / data class | `chunkSize`, `degradedChunkSize`, `degrade()`. |

### 2.1 THE LIBRARY DOES NOT OWN A READER SESSION — MIRROR THIS

**This supersedes the reader-session seam, which is deleted on both platforms.**
`CardReaderSession`, `CardReaderSessionDelegate`, `CardReaderSessionFactory`,
`DetectedCard`, `ReaderSessionInvalidation`, `NFCReaderSessionFactory`,
`ConnectLifecycle`, `NFCCardConnection` and `OneShotContinuation` are REMOVED
from this manifest and from the library. Android must not implement them.

**The host owns the reader session.** On iOS that is `NFCTagReaderSession`, its
delegate and its cancellation. On Android it is `IsoDep` or the CCID handle,
obtained through `NfcAdapter.ReaderCallback` or the USB permission flow, in an
`Activity` the application owns. This is what the predecessor Android
application always did, and the architecture document calls that abstraction —
`IEIDDevice.transceiveData`, one method — genuinely good. Session ownership was
added by the iOS extraction and is now given back.

The mirrored surface is three names, and it is the whole of it:

| Name | Kind | Role |
|---|---|---|
| `CardTransport` | protocol / interface | `transceive(_:)`. What the host's open link provides. |
| `CardConnection` | protocol / interface | `withTransport(_:)`, `report(_:)`. The seam `EIDReader` takes. |
| `DirectCardConnection` | class | A `CardConnection` over a transport that is already open. **This is the host path on both platforms.** |

A host builds a platform transport over the handle it already holds and passes
it in:

```swift
let transport = NFCCardTransport(tag: iso7816Tag)               // iOS
let reader = EIDReader(profile: profile,
                       connection: DirectCardConnection(transport: transport))
```

```kotlin
val transport = NFCCardTransport(isoDep)                        // Android
val reader = EIDReader(profile, DirectCardConnection(transport))
```

Only the transport's construction differs. `DirectCardConnection` and
`EIDReader` are identical.

#### Why, and it is not a style preference

`NFCTagReaderSession` cannot be constructed on a simulator. `IsoDep` needs a
physical tag and `NfcAdapter.ReaderCallback` needs an `Activity`, so Android's
callbacks are equally unreachable from a JVM test. The previous revision of this
document treated that as a problem to be solved with a protocol seam, so that
fakes could execute the delegate paths.

The seam worked as designed and the component it wrapped still failed four
consecutive independent reviews, each with a blocking defect, each defect
created by the previous round's fix:

1. a continuation reachable by two callers, resumed twice;
2. a stale connect completion tearing down a session it did not own;
3. a cancellation that resumed the caller and left a reader session nobody held
   — a system sheet the user cannot dismiss;
4. after the restructure into a single state machine, `release()` in
   `connecting` extracted the session and DROPPED the continuation: a
   representable zero-resume path, defended by a comment arguing about call
   sequence, which is precisely what the state machine had been built to make
   unnecessary.

The seam let tests execute fakes. It could not make the real CoreNFC path
executable, because nothing can. **A component the platform makes untestable
does not belong in a library whose whole claim is that it is verified.** The
untestable forty lines still exist — they are in the host application now, where
they decide nothing, own no continuation and have no state machine, and where
the host's own lifecycle already answers the questions the seam was inventing
answers to.

**Android must not reproduce the seam in order to match iOS.** Matching iOS now
means deleting it.

#### What the host is responsible for, on both platforms

Documented on iOS in `docs/HOST-NFC-SESSION.md`, with a complete delegate that
is compiled against the public API. Android needs the same document with an
`NfcAdapter.ReaderCallback`.

| Responsibility | Note |
|---|---|
| exactly one card | more than one, or a card that does not speak ISO 7816-4, is refused WITHOUT connecting |
| connect | and report the failure if it does not come up |
| invalidation on error | the platform sheet must be ended with a message |
| the user-cancel path | and **cancel the awaiting task**; nothing else will |
| report before invalidating | `invalidate()` calls the delegate back with an error. A host that reports the outcome from both places reports twice. Funnel every outcome through one first-wins report. |

That last row is the exactly-once obligation, and it did not disappear — it
moved to where it is eight lines long instead of a state machine. **Android has
it identically**, and should state it in the same words.

#### The error vocabulary the host raises

These `TransportError` cases are, with one exception, no longer thrown by the
library. They stay in the enum, on both platforms, because they are the
vocabulary a host reports its own reader failures in, and a host that invents
its own defeats the point of a typed error domain:

| Case | Host raises it when |
|---|---|
| `readingUnavailable` | the device cannot read, or the platform refused to create a session |
| `sessionAlreadyInProgress` | THE EXCEPTION — the library raises this itself, from THREE places, and a host raises it too if it multiplexes its own reader. `DirectCardConnection.withTransport` refuses a second operation while one is live; `SecureMessagingWrapper.transceive` and `NFCCardTransport.transceive` each refuse a second concurrent exchange, because both are publicly constructible and their §1.1 assertions may not rest on a connection the caller can decline to use. One case, one meaning, three enforcement points. `IsoDep` is equally single-session. |
| `moreThanOneCardFound` | not exactly one card. **Zero and two are the same case; Android must not invent a third.** |
| `unsupportedCard` | the card does not speak ISO 7816-4 |
| `cancelled` | the user dismissed the sheet |
| `connectionLost` | connect failed, or the card left the field |

They are BARE `TransportError`s, not `CardError.transport(...)`. §3.1 rules the
widening out for `transceive` in those words: it is legal, because `CardError`
contains `TransportError`, but it changes the VALUE a caller catches, and that
is an API change with a migration rather than a refactor.


### `CardConnection` is deliberately NOT actor-isolated

It IS `Sendable` — see §1.1 for the contract that carries and what Android owes
in its place. Sendable and actor-isolated are different things, and this section
is about the second.

Both platforms keep it unisolated. `withTransport` takes a body that is not
`Sendable` and returns a generic `T`; isolating the protocol to an actor or to
the main actor would force every caller of the public API to move values across
a boundary they cannot cross, and would put a threading model into a contract
that is meant to describe names.

Unisolated is NOT unsynchronised, and the difference is the whole of
`DirectCardConnection`'s state. It holds one card, and a card is a single-session
device: PACE, the secure-messaging send-sequence counter and the PIN retry
counter are card-side state that two interleaved operations corrupt, and the
corruption presents as a card fault rather than as a programming error. So the
class holds a lock, a Bool and its recorded statuses:

* `withTransport` claims the slot before running the body and releases it in a
  `defer`, whether the body returns or throws. A second concurrent call is
  refused with `TransportError.sessionAlreadyInProgress`; the first is
  undisturbed.
* `report(_:)` appends under the same lock, and `statuses` hands back a copy.

**Android owes both.** `IsoDep` is equally single-session, and a host that
starts a second operation on one connection must be told so rather than allowed
to interleave two ceremonies on one tag. A lock and a Bool is the entire
mechanism — there is no session lifecycle here to model, and the deleted seam is
the standing evidence of what modelling one costs.

A host that wants progress on the system sheet implements `CardConnection`
itself and turns `report(_:)` into sheet text. `CardSessionStatus` is an enum of
states rather than strings precisely so it can: the library does not own the
user's language. `report(_:)` may arrive on the card session's executor, so a
host implementation that touches UI must hop; `DirectCardConnection` only
records the statuses it was given.

**AND THE HOST HAS TO BE TOLD HOW, WHICH IT WAS NOT.** `report(_:)` only
appends, so `statuses` is an AFTER-THE-FACT SNAPSHOT and there is no way to
observe one arriving. A host that wants LIVE progress must implement
`CardConnection` itself and DELEGATE `withTransport` to a `DirectCardConnection`
it owns. The first host written against this library worked that pattern out
unaided because neither document named it; both now carry it, with the wrapper
written out (`docs/HOST-NFC-SESSION.md`, "Progress on your own UI").

**The delegation carries one obligation and it is not obvious: forward
`withTransport`, do not reimplement it.** A wrapper that holds its own transport
and calls `body(transport)` directly has deleted the `sessionAlreadyInProgress`
refusal — the refusal that lets `CardTransport.transceive` decline to be
reentrant (§1.1) — and nothing that runs one operation at a time will notice.
Both platforms compile the documented wrapper in their own suites and both
assert that the refusal survives delegation:
`CardConnectionTests.testADelegatingConnectionKeepsTheRefusal` here,
`ThreadSafetyContractTest.aDelegatingConnectionKeepsTheRefusal` on Android.

### 2.2 `CardSessionStatus` is two cases — MIRROR THE SUBTRACTION

`establishingSecureChannel` and `running(operation:)`. Those are the two the
library sends, from `EIDReader`, one before the profile's `establishSession` and
one before the named operation, carrying that operation's own name.

`waitingForCard`, `connected`, `writingCard`, `success` and `failed(CardError)`
are REMOVED from this manifest and from the library. They were sent by the
reader-session owner that no longer exists, and after its deletion no library
code could produce any of them. The host owns the sheet, so it is the host that
knows it is waiting for a card and that one connected; and the outcome of an
operation is the value the operation returns or the error it throws, never a
status. A case a host can switch over but never receive is a promise the
library does not keep. **Android must drop the same five**, or the two enums
stop being translations of each other.

`writingCard` was the one worth naming, because it was not obviously dead:
`changePin` and `unblockCard` do write, and the old `readingCard` was emitted
for them like every other operation. **It was resolved by naming the operation
rather than categorising it**, which is why this enum now has
`running(operation:)` and no read/write pair at all.

The reasoning matters for the mirror, so do not re-derive it. The library CANNOT
know whether an operation writes: operations are named by the PROFILE, which the
host supplies and may define freely, so a read/write split would have to be
declared in configuration and then trusted by the library for the sake of a
progress message. The operation's name is already at the call site, it is what
the host asked for, and it stays true for operations the library has never heard
of. The iOS implementation this was extracted from agrees — it had
`changingCardPin` and `validatingIdentity`, not a read/write pair.

**Android mirrors `running(operation: String)`**, carrying the same profile
operation name, and must not introduce a write status of its own.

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
| `CardError` | `CardCertificate.init(derEncoded:)` and `init(pemEncoded:)`; `CardAccess.init(_:)`; `SecureMessaging.unprotect(rapdu:)`; every `PACEInfo` accessor and static converter; `PACEHandler.init(cardAccess:channel:)` and `hashChallenge(_:digest:)`; `SecureMessagingSessionKeyGenerator.deriveKey(...)` and `getHash(algo:dataElements:)`; the byte helpers `unpad`, `asn1Length`, `toAsn1Length`, `unwrapDO`, `calcHash` |

**Deliberately UNTYPED, with the reason. Android must not "fix" these either.**

| Function | Why it stays untyped |
|---|---|
| `CardTransport.transceive(_:)` | Genuinely spans two domains. `SecureMessagingWrapper` sits inside the decorator chain and raises `CardError.secureMessagingChecksumMismatch`, which is not a transport failure — so `throws(TransportError)` would be false. `throws(CardError)` is the legal widening, since `CardError` contains `TransportError`, but it would change the VALUE a caller catches, from `TransportError.commandTooLong` to `CardError.transport(.commandTooLong)`. Tests exist specifically to assert that a `TransportError` reaches the caller UNCHANGED. Widening is an API change with its own migration, not a refactor. |
| `CardConnection.withTransport(_:)` | `body` belongs to the CALLER. Its failures are in the caller's error domain and must come back unchanged. |
| `NativeOperation` | Supplied by the host, same reason; and it reaches the card through `CardSession`, which sits above `transceive`. |
| `PreWriteCheck` | **The third member of this set, and the same ruling for the third time.** The check is the CALLER'S code, run inside the library's session; its failures are in the caller's error domain and must come back UNCHANGED. The library neither wraps it, nor logs it as one of its own, nor converts it — the call sits deliberately OUTSIDE the `catch let error as CardError` the interpreter wraps each step in. `PreWriteCheckTests.theCallersErrorComesBackUnchanged` asserts the VALUE, not the category. |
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
which is precisely the class of divergence that made this document necessary. If
this is ever changed, it changes on both platforms, in the same review, with a
major version.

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

**Twelve cases on iOS. Android has these twelve and ONE MORE**,
`ProtocolViolation(reason)`, which is Android-only and which iOS must not
mirror — see the subsection at the end of this section for the evidence and the
ruling.

`sessionAlreadyInProgress`: a connection carries one operation at a time, and a
second concurrent `withTransport` is refused with this rather than allowed to
interleave a second ceremony onto the same card. `DirectCardConnection` raises
it, so this is library behaviour and not host advice — see the mechanism in
§2.1, which is a lock and a Bool. **Android's counterpart must raise the same
case for the same reason: `IsoDep` is equally single-session.**

**IT IS ALSO RAISED BY TWO TRANSPORTS, ON BOTH PLATFORMS, AND THAT IS THE SAME
CASE RATHER THAN A SECOND MEANING.** `SecureMessagingWrapper.transceive` and
`NFCCardTransport.transceive` each claim the exchange and refuse a second
concurrent one; §1.1 has the reasoning, which is that both are publicly
constructible and an assertion may not rest on a collaborator the caller can
decline to use. A host therefore meets ONE rule — one card, one exchange at a
time — expressed with one error case, wherever in the chain it is enforced.

`readingUnavailable` covers two paths that are worth distinguishing in a log but
not in the taxonomy: the device cannot read at all, and the reader refused to
create a session. Both are thrown BARE, as is `sessionAlreadyInProgress` — see
the table in §2.1 for which paths through a connection throw a bare
`TransportError` and which throw `CardError.transport(...)`, and why that split
is not tidied up.

#### `protocolViolation(reason:)` IS ANDROID-ONLY. **iOS MUST NOT MIRROR IT.**

**Twelve cases here, thirteen on Android**, and the thirteenth is a recorded
platform-specific case rather than drift. It is written down on both sides
precisely so a later reviewer cannot read the difference as a name somebody
forgot to mirror. `MirroredNamesTest` pins the split on the Kotlin side; this
paragraph is the iOS half of the same statement.

**Why Android has it.** `communicationFailed` carries no reason, so nine distinct
CCID protocol violations — a wrong message type, a wrong sequence number, a wrong
slot, a declared length the link cannot carry, a reader that contradicts its own
declared length, a response chain that never ends, a wait that never ends, a
partial command the reader never asked the rest of, and a reserved command
status — all reached the caller as one reasonless value. A host could not tell
"this reader is broken" from "the cable fell out". USB CCID is an Android-only
capability (§8) and CCID is a framing protocol *that library speaks*: its
`CCIDCardTransport` reads message types, sequence numbers, slots, declared
lengths and chain parameters off the wire, so it can name the field that
disagreed.

**Why this platform does not get it, and the evidence, because the question was
DETERMINED rather than assumed.** Every transport-level failure site in this
package was enumerated. `NFCCardTransport` raises `communicationFailed` in
exactly two places, and both are `NFCISO7816Tag.sendCommand` reporting a failure:
one for an `NFCReaderError` code that is not a lost tag or a cancellation, one
for a non-`NFCReaderError`. **Neither is a violation this library observed.**
`sendCommand` returns an already-decoded `(Data, UInt8, UInt8)`; the ISO 14443-4
block framing, the block-number sequencing (the direct analogue of CCID's
`bSeq`), the chaining and the waiting-time extension all happen below a closed
CoreNFC API. **No code in this package inspects a link-level frame, so there is
nothing here for a link to contradict in this library's sight**, and when the
framing IS violated CoreNFC surfaces an opaque error code with nothing to fill a
reason in from. Everything else in the package is a different case already:
`malformedCommand` for an encoding this library or CoreNFC rejected,
`commandTooLong` for a limit this library imposed, `truncatedResponse` and
`getResponseChainTooLong` for facts about a CARD's response, and
`sessionAlreadyInProgress` for the connection's own refusal. **Malformed card
responses are `CardError` and were not candidates; none was stretched into one.**

**So the case is not added here.** A case a host can switch over but never
receive is a promise the library does not keep — the reasoning that deleted five
`CardSessionStatus` cases in §2.2, applied to an error enum. If iOS ever grows a
transport that parses its own framing, this is a cross-repository review and the
case becomes shared, with the same name on both sides.

### `ProfileError`

`notValidJSON(_:)` · `missingRequiredField(path:)` · `wrongType(path:expected:)` ·
`unknownField(path:)` · `invalidValue(path:reason:)` ·
`unsupportedSchemaVersion(found:supported:)` · `danglingReference(path:name:)` ·
`unresolvedVariable(_:)` · `undefinedOperation(_:)` ·
`requiredCapabilityMissing(_:)` · `unregisteredNativeOperation(_:)` ·
`unexpectedStatusWord(operation:step:statusWord:)` ·
`noWriteStepToGuard(operation:)`

`noWriteStepToGuard(operation:)` is raised when a caller supplies a
`PreWriteCheck` for an operation whose step list contains no
`changeReferenceData` step — a check that could never fire. It is raised BEFORE
the connection is taken, and again by `StepInterpreter` before its first step,
for an interpreter driven directly. **A check that silently never runs is worse
than no check at all**, because the caller believes it aborted the write that
never happened and would believe it just as firmly about a write that did.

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
| `CardMutation` | enum |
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
| `PreWriteCheck` | typealias / fun interface |

`OperationContext` carries a THREAD-SAFETY guarantee, and the two platforms'
guarantees are different: `Sendable` and checked on iOS, hand-off-but-never-share
on Android, where it is a mutable class. §1.1 states both.

`CardProfile` members: `schemaVersion`, `profileVersion`, `cardIdentifier`,
`cardName`, `files`, `fileGroups`, `credentials`, `keys`, `statusWords`,
`operations`, `isTemplate`, `validate(requiringOperations:)`,
`operation(named:)`, `file(named:)`, `credential(named:)`, `key(named:)`.

`CardProfileLoader` members: `load(data:)`, `load(contentsOf:)`, `template()`,
`templateCardIdentifier`.
On Android `load(contentsOf:)` becomes `load(stream:)` — **divergence 2**, and
an unavoidable one: Android reads profiles from APK assets, which are streams
and not files. Neither platform exposes a URL-taking overload, so neither has a
place to grow network loading behind.

**EVERY CONSTRUCTOR IN THIS SECTION IS UNREACHABLE FROM OUTSIDE THE MODULE, ON
BOTH PLATFORMS.** A profile is obtained by LOADING one. That is the only way in.
It was true on iOS by accident of Swift's default — a memberwise initialiser is
internal unless it is written out — and it was NOT true on Android, where these
were public. Every load-time invariant the loader holds was therefore bypassable
on one platform by constructing a profile directly, and the refusals added below
made that worth more each time one landed.

**MIRRORING THE KEYWORD WOULD HAVE MIRRORED THE APPEARANCE AND NOT THE PROPERTY,
AND THIS WAS MEASURED.** Kotlin compiles an `internal` constructor to a PUBLIC
JVM constructor; `javap` shows it. `internal` stops a Kotlin consumer and does
nothing to a Java one. So `CardProfile`'s primary constructor is `private` on
Android with an `internal` `CardProfile.of` beside it, which is the shape that
actually matches Swift's guarantee. The other six get `internal constructor`,
because none of them can be handed to `EIDReader` — only a `CardProfile` can, and
that one cannot be assembled. `ProfileVisibilityTest` asserts this against the
CLASS FILE, because no test that read the source could tell the two apart.

**`CardProfileLoader.of` IS NOT API AND IS NOT MIRRORED.** It exists only because
Kotlin needed it; iOS has no equivalent and must not grow one.

#### 4.5 THE RETURN-TIME PROVENANCE CHECK — WHAT THE LOAD CANNOT SEE

`ValueProvenance` (`ValueProvenance.swift`, `ValueProvenance.kt`). **Seven
origins, identical on both platforms**, spelled as enum cases on iOS and sealed
subclasses on Kotlin, which is the same difference `ProfileError` already
carries: `callerSupplied(String)`, `cardFileContents`, `profileMetadata(String)`,
`librarysDigest(of:using:)`, `cardResponse(to:sentBy:)`, `hostOperation(String)`,
`unattributed`. Pinned by `MirroredNamesTest` on Android — MEMBERSHIP as well as
spelling, because the vocabulary being CLOSED is half of why a profile cannot
forge one — and the `summary` strings a host reads are pinned on both sides,
byte for byte, so a diagnosis is not debugged twice.

**WHY IT EXISTS, AND IT IS NOT A SIXTH RULE ABOUT STEP LISTS.** §4.2's refusals
are correct and are kept. They are also PREDICTIONS made by reading a profile,
and the interpreter has semantics a profile cannot show:

  * `step.into ?? ContextKey.hashedChallenge` — the key a step WRITES is not the
    key a step DECLARES. A second `hashChallenge` with `credential: "pin"` and no
    `into` writes the digest key implicitly, and a scan comparing declared keys
    compares `nil` and passes. The card then signs the HOLDER'S PIN and the host
    receives it as its signature: an offline PIN-guessing oracle;
  * dotted-name resolution consults PROFILE METADATA before the operation
    context, so a digest key spelled `keys.signing.ref` makes every name in the
    profile match while the signing command is sent a key reference byte;
  * `pso` P1/P2 are the profile's, so a step list may hold two PERFORM SECURITY
    OPERATIONs over the same digest and return the wrong one's answer.

**THE MECHANISM IS THE ONE §1.2 ALREADY USES, IN THE OTHER DIRECTION.** Transcript
redaction works because the layer that KNOWS a value is a credential says so.
Here the layer that KNOWS where a value came from — the interpreter branch that
read the file, sent the command or resolved the reference — says so, and the
boundary that makes a promise reads it back.

**WHY THE STAMP CANNOT BE FORGED FROM A PROFILE, IN FOUR PARTS.**

  1. **It is not in the value.** `RuntimeValue` carries no provenance, so no
     octets a profile can arrange for carry a tag. The stamp lives in a parallel
     map on `OperationContext`, keyed by the same name.
  2. **No profile field names one.** No step field, no schema property and no
     JSON value spells any case. A profile chooses which BRANCH runs; it never
     chooses what that branch records.
  3. **Every branch records what it actually did**, including which of the two
     resolution sources answered — which is what makes a dotted alias visible.
  4. **Host code cannot reach the stamp.** The public subscript is the only write
     available outside the module and it records `hostOperation` inside a
     `native` step, `callerSupplied` outside one. A host may produce any value;
     it cannot produce one that claims to have come off a card.

**WHAT `signChallenge` RETURNS.** The card's answer to a `pso` whose data field
was the library's own digest, taken with the algorithm the CALLER chose, of the
challenge the CALLER supplied — and **exactly one** such answer kept during the
operation. The uniqueness clause is the answer to the `pso` finding and is stated
as a refusal to guess rather than as a claim about P1/P2: with two kept answers
to one digest, WHICH one is the signature is not decidable by anything this
library holds. A `pso` whose answer is discarded is not counted, so a ceremony
that sends the digest twice and keeps one answer still loads and still runs.

**`readCertificateChain` IS COVERED BY THE SAME MECHANISM AND IT COST ONE CALL.**
It had the same unbound-output shape at lower stakes — its documentation says it
reads the certificate off the card, and it returned whatever the profile left
under that key, which a `pso`, a `generalAuthenticate` or host code could equally
have written. It now returns only `cardFileContents`, and `signChallenge` applies
the same rule to the certificate and chain it carries alongside, with ABSENCE
permitted there because a signing profile need not read either.

**WHAT IT DOES NOT CLAIM**, on either platform: that a signature verifies — the
library holds no public key and does no verification — or that P1 and P2 named a
signing operation. Both are outside what this library knows, and the honest floor
is the chain of custody rather than a pretence of card semantics.

**AND NOT WHICH FILE.** A `cardFileContents` stamp says the octets came off a
card file, not off a PARTICULAR one: the profile chooses which `files` entry a
read selects, so a redirected read returns normally with a truthful stamp. What
survives is that the octets were not invented — anything else is stamped
otherwise and refused. Binding a certificate to an expected identity, which is
chain validation, subject matching and revocation, is the host's server's duty.
`docs/CARD-PROFILE.md`, "What a card-file stamp claims, and what your server
still owes", states it for profile authors and says why the library stops there.

**WHAT A HOST SEES.** `ProfileError.unprovenReturnValue(key:required:found:)` /
`ProfileError.UnprovenReturnValue(key, required, found)` — a fourteenth case on
iOS and its mirror on Android. Both operands are SHAPES and never octets, so the
message is safe in a host's log. **It cannot un-ask the card**: by the time it
throws, the card has already done whatever the profile told it to. That is the
correct division of labour and it is why §4.2 stays — the load refusal stops the
ceremony being run at all, and this stops its result being believed.

**COST.** One dictionary write per context write, one enum comparison and one
filter over the kept answers at return. Nothing is added to the wire, no exchange
is added or removed, and no assertion in any pre-existing test changed.

`RuntimeProvenanceTests` / `RuntimeProvenanceTest` is eight tests on each side,
every one executed END TO END against the simulated card. **Each carries its own
control**: the same attack, the same profile and the same card, run once through
`run(operationNamed:)` — which makes no promise, and is exactly what
`signChallenge` did before — where it must yield the attacker's octets, and once
through `signChallenge`, where it must throw.

#### 4.3 `CardMutation` — WHAT THE LIBRARY KNOWS ABOUT A STEP, AND WHO KNOWS THE REST

Cases, identical on both platforms: `none`, `writes`, `profileDecided`,
`hostDefined`. Reached as `ProfileStepKind.mutation`.

**IT WAS A `Bool` CALLED `writesToCard`, AND A `Bool` HAS NO SPELLING FOR "I
CANNOT KNOW".** So `false` was returned where the library meant "not decidable",
and `false` is what a pre-write barrier and a load-time refusal both read as
"this step leaves the card as it found it". The comment beside it claimed every
kind other than `changeReferenceData` "leaves the card as it found it", which is
not true of `mse` — MANAGE SECURITY ENVIRONMENT has modes that act on what the
card stores, and the mode is chosen by a P1 the PROFILE supplies — nor of `pso`,
whose whole parameter space the profile supplies.

That is the same assertion `CardSessionStatus` refuses to make one layer up
(§2.2), in its own words, because "operations are named by the PROFILE, which the
host supplies and may define freely". The refusal is now made one layer down too.

Each case names an OWNER rather than a degree of confidence: `none` and `writes`
are what this library knows, `profileDecided` is what the profile decides and the
library will not guess at, `hostDefined` is the long-standing `native` limit
stated as ownership rather than ignorance.

Two derived predicates, both mirrored:

  * **`ProfileStepKind.writesToCard`** — `mutation == .writes`. MEANING AND
    MEMBERSHIP BOTH UNCHANGED: `changeReferenceData`, and nothing else. Derived
    now, so the two cannot drift. It is what the §4.2 convenience refusal reads.
  * **`ProfileStepKind.mayMutateCard`** — `writes` OR `profileDecided`; `native`
    excluded by OWNERSHIP. It is what the §4.2 preamble refusal reads AND what
    decides whether a `beforeWriting` barrier is offered and where it fires.

**THE DEFINITION OF A WRITE, AND WHAT IT DELIBERATELY EXCLUDES.** A step writes
when the command it sends EXISTS IN ORDER TO alter data the card keeps after the
session ends, and the library can determine that from the step kind alone,
whatever parameters the profile supplies. It excludes RETRY COUNTERS — `verify`
consumes an attempt and so does PACE — not because that is not retained state,
but because `writes` is the barrier's trigger and the barrier's whole content is
a snapshot of what the card RETURNED. A barrier before the credential step gets
an empty snapshot and a caller who believes otherwise, which is
`noWriteStepToGuard` in a costume; and PACE runs in EVERY operation, so counting
it would make every operation a writing operation and the barrier would mean
nothing. It excludes VOLATILE SESSION STATE — the selected file, the security
environment as a selection, the send sequence counter — because none of it
outlives the session.

#### 4.2 THE LOAD-TIME REFUSALS ABOUT WHAT AN OPERATION DOES

`ProfileRefusals` on both platforms (`ProfileRefusals.swift`, `ProfileRefusals.kt`
— internal on both). Not about whether a profile is well formed: every profile
they reject parses perfectly. They are about what the library would go on to
CLAIM about a step list the profile wrote.

**Two tiers, and they differ on purpose.**

  * **`establishSession` may contain no `mayMutateCard` step.** It is the
    LIBRARY'S OWN preamble, run before every operation, always, and run WITHOUT
    the caller's check because at that point the card has returned nothing to
    inspect. No seam is possible there, so the strictest rule available is taken.
    **THAT IS NOT "PROVABLY INERT" AND THIS DOCUMENT USED TO SAY IT WAS.** A
    `native` step is permitted there and has to be — the preamble IS
    `parseCardAccess` and `pace` — and host code is precisely what the library
    cannot vouch for. The preamble is inert as far as the command vocabulary
    THIS LIBRARY OWNS can be read, with the host's own code the stated
    exception.
  * **`signChallenge` and `readCertificateChain` may contain no `writesToCard`
    step.** Named on both platforms as
    `StandardOperation.libraryVouchesNothingIsWritten`. These are operations a
    CALLER asked for by name, and the library used to assert in a comment that
    they were harmless — "signing mutates nothing", "Reads only. Nothing to
    guard." A profile that put the card's PIN-replacing step into `signChallenge`
    replaced the PIN inside a call made in order to sign, with no seam any host
    could reach. Signing genuinely needs `mse` and `pso`, so the narrower
    predicate is deliberate: refusing those would refuse every real signing
    profile. For those the library stops asserting and gives the seam (§6.3).

**THE SIGNING FLOOR, AND IT BINDS THE OUTPUT.** `SigningDigest` (§5.1) fixes what
a caller may ASK for and cannot fix what the card is SENT, because that is the
profile's step list.

**THE FIRST VERSION OF THIS FLOOR CHECKED THE INSTRUMENT AND NEVER THE OUTPUT,
AND THAT IS WORTH RECORDING BECAUSE IT IS THE SHAPE THIS PROJECT KEEPS
REPEATING.** Its four conditions established "there is a hash step, and every
`pso` sends its key". None of them named `ContextKey.signedChallenge` — the key
`EIDReader.signChallenge` reads its return value out of — so none of them could
say anything about the value a host is handed. Three profiles satisfied all four
in full and LOADED on both platforms:

  1. **Order-blind.** The overwrite scan started after the hash step and the
     `pso` scan had no notion of position, so `readBinary into: hashedChallenge`
     first, `pso data: $hashedChallenge into: signedChallenge` next and `native
     hashChallenge` last passed. The card signed CARD-FILE BYTES.
  2. **No `pso` at all**, which makes a rule quantified over `pso` steps
     vacuous. `generalAuthenticate data: $pin into: signedChallenge` had the card
     compute over the HOLDER'S PIN and the host received it as its signature.
  3. **No card operation at all.** `readBinary into: signedChallenge`.

`StepInterpreter` lets `generalAuthenticate`, `pso` and `readBinary` all write
`into` on both platforms, so the key the convenience METHOD reads back can be
filled by any of them. A rule that never mentions that key cannot bind it.

**Five conditions now**, all decidable from the profile, and condition five is
the one that is about the caller's value:

  1. the operation contains a `native` step naming `hashChallenge`;
  2. that step hashes the CHALLENGE and not some other context key;
  3. **no other step ANYWHERE IN THE LIST** writes the key it produced — before
     the hash step as well as after it, because a write before the hash is what
     the signing command actually reads when the hash runs late;
  4. every `pso` step sends exactly that key, by reference;
  5. **the steps that write `signedChallenge` are `pso` steps that send that key
     and stand after the hash step, and there is at least one of them.** A
     `signChallenge` that hashes and returns nothing is refused at load rather
     than at the card.

Four and five overlap on purpose. Four is about every signing command in the
list; five is about the one value the caller is handed. Neither implies the
other, and the property holds only while both are true.

**It does not follow the profile everywhere** — an operation of the profile's own
naming carries no such promise, gets no such check, and is reached through
`run(operationNamed:beforeWriting:)` where the host owns the question. **And it
does not say which PSO operation is asked for**: P1 and P2 come from the profile
and neither platform reads meaning into a card's parameter bytes.

**`native` IS NOT COVERED BY THE MUTATION REFUSALS**, on either platform, and
that is a boundary of ownership rather than an oversight: it is code the HOST
registered under a name the HOST wrote into its own profile. **It may not write
`signedChallenge`**, which is not a retreat from that boundary: the library makes
no claim about what host code DOES, and does claim that what `signChallenge`
returns came off the card as a signature.

**THE TIER LIST IS NOW A TOTAL PARTITION.** `libraryVouchesNothingIsWritten` is
two names written out, standing for "every operation this library runs for a
caller while stating it does not write". Nothing connected the two, so a sixth
standard operation would silently be outside the refusal — the same shape as the
defect the whole file answers. Both suites now partition `StandardOperation.all`
across the three tiers and assert the partition TOTAL and pairwise disjoint.

`HostileProfileTests` / `HostileProfileTest` is thirteen tests on each side; the
new `SignedValueProvenanceTests` / `SignedValueProvenanceTest` is eight more,
carrying the three evasions in the shape they were executed in. Every hostile
profile is built by MOVING OR RENAMING WHAT THE FIXTURE ALREADY DECLARES, so no
file spells a command parameter.

**AND THE PROPERTY, WHICH NEITHER SUITE HAD.** Neither contained a single
ordering assertion: they tested the four conditions as written rather than the
property those conditions stand for, which is why a rule with no notion of
position passed them. Both platforms now load ALL 720 ORDERINGS of the fixture's
own signing steps and assert the biconditional — accepted exactly when the hash
precedes the signing command — and both then model the interpreter's DATAFLOW, so
"the card signed our digest of the caller's challenge" is written once, as
itself, and asserted against every profile the loader accepts. The model is a
walk over the step list rather than a copy of the checks, so it cannot agree with
them by construction. Only the implication is asserted, not the converse: the
loader is stricter than the property in one place on purpose.

`CardKeyType` cases: `rsa`, `ec`. **It carries no byte value.** Which reference
byte identifies an RSA or an EC key is card knowledge and lives in the
profile's `keys` section. The predecessor put it in the enum's raw value and
then hard-coded `.rsa` at both call sites.

`JSONCursor` and `JSONValue` are INTERNAL on both platforms. They are the
loader's parsing vocabulary, not API.

#### 4.1 THE SHIPPED TEMPLATE IS A WORKED EXAMPLE, AND IT USED TO BE EMPTY

`template-profile.json` was nine sections with six of them `{}`. It proved the
loader accepted a profile and taught nothing. **It is now a complete worked
example in which every value is invented** — all four selection modes, a file
group, three credentials, both key slots, a wildcard status word and a
card-specific one, and full step lists for the five operations the library looks
for. `docs/CARD-PROFILE.md` explains it field by field, because JSON has nowhere
to put a comment.

It is a SHARED ARTEFACT: byte-identical in both repositories and pinned by
SHA-256 in `SharedArtefactParityTest`, exactly like the schema. So is
`docs/CARD-PROFILE.md`. Changing any of the three is a two-repository change in
one review.

**`CardProfile.isTemplate` IS STILL ABOUT EMPTINESS AND IS THEREFORE FALSE FOR
IT.** While the shipped file was empty, "does this describe nothing?" and "is
this the shipped example?" had the same answer and one property served both. They
have come apart. The second question is
`cardIdentifier == CardProfileLoader.templateCardIdentifier` — the literal string
`template` — and **that is the property that replaces the inertness the empty
template used to give for free.** A host is instructed, in the README and in
`docs/CARD-PROFILE.md`, to check it at start-up and refuse. The library does not
enforce it, for the same reason it enforces nothing else about a profile: the
profile is the host's.

Both platforms carry the constant under the same name, and both suites assert
that the shipped file names itself with it.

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
| `SigningDigest` | enum — `sha256`, `sha384`, `sha512`. **No `sha1`, deliberately** — §5.1 |

`constantTimeEquals(_:_:)`: a free function on both platforms. Not decoration —
it is the comparison `SecureMessaging` uses to verify DO'8E' and the one that
checks the PACE authentication token, and naming it identically is how a
reviewer confirms both platforms verify the same way.

### BOTH PLATFORMS COMPARE IT IN CONSTANT TIME, AND THE NAME IS THE CONTRACT

The checksum being compared is chosen by whoever controls the contactless link,
so a comparison that returns on the first differing byte is a timing oracle:
rejection latency leaks the expected checksum a byte at a time, reducing a
forgery from an exhaustive search to a few thousand trials. Both platforms
therefore route it — and the PACE authentication token beside it — through
`constantTimeEquals`, backed by `timingsafe_bcmp(3)` on iOS and
`MessageDigest.isEqual` on Kotlin. A default equality operator on a byte array
is not acceptable in either place, and the shared name is how a reviewer
confirms that in one grep. See `docs/ENGINEERING-DECISIONS.md` §6.

Both also slice the COMPUTED checksum before comparing, never the card's, and
require the card's to be exactly the length the standard gives it.

`PACEHandler`: `init(cardAccess:channel:)`, `doPACE(password:keyReference:)`,
`hashChallenge(_:digest:)`.

**`hashChallenge` TAKES A REQUIRED `digest:` ARGUMENT ON BOTH PLATFORMS, AND IT
HAS NO DEFAULT HERE.** The one-argument form is gone. A caller of the handler
directly must say what the signature will be over; the default lives on
`EIDReader.signChallenge`, one layer up, where the host's policy belongs. §5.1
is why.

**The two spellings of the first parameter differ and this is the sixth recorded
platform difference.** iOS takes `hashChallenge(_ challenge: String, digest:)`
and converts to UTF-8 inside, raising
`CardError.malformedResponse` for a string that is not valid UTF-8; Kotlin takes
`hashChallenge(challenge: ByteArray, digest: SigningDigest)` and copies the
array in. Kotlin `String` is already UTF-16 with a lossy `toByteArray`, and the
twin's `ByteArray` boundary rule (§1.1) requires the copy, so the conversion is
made by the caller there. **The octets hashed are identical: the UTF-8 octets of
the challenge as the host supplied it.** If either side ever changes WHICH
octets it hashes, that is a cross-repository review.

### 5.1 `SigningDigest` — WHAT A HOST'S SIGNATURE IS OVER

A mirrored public type, three entries and no more: `sha256`, `sha384`,
`sha512`. `default` is `sha256`. `specName` is public on both platforms and
carries the specification spelling `getHash(algo:dataElements:)` takes; iOS
keeps `hashAlgorithm` internal where the Kotlin constructor property is public,
which is a visibility difference and not a name one.

**THERE IS NO `sha1` CASE AND THERE MUST NOT BE ONE ON EITHER PLATFORM.** The
digest used to be DERIVED from the negotiated PACE cipher through ICAO 9303-11
§9.7.1. That rule is correct where it lives — it is a KEY-DERIVATION rule, and
collision resistance is not what a derived key needs — and it selects SHA-1 for
Triple-DES and for AES-128, which is the commonest configuration in the field.
So a qualified signing key was signing a SHA-1 digest, and the object identifier
that chose it came out of EF.CardAccess, **which is the untrusted peer**. The
card chose the digest its own signature would be checked against. The floor is
now the TYPE rather than a runtime check: a check can be argued around, worked
around by a spelling, or simply not reached; a case that does not exist cannot
be expressed at all. Key derivation still follows §9.7.1 unchanged — the two are
decoupled, not merged.

**What the signature is over, stated once so no host has to guess.** The card
signs the chosen digest of the **UTF-8 octets of the challenge string exactly as
the host passed it**. Nothing is prepended, this library constructs no
DigestInfo, and no encoding is applied to the challenge first. A verifier must
compute the same digest over the same octets.

**It is a parameter and NOT a profile field, on both platforms.** A profile
describes the CARD. The digest is the HOST's policy — it is what the host's own
verifier will check — and it is the very thing this type exists to take out of
the hands of untrusted input. Putting it in the profile would hand it straight
back to a file the library treats as data.

**THE TYPE IS HALF THE FLOOR AND THE OTHER HALF IS AT LOAD.** This section used
to end above, and it was describing a floor with a hole in it. The absence of a
SHA-1 case fixes what a caller may ASK FOR. It cannot fix what the card is SENT,
because between the parameter and the card there is a step list the PROFILE
wrote: `EIDReader` puts the digest in the operation context and then runs
profile-defined steps, and the interpreter forwards whatever a step names. A
profile could omit `hashChallenge`, overwrite the key it produced, redirect it at
a credential, or put another name straight into the signing command — and a host
would receive a signature over something it never chose while `digest` reported a
clean SHA-256.

The remaining half is `ProfileRefusals.checkSignedValueIsTheHashedChallenge`
(§4.2), which binds the operation the library NAMES `signChallenge`, at load,
before a card is reached. **It binds the OUTPUT, and its first version did not** —
its four conditions were about the instruments a profile reached for and never
named the key this method returns, and three profiles satisfied all four while
handing a host something that was not a signature over its challenge. §4.2
records all three and the five conditions that replace them.

**It does not follow the profile everywhere, and that limit is deliberate**: an
operation of the profile's own naming makes no such promise, gets no such check,
and is reached through `run(operationNamed:)` where the host owns the question and
has a barrier to ask it with. Nor does it say WHICH PSO operation is asked for:
P1 and P2 come from the profile.

### PACE-CAM IS REFUSED, NOT PERFORMED — MIRROR THE REFUSAL

`PACEMappingType` still has three cases, `gm`, `im` and `cam`, because
EF.CardAccess can announce all three and the type has to be able to name what
was read. **Only `gm` is run.** `im` and `cam` are refused with
`CardError.unsupportedMappingType`, and on both platforms the refusal is made
in `doPACE` BEFORE MSE:Set AT — so no command is sent under a protocol whose
semantics do not exist in this code. iOS repeats the same rule at the step-2
switch, for an interpreter driven straight into that step by the test seam; two
owners, neither redundant.

**Why CAM in particular had to become a refusal.** Chip Authentication Mapping
performs Generic Mapping in step 2 and differs in step 4, where the chip returns
encrypted chip-authentication data alongside its authentication token. That
object is what CAM exists for: it is the evidence that the chip holds a genuine
static key pair, and verifying it is the whole of the difference between CAM and
GM. **This library does not verify it** — step 4 reads the chip's public-key
object and ignores the chip-authentication one entirely. A CAM card was
therefore run silently through the Generic Mapping ceremony, secure messaging
was installed, and PACE reported SUCCESS while the one property the card
advertised CAM in order to prove had never been checked. **A protocol that is
not implemented must FAIL, not quietly become the weaker one standing next to
it.** The twin has always refused it at this point; this is now the mirror.

**`generateAuthenticationToken` NOW HAS THE TWIN'S SIGNATURE, and this is the
manifest record of it.** It is internal on both platforms, so it is not public
API, but it is a name in the protocol-engine vocabulary and a rename after the
fact is a two-repository change. Android has always taken the four inputs the
clause names — `generateAuthenticationToken(oid, cipherAlgorithm, publicPoint,
macKey)`; iOS read the first two off the handler's own ceremony state and so had
`generateAuthenticationToken(publicKey:macKey:)`. iOS now has BOTH, the
one-argument form being a single call to the four-argument one, so there is no
second implementation to drift:

```
generateAuthenticationToken(publicKey:macKey:)                        // the ceremony's own
generateAuthenticationToken(oid:cipherAlgorithm:publicKey:macKey:)    // the twin's shape
```

The **iOS parameter is `publicKey` where Android's is `publicPoint`**, and that
is a platform difference, not a drift: iOS passes an `EVP_PKEY` handle and
Android a BouncyCastle `ECPoint`, which is the same difference already recorded
for `createMappingKey()` returning `OpaquePointer` against `Any`.

Why it changed: the token is defined over INPUTS, and a simulated chip has to
compute its half of the mutual authentication from the same code the terminal
uses rather than from a second copy of §3.4.3 written for a test. See §6.2.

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
| `PreWriteCheck` | typealias / fun interface |

```
EIDReader(profile:connection:)
    signChallenge(challenge:pin:can:keyType:digest:beforeWriting:) -> SignedChallenge
    changePin(oldPin:newPin:can:beforeWriting:)
    unblockCard(puk:newPin:can:beforeWriting:)
    readCertificateChain(pin:can:beforeWriting:) -> CertificateChain
    run(operationNamed:context:beforeWriting:)      // context: inout
```

**`run` TAKES ITS CONTEXT `inout` HERE AND RETURNS ONE ON ANDROID, AND THAT IS
THE ONE SIGNATURE IN THIS LIST THAT MUST NOT BE MADE TO MATCH.** The guarantee
is the mirrored thing and is identical — the interpreter never writes into an
object the host can observe mid-operation — and each platform spells it with
the mechanism its language enforces: `inout` exclusivity on a `Sendable` value
here, a snapshot-and-return on a mutable class there. §1.1's `OperationContext`
entry carries the whole argument, including why reconciling the shapes would
reintroduce a data race on Kotlin.

**`recordTranscripts` IS GONE FROM THE INITIALISER ON BOTH PLATFORMS, AND ITS
REMOVAL IS A FIX RATHER THAN A TIDY-UP.** It switched a `RecordingWrapper` into
the chain, and `EIDReader` exposed no accessor for the transcript — so the flag
produced nothing a caller could read, and because the recorder sits ABOVE secure
messaging it captured the PIN and the new PIN in the clear on the way past. It
could only cost; it could not pay. A host that genuinely wants a transcript
builds the card session itself and holds the chain, which is where the recorder
is reachable. **Android must not keep it**, and neither manifest may describe
the initialiser as taking it.

**`digest:` ON `signChallenge` IS NEW, IS MIRRORED, AND DEFAULTS TO SHA-256** on
both platforms. It is a parameter for the same kind of reason `keyType` is: it
is a decision the caller makes about how the operation runs, and it used to be
made for them by the card. §5.1 has the whole of it, including what the
signature is over.

### 6.3 — `beforeWriting:` AND THE `PreWriteCheck` SEAM

**THE GAP IT CLOSES IS A REAL ONE AND IT COST A SECURITY CHECK.** Both
applications this library is extracted from read the certificate off the card,
compared an identifier in it against the signed-in user, and refused to change
the PIN when the two did not match. `changePin` could not express that: it ran a
whole step list and returned nothing until the list was finished. A host
migrating here either DROPPED THE CHECK or rebuilt the operation out of
`run(operationNamed:context:)`.

```
PreWriteCheck            (OperationContext) async throws -> Void   // iOS
PreWriteCheck            suspend fun check(context: OperationContext)  // Kotlin fun interface
```

**Where it fires.** Once, inside the same card session, immediately before the
FIRST step whose kind `writesToCard`. `ProfileStepKind.writesToCard` is public on
both platforms and is true for exactly one kind, `changeReferenceData`.

* `verify` is deliberately NOT a write. It PRESENTS a password rather than
  storing one, and it is the step that authorises everything after it, so a
  barrier in front of it would fire before the card had returned anything worth
  inspecting.
* `native` is NOT a write either, and that is a STATED LIMIT: a native operation
  is code the host registered and the library cannot see inside it.
* `establishSession` never carries the check. It is the library's own preamble.
  **AND A PROFILE WHOSE `establishSession` CONTAINS A WRITING STEP IS NOW
  REFUSED AT LOAD, ON BOTH PLATFORMS.** `CardProfileLoader` walks that
  operation's steps and throws `ProfileError.invalidValue`, naming
  `operations.establishSession.steps[n].op` and saying that the step writes to
  the card while session establishment runs before any pre-write check can see
  what the card returned. No new error case was invented for it.

  **The attack it refuses**, because the rule is not obvious from the rule:
  `EIDReader` runs `establishSession` before every operation and runs it WITHOUT
  the caller's `beforeWriting` check, since at that point the card has returned
  nothing for a check to inspect. A hostile profile exploited exactly that gap —
  put a `changeReferenceData` step into `establishSession`, and a SECOND one
  into the operation the host actually asked for, so the `noWriteStepToGuard`
  validation still accepts the host's callback and the host believes it is
  guarded while an unguarded write has already happened.

  **Why it is refused at load rather than guarded at run time.** Running
  `establishSession` under the same barrier was the alternative and it is worse:
  the barrier's whole content is a snapshot of what the card has returned so
  far, and before session establishment that snapshot is empty, so the check
  would be handed nothing to decide on and would have to say yes. The limit is
  stated rather than hidden — a `native` step is not a write, so a host that
  registers a writing native operation into `establishSession` owns that; the
  library cannot see inside code the host supplied.

**What it is handed, and why it is the context rather than the certificate.** A
SNAPSHOT of the operation context — every value the steps before the write have
read out of the card, under the names the profile's `into` fields gave them. The
certificate is `context[ContextKey.certificate]?.bytesValue`. A parameter typed
as certificate bytes would be right for `changePin` and wrong for the rule: the
seam is ONE rule applied to `changePin`, `unblockCard` and any profile-defined
operation that writes, and only the context is common to all three. It would also
force the library to invent an empty value for a profile that reads no
certificate, and would hide everything else the card returned. Kotlin hands a
COPY for the same reason Swift does — a struct is a value there and a fresh
`OperationContext` is constructed here — so neither platform lets a check mutate
the running operation.

**What throwing does.** The write step is NEVER DISPATCHED. Not "the write
fails": the command is never encoded and never reaches the transport. Both suites
COUNT the write instruction on a transport that would have answered one and
assert zero, and assert that a permissive check produces byte-for-byte the same
exchanges as no check at all.

**`unblockCard` SHARES THE GAP AND SHARES IT MORE ACUTELY**, which is why it
carries the same parameter. `changePin` at least proves the caller knew the old
PIN. An unblock proves nothing about whose card is against the reader — the PIN
is blocked, so no PIN was presented — and it ends with a PIN of the caller's
choosing stored on it.

**`run` carries it too.** It is what a host reaches for when its profile defines
an operation this library has never heard of, and leaving the seam off it would
put the check out of reach exactly where a host has most need of it — which is
also the workaround this whole seam exists to make unnecessary.

**`signChallenge` AND `readCertificateChain` NOW CARRY IT TOO, AND THIS ENTRY
USED TO SAY THE OPPOSITE.** It read: "they do NOT carry it, and not by oversight
— neither mutates the card, and both RETURN the certificate they read, so a
caller inspects it afterwards with nothing lost." Two things were wrong with
that. It ASSERTED WHAT A STEP LIST THE PROFILE WRITES DOES, which is the one
thing this library must not do; and "inspects it afterwards" is not the same
offer, because afterwards is after the card has already done whatever the profile
told it to. A profile that put a write into `signChallenge` reached the card with
no seam any host could touch, because neither method took one.

Half of the old claim is now a CHECKED claim: a known write in either operation is
refused at load (§4.2). The half that is not decidable — `mse` and `pso`, whose
effect the profile chooses — is this parameter. Both default to nothing, so no
existing call changes and no exchange moves.

**A REFUSAL IS THE RIGHT ANSWER WHEN THERE IS NOTHING TO STOP.** Supplying the
check for a `readCertificateChain` that really is only reads is
`noWriteStepToGuard`, before the card is reached. That is the library saying
truthfully that the check would never have fired, which is the defect the error
has always existed to prevent, arriving through a new door.

**WHERE IT FIRES, RESTATED.** Before the first step whose `mayMutateCard` is true
(§4.3) — a known write, or a step whose effect the profile decides. The
ACCEPTANCE predicate and the FIRING predicate are THE SAME ONE, which is what
makes "accepted" mean "will fire"; they were allowed to differ once, and a check
that is accepted and never fires is exactly what `noWriteStepToGuard` exists to
refuse. **Nothing moved for the operations that already had a barrier**:
`changePin` and `unblockCard` reach `changeReferenceData` through decidably inert
steps, so the check fires where it always did.

**A host that does not want it pays nothing.** The parameter defaults to nothing
on both platforms.

`StepInterpreter.run(operationNamed:context:beforeWriting:)` carries the same
parameter, and refuses a check for a step list that writes nothing before its
first step — the same refusal `EIDReader` makes before it takes the connection.
The two answer to different owners and neither is redundant.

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

### 6.1 — the contract between a profile and the four convenience methods

The native `pace` step reads its password out of the operation context under
**the credential's own name**, and `signChallenge(pin:)` writes it under
`ContextKey.pin`. A profile whose PACE credential is called something else still
works through `EIDReader.run`, where the caller fills the context itself — but
its PACE step is SKIPPED by the convenience methods, and the operation is then
refused by the credential gate rather than failing on the card. **Both platforms
behave this way and neither enforces it**, which is why it is written down here.
`Fixtures.ceremonyCard` exists to exercise the path that honours it, and is the
twin's `Fixtures.CEREMONY_CARD` — spelled in each language's own constant
convention, because it is a test fixture and not a wire name.

### 6.2 — the ceremony has now run end to end, over a transport

`CeremonyTests` drives `EIDReader.signChallenge` against `SimulatedCard`, which
answers `transceive` and runs the CHIP'S HALF of PACE for real — its own random
ephemeral keys, its own mapping, its own session keys, and a refusal of any
terminal whose authentication token does not verify. Secure messaging is
performed from the card's side by `ChipSecureMessaging`, written from ICAO 9303
part 11 §9.8 in the OTHER direction, so it is not the symmetric-agreement shape.

**This is one layer below where the ceremony had ever been exercised on either
platform.** `SpecPACECeremonyReplayTests`, and the twin's, drives `doPACE`
against a `PACEChannel` double: that is the right anchor for the ARITHMETIC and
the ORDER, because it can supply the published private scalars, and it reaches
nothing below `PACEChannel`. The two are complementary and neither replaces the
other. No value in `CeremonyTests` is a published one, and it is evidence about
the WIRING only — the constants gate and the corpus own the rest.

| Name | Kind | Notes |
|---|---|---|
| `SimulatedCard` | test class | Conforms to `CardTransport`. `exchanges`, `completedPACERuns`, `announcedCredentials`, `hexOf(_:)`. |
| `SimulatedCard.Observed` | test struct | `plain`, `wasProtected`. Kotlin spells the type `Observed` too. |
| `PACEChip` | test class | The chip's half of the ceremony. |
| `ChipSecureMessaging` | test class | ICAO 9303-11 §9.8 from the card's side. |
| `Fixtures.ceremonyCard` | test fixture | The twin's `Fixtures.CEREMONY_CARD`. |

**THE TEST-CLASS SUFFIX IS THE ONE NAME THAT DIFFERS, AND IT ALREADY DID.** Swift
suites in this package are plural (`TransportWrapperTests`,
`SpecPACECeremonyReplayTests`) and the Kotlin ones singular
(`TransportWrapperTest`), because each language's test runner convention is
older than this manifest. `CeremonyTests` against `CeremonyTest` follows that
existing pattern; every other name above is identical across the two.

**`EllipticCurveKeyPair` IS ANDROID-ONLY AND MUST NOT BE GROWN HERE.** The twin
needs a type to hold a BouncyCastle scalar and point together, because its
mapping returns `ECDomainParameters`, which has nowhere for a scalar to live —
that is what makes the private-key-in-the-mapped-parameters defect
unreproducible there. On iOS the same guarantee comes from the mapping returning
a keyless `EC_KEY` carrier, asserted directly by
`SpecPACECeremonyReplayTests.theMappedDomainParametersCarryNoPrivateKey`, and
`EVP_PKEY` already carries a scalar and a point together. A mirrored type would
be a wrapper around nothing.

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
   `trueSecretHex`. The baseline records what a derivation that strips leading
   zeros produces; the true value is the fixed-length left-zero-padded integer
   TR-03110 calls Z, which is what BouncyCastle already produces and what both
   platforms produce now. The pair is kept so the difference stays asserted
   rather than papered over — see `docs/ENGINEERING-DECISIONS.md` §2.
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

**iOS only:** `NFCCardTransport`, `OpenSSLUtils`, `OpenSSLError`, `OSSLParameter`,
`CardTransportCapabilities.contactlessDefault`.

**Android only, anticipated:** `CCIDCardTransport`, `NFCCardTransport` (its own
implementation of the shared protocol, over `IsoDep`), a BouncyCastle-backed
equivalent of `OpenSSLUtils`, and `CardProfileLoader.load(stream:)`.

USB CCID readers are Android-only. Per `war-council.yaml` that is modelled as a
capability the transport advertises — `CardTransportCapabilities.isRemovable`
and the length fields — and never as an assumption made by a layer above.

**There is no reader-session seam.** `CardReaderSession`,
`CardReaderSessionDelegate`, `CardReaderSessionFactory`, `DetectedCard`,
`ReaderSessionInvalidation`, `ConnectLifecycle`, `NFCReaderSessionFactory`,
`NFCCardConnection` and `OneShotContinuation` were REMOVED from this manifest
and from the library, and Android must not implement them. The host owns the
reader session on both platforms; see §2.1. The mirrored surface is
`CardTransport` + `CardConnection` + `EIDReader`, and only the transport's
construction is platform-specific.

`ASN1Item` and `SimpleASN1DumpParser` were REMOVED from this manifest and from
the library. They were a tree of nodes scraped out of the text that OpenSSL's
`ASN1_parse_dump` prints for human readers, and they parsed EF.CardAccess —
meaning an OpenSSL release that reformatted a line could have changed which
curve PACE negotiated. EF.CardAccess is now decoded as DER with `swift-asn1`,
and the two names never need to exist on Android. Android's counterpart should
decode with BouncyCastle's ASN.1 layer and must NOT grow an equivalent.

### The recorded platform differences, and this list is the count

1. `transceive(CommandAPDU) -> ResponseAPDU` rather than the byte-array
   signature the architecture document sketched (§1).
2. `CardProfileLoader.load(contentsOf:)` becomes `load(stream:)` (§4).
3. `PACEInfo` keeps `getX()` accessors rather than becoming properties (§5).
4. Typed throws has no Kotlin equivalent, so Android expresses the domain map in
   KDoc `@throws` (§3.1). The map itself, including which functions stay
   untyped and the fact that `EIDReader` throws three types, is identical.
5. `generateAuthenticationToken` takes `publicKey: EVP_PKEY` here and
   `publicPoint: ECPoint` there (§5), for the same reason as difference 3, and
   `EllipticCurveKeyPair` exists only on Android (§6.2).
6. `PACEHandler.hashChallenge` takes the challenge as a `String` here and as a
   `ByteArray` there (§5). The `digest:` argument, the octets hashed and the
   result are identical; only who performs the UTF-8 conversion differs.

One earlier entry has been retired rather than renumbered: `StatusMessageProvider`
being `@Sendable` with Kotlin carrying the requirement in documentation instead.
It belonged to `NFCCardConnection` and went with it (§2.1).

---

## Changing a name

Once `eidkit-android` exists, a change here is a change in two repositories and
in every application that consumes either. Before renaming anything:

1. Check whether the name appears in the wire format above. If it does, it is a
   **schema change**, and `schemaVersion` moves with it.
2. Change both repositories in the same review.
3. Update this document in the same commit as the code.
