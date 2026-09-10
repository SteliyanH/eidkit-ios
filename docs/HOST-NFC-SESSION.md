# Hosting the reader session

**EIDKit does not own an `NFCTagReaderSession`.** Your application creates it,
receives its delegate callbacks, decides what to do when it fails, and ends it.
EIDKit's contactless surface is one class, `NFCCardTransport`, which sends APDUs
over a tag you already hold.

## Why

The library used to own the session, behind a protocol seam that existed so the
delegate paths could be faked in a test. `NFCTagReaderSession` cannot be
constructed on a simulator, so that seam was the only way to execute any of
them — and it was the only component in the library no test could run against
the real thing. Four consecutive independent reviews each found a blocking
defect in it, and each round's fix produced the next round's defect: a
continuation resumed twice, then a session torn down by a stale callback, then a
session adopted by a resumed caller that no longer existed, then a
representable path that resumed nobody at all.

Those two facts are one fact. A component the platform makes untestable does not
belong in a library whose whole claim is that it is verified. The host already
owns an `Activity`, a lifecycle and a cancel button; it is the right place for
a system sheet. This is also what the Android design always did — the
application owned the NFC/CCID lifecycle and the library was handed something
that could `transceive`.

## The two lines that matter

```swift
let transport = NFCCardTransport(tag: iso7816Tag)
let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: transport))
```

`DirectCardConnection` is a `CardConnection` over a transport that is already
open. It was always the shape a host needed; it is now the only one the library
ships.

## A complete host

Compiled against this package's public API in Swift 6 language mode, with no
warnings. It shows the five things that are easy to get wrong, and the first of
them is not on anybody's list until it has cost them an afternoon:

1. **who keeps the session object alive** — CoreNFC does not;
2. the single-tag check;
3. the connect;
4. **recording the typed reason before invalidating**, not inferring it after;
5. the user-cancel path, and cancelling the awaiting task.

```swift
import CoreNFC
import EIDKit

/// Owns one reader session for one operation, then is discarded.
///
/// **CoreNFC holds its delegate WEAKLY, and holds nothing else of yours.**
/// After `SignChallengeSession(profile:…).begin()` returns, nothing in CoreNFC
/// or in this class keeps the object alive, so it deallocates, the delegate
/// becomes nil and the callbacks land nowhere: the sheet appears and reports
/// nothing, forever. It therefore holds ITSELF from `begin()` until the
/// session's final callback and lets go there — the two places, and the only
/// two, where the hold is written. Storing it in a property of your view
/// controller as well is fine and unnecessary; forgetting to is no longer a
/// bug.
///
/// Every mutable property is touched only on `queue` — both the queue CoreNFC
/// delivers every callback on and the queue `begin()` hops to. That
/// single-queue discipline is what `@unchecked Sendable` asserts here.
final class SignChallengeSession: NSObject, @unchecked Sendable {
    private let profile: CardProfile
    private let challenge: String
    private let pin: String
    private let completion: (Result<SignedChallenge, Error>) -> Void

    private let queue = DispatchQueue(label: "eid.reader")
    private var session: NFCTagReaderSession?
    private var work: Task<Void, Never>?
    private var reported = false
    /// The strong self-reference described above. Taken in `begin()`, dropped
    /// in `releaseSelfHold()`, written nowhere else.
    private var selfHold: SignChallengeSession?
    /// The typed reason for an invalidation THIS class asked for, recorded
    /// before asking. See `fail(_:message:)`.
    private var pendingFailure: Error?

    init(profile: CardProfile,
         challenge: String,
         pin: String,
         completion: @escaping (Result<SignedChallenge, Error>) -> Void) {
        self.profile = profile
        self.challenge = challenge
        self.pin = pin
        self.completion = completion
    }

    func begin() {
        queue.async {
            // Held until the last callback. Without this line a caller that
            // writes `SignChallengeSession(…).begin()` gets no callbacks.
            self.selfHold = self
            guard NFCTagReaderSession.readingAvailable else {
                self.report(.failure(TransportError.readingUnavailable))
                return self.releaseSelfHold()
            }
            guard let session = NFCTagReaderSession(pollingOption: [.iso14443],
                                                    delegate: self,
                                                    queue: self.queue) else {
                self.report(.failure(TransportError.readingUnavailable))
                return self.releaseSelfHold()
            }
            self.session = session
            session.alertMessage = "Hold your card to the top of the phone."
            session.begin()
        }
    }

    /// Reports the outcome AT MOST ONCE. First call wins.
    private func report(_ result: Result<SignedChallenge, Error>) {
        queue.async {
            guard !self.reported else { return }
            self.reported = true
            self.completion(result)
        }
    }

    /// The session can produce no further callback: let go of the self-hold.
    ///
    /// Ordering is safe because everything here runs on `queue` in FIFO order,
    /// so the `report` enqueued before this has already run.
    private func releaseSelfHold() {
        queue.async { self.selfHold = nil }
    }

    /// Refuses the card with a TYPED reason, recorded BEFORE the sheet is
    /// invalidated.
    ///
    /// `didInvalidateWithError` cannot recover the reason afterwards.
    /// Programmatic invalidation can arrive there carrying the same
    /// `NFCReaderError` code as the user pressing Cancel, so a host that infers
    /// the reason from that error reports its own validation failure to its
    /// caller as a user cancellation. Record, then invalidate.
    private func fail(_ reason: Error, message: String) {
        queue.async {
            if self.pendingFailure == nil { self.pendingFailure = reason }
            self.session?.invalidate(errorMessage: message)
        }
    }

    /// Ends the sheet AFTER the outcome has already been reported.
    private func end(_ failureMessage: String?) {
        queue.async {
            guard let session = self.session else { return }
            if let failureMessage {
                session.invalidate(errorMessage: failureMessage)
            } else {
                session.alertMessage = "Done."
                session.invalidate()
            }
        }
    }

    /// The reasons that are NOT ours: only what CoreNFC alone can tell us.
    private static func reason(forInvalidation error: Error) -> Error {
        guard let readerError = error as? NFCReaderError else { return error }
        switch readerError.code {
        case .readerSessionInvalidationErrorUserCanceled:
            return TransportError.cancelled
        case .readerTransceiveErrorTagConnectionLost:
            return TransportError.connectionLost
        default:
            // Unchanged. Inventing a typed case for an error we did not cause
            // would be guessing, and guessing is what this taxonomy replaces.
            return error
        }
    }
}

extension SignChallengeSession: NFCTagReaderSessionDelegate {
    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        self.session = nil
        work?.cancel()
        work = nil
        // A reason we recorded WINS over anything read out of `error`.
        report(.failure(pendingFailure ?? Self.reason(forInvalidation: error)))
        releaseSelfHold()
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard tags.count == 1 else {
            // Zero and two are deliberately the same case.
            return fail(TransportError.moreThanOneCardFound,
                        message: "Present exactly one card.")
        }
        guard case let .iso7816(tag) = tags[0] else {
            return fail(TransportError.unsupportedCard,
                        message: "This card is not supported.")
        }
        // Built here, before the connect, so the raw tag never crosses into
        // the `@Sendable` connect handler — `NFCCardTransport` does, and it is
        // `Sendable`. Nothing is sent to the card by this line.
        let transport = NFCCardTransport(tag: tag)
        session.connect(to: tags[0]) { error in
            if error != nil {
                return self.fail(TransportError.connectionLost,
                                 message: "Could not connect to the card.")
            }
            self.work = Task {
                let reader = EIDReader(profile: self.profile,
                                       connection: DirectCardConnection(transport: transport))
                do {
                    // `digest:` is omitted, so this takes SigningDigest.default,
                    // which is SHA-256. The signature is over that digest of the
                    // challenge's UTF-8 octets — nothing prepended, no
                    // DigestInfo. Pass it explicitly if your verifier expects
                    // SHA-384 or SHA-512. SHA-1 cannot be named at all.
                    let signed = try await reader.signChallenge(challenge: self.challenge,
                                                                pin: self.pin,
                                                                keyType: .rsa)
                    self.report(.success(signed))
                    self.end(nil)
                } catch CardError.wrongPin(let attemptsLeft) {
                    self.report(.failure(CardError.wrongPin(attemptsLeft: attemptsLeft)))
                    self.end("Wrong PIN. \(attemptsLeft) attempts remaining.")
                } catch {
                    self.report(.failure(error))
                    self.end("Could not read the card.")
                }
            }
        }
    }
}
```

## Who owns this object — read this before you copy it

**`NFCTagReaderSession` holds its delegate weakly**, and it holds nothing else
of yours. So this, which is the line everybody writes first, is broken:

```swift
SignChallengeSession(profile: profile, challenge: c, pin: pin) { result in
    // never called
}.begin()
```

The session object is deallocated as soon as `begin()` returns. The delegate
reference goes nil, the sheet comes up, the user taps their card, and no
callback reaches anything. There is no error and no warning: the operation just
never finishes. The library cannot help you here — it never sees your delegate.

The example takes the hold itself:

```swift
private var selfHold: SignChallengeSession?   // written in exactly two places
```

`begin()` sets it; `releaseSelfHold()` clears it, and the only call to that on
the live path is at the end of `didInvalidateWithError`, which CoreNFC
guarantees as the last callback of a session's life — after user cancel, after
timeout, after an error, and after your own `invalidate()`. The two bail-outs in
`begin()` release it too, because there no session was ever created and no
callback will ever arrive. So the object lives exactly as long as the session
and is then released; it does not leak, and it cannot be lost.

Keeping your own strong reference as well is fine and unnecessary. Not keeping
one is no longer a bug. **If you rewrite this class, keep that property**; it is
the one part of the example whose absence produces no symptom you can debug.

## What the paths are, and why each is in the example

| Path | What the host must do |
|---|---|
| the object itself | keep it alive for the session's lifetime. CoreNFC will not. |
| more than one tag | record `TransportError.moreThanOneCardFound`, then `invalidate(errorMessage:)` WITHOUT connecting. Zero and two are deliberately the same case. |
| a tag that is not ISO 7816 | record `TransportError.unsupportedCard`, then invalidate. Refusing before connecting is what makes "unsupported card" a refusal rather than a failed exchange. **If this fires on a card you believe is good, check the `select-identifiers` entitlement before you check anything else** — a missing AID arrives here, wearing this error. See "Entitlements". |
| `connect` reports an error | record `TransportError.connectionLost`, then invalidate. The tag was found but the link did not come up. |
| the user dismisses the sheet | `didInvalidateWithError` with `readerSessionInvalidationErrorUserCanceled`, reported as `TransportError.cancelled`. **Cancel the task.** Nothing else will; the awaiting operation is blocked on a tag that is gone. |
| the operation finishes | Report first, then invalidate. Invalidating fires `didInvalidateWithError`, so a host that reports from both places reports twice. |

That last row is a real defect, not a hypothetical: `invalidate()` on the
success path calls the delegate back with an error. The example funnels every
outcome through one `report(_:)` that fires at most once, on the queue, first
call wins. **Copy that funnel.** It is the same exactly-once property the
deleted code spent four review rounds failing to establish, and at this size it
is eight lines.

## Report the reason you know, not the one you can infer

Three of those rows are the host's own refusals: two cards, a card that does not
speak ISO 7816, a connect that failed. All three end the same way — the host
calls `invalidate(errorMessage:)` — and all three then arrive back in
`didInvalidateWithError` as an `NFCReaderError`.

**You cannot recover the reason from that error.** A programmatic invalidation
can carry the same code as the user pressing Cancel, so a host that reads the
reason out of `error` reports its own validation failure to its caller as a user
cancellation. The caller then shows "you cancelled" to a user who did not, and
the typed error vocabulary that exists for exactly these three conditions —
`moreThanOneCardFound`, `unsupportedCard`, `connectionLost`, listed in
`docs/API-NAMES.md` §2.1 — never appears anywhere.

So the example records first and invalidates second:

```swift
private func fail(_ reason: Error, message: String) {
    queue.async {
        if self.pendingFailure == nil { self.pendingFailure = reason }
        self.session?.invalidate(errorMessage: message)
    }
}
```

and `didInvalidateWithError` prefers what was recorded:

```swift
report(.failure(pendingFailure ?? Self.reason(forInvalidation: error)))
```

`reason(forInvalidation:)` translates only what CoreNFC alone can tell you —
user cancellation, and a tag that left the field — and passes anything else
through UNCHANGED. Inventing a typed case for an error you did not cause is
guessing, and guessing is what the taxonomy replaces.

## Progress on your own UI — and the two ways to get it

`CardSessionStatus` has exactly two cases: `.establishingSecureChannel` and
`.running(operation:)`. `EIDReader` hands them to `CardConnection.report(_:)` as
the operation proceeds. There is no `waitingForCard`, no `connected`, no
`writingCard`, no `success` and no `failed` — you own the sheet, so you already
know when you are waiting for a card and when one connected, and the outcome of
an operation is the value it returns or the error it throws.

How you receive them depends on which of two things you want, and the choice is
not obvious from the type:

### 1. The snapshot, if you only want them afterwards

`DirectCardConnection.report(_:)` does exactly one thing: it appends to an
array. Nothing is emitted, nothing is called back, nothing is observable. You
read the whole list afterwards:

```swift
let connection = DirectCardConnection(transport: transport)
let reader = EIDReader(profile: profile, connection: connection)
let signed = try await reader.signChallenge(challenge: c, pin: pin, keyType: .rsa)
print(connection.statuses)   // [.establishingSecureChannel, .running(operation: "signChallenge")]
```

`statuses` is a **snapshot**, oldest first, copied out under the connection's
lock — so reading it from the main actor while the operation runs on another
task is safe, and what you get back never mutates underneath you. **That is also
its limit: it is a copy, so it will not tell you when the next one arrives.**
Polling it for live progress is the wrong tool; the next section is the right
one.

### 2. Delegation, if you want progress LIVE

For a progress indicator that updates as the operation proceeds, implement
`CardConnection` yourself, forward `withTransport` to a `DirectCardConnection`
you own, and do whatever you like in `report(_:)`:

```swift
/// Reports progress live and delegates everything else.
///
/// `Sendable` and checked: the only stored properties are an immutable
/// `DirectCardConnection` and an immutable `@Sendable` closure.
final class ReportingConnection: CardConnection {
    private let base: DirectCardConnection
    private let onStatus: @Sendable (CardSessionStatus) -> Void

    init(transport: CardTransport, onStatus: @escaping @Sendable (CardSessionStatus) -> Void) {
        self.base = DirectCardConnection(transport: transport)
        self.onStatus = onStatus
    }

    /// The base's snapshot still works; adding live progress does not give it up.
    var statuses: [CardSessionStatus] { base.statuses }

    // FORWARDED, NOT REIMPLEMENTED. See the warning below.
    func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        try await base.withTransport(body)
    }

    func report(_ status: CardSessionStatus) {
        base.report(status)   // keep the snapshot working too
        onStatus(status)      // and report it live
    }
}
```

This class is compiled and exercised by this package's own suite
(`Tests/EIDKitTests/CardConnectionTests.swift`), so it cannot rot against the
API it is written to, and the refusal below is asserted rather than promised.

Used from a view model, the hop to the main actor is yours to make — `report`
arrives on whichever task runs the operation:

```swift
let connection = ReportingConnection(transport: transport) { status in
    Task { @MainActor in viewModel.status = status }
}
```

### The one thing delegation must not lose

**Forward `withTransport` to the base. Do not reimplement it.**

`DirectCardConnection.withTransport` refuses a second concurrent call with
`TransportError.sessionAlreadyInProgress`, and that refusal is not bookkeeping —
**it is what lets `CardTransport.transceive` decline to be reentrant.** A wrapper
that "delegates" by calling `body(transport)` directly, holding its own
transport and never touching the base, looks identical in every test that runs
one operation at a time and has silently deleted the refusal. Two taps then
interleave on one card: the secure-messaging send-sequence counter advances in
an order nobody chose and PIN attempts burn, and it presents as a card fault
rather than as your bug.

The version above cannot make that mistake, because it does not own a transport
at all — the base does, and the only route to it is through the base's own
`withTransport`. **If you write this class differently, keep that property.**
Anything you add belongs in `report(_:)`, which carries no exclusion and owes
none.

A second obligation comes with it: `report(_:)` runs on the operation's task, so
whatever you do in it must be safe there. Hop to the main actor before touching
a view, and keep the closure `@Sendable` — if you find yourself wanting
`@unchecked` on this class, the state you are guarding wants to be behind a lock
or on an actor instead.

## One operation at a time

`DirectCardConnection` carries one operation at a time and refuses a second
concurrent `withTransport` with `TransportError.sessionAlreadyInProgress`. A
card is a single-session device: two operations interleaved on one tag corrupt
the secure-messaging send-sequence counter and can burn PIN attempts, and the
failure looks like a card fault rather than like your bug. One session object,
one connection, one operation — and if you need a second, start a second
session.

## The transfer you do not have to assert

**`NFCCardTransport`, `CardTransport`, `CardConnection` and `EIDReader` are all
`Sendable`.** You can build them on the delegate queue and use them from a
`Task` — which is the only shape this document describes — and the compiler will
let you. **You do not need `nonisolated(unsafe)` anywhere in your source.** A
library that made its hosts write that would be asking each of them to assert
something it should have guaranteed once, and on some toolchains the marker is
not even sufficient: `Task.init` takes a `sending` closure and region analysis
rejects the capture regardless.

The underlying fact behind all of that has not changed and cannot:
`NFCISO7816Tag` is not `Sendable`, because CoreNFC declares no `Sendable`
conformances on any type. The assertion still exists — it is written once,
inside EIDKit, on `NFCCardTransport`, next to the three claims that make it
sound (the class adds no mutable state; the tag has one user from the moment it
is wrapped; at most one exchange is in flight, which that class enforces itself
rather than relying on a collaborator you are free not to use). Read it there if
you want to check it. It is a better place for it than your source file, because
the people who can verify those claims are the ones who maintain them.

Two things you still owe, which no annotation can give you:

- **Do not keep your own reference to the tag** and use it alongside an EIDKit
  operation. One tag, one user. That is CoreNFC's model as well as ours.
- **One operation at a time per connection**, which is the next section.

The `@unchecked Sendable` on `SignChallengeSession` above is a different claim
and is still yours: it says every mutable property of YOUR class is touched only
on `queue`. Keep that discipline; if you find yourself wanting a second such
marker, the state it would guard probably wants to be on the queue instead.

## Entitlements

`com.apple.developer.nfc.readersession.formats`, and the
`NFCReaderUsageDescription` key. If your profile selects by AID, that AID must
also appear in
`com.apple.developer.nfc.readersession.iso7816.select-identifiers` — CoreNFC
bakes that list into the binary at build time, so a profile that names an AID
the entitlement does not list will fail against a card and pass every test.

### What you will actually SEE, which is the part that costs the afternoon

**`TransportError.unsupportedCard`, raised by your own tag-match guard, on a
card that is perfectly fine.**

CoreNFC decides whether to hand you an ISO 7816 tag by consulting that
entitlement list. It is not advisory and it is not a filter you can widen at
run time: if none of the identifiers in the built binary matches the card, the
tag is still detected and still delivered to `didDetect` — just not as
`.iso7816`. So this line, from the example above, is the line that fires:

```swift
guard case let .iso7816(tag) = tags[0] else {
    return fail(TransportError.unsupportedCard,
                message: "This card is not supported.")
}
```

**That is the same error, from the same line, that a genuinely foreign card
produces. There is nothing in it to tell the two apart**, and nothing further
along to help you, because the failure happens BEFORE the connect: no APDU is
sent, no profile step runs, no library code above the transport is reached. A
host debugging this will suspect the card, then the profile, then this library
— in that order, and all three of them are innocent.

### The check, and it is offline

Do not debug this against a card. Read the entitlement out of the BUILT
application — the source `.entitlements` file is not proof, because the value
that matters is the one that survived signing:

```
codesign -d --entitlements :- /path/to/YourApp.app
```

and compare the identifiers in
`com.apple.developer.nfc.readersession.iso7816.select-identifiers` against every
AID your profile's select steps name. Every one must be present, exactly.

Two things that make this specific rather than general advice:

- **It is a build-time list, so a run-time test cannot fail on it and neither
  can this library's suite.** Every test in this package drives
  `DirectCardConnection` over a stub transport with no CoreNFC in the picture,
  which is what makes them fast and portable and is also precisely why they are
  blind to this. A green suite says nothing about your plist.
- **The two causes are distinguishable by a fact you already have.** An AID
  missing from the entitlement fails for that profile and no other, on every
  card, on every device, deterministically. A genuinely foreign card fails for
  every profile. If a second profile whose AIDs *are* listed reaches the card on
  the same build, the card is not the problem.

Changing the list requires a rebuild, and a provisioning profile that grants the
entitlement. There is no way to add an identifier from the running application.

## Where the library's own arguments live

Two decisions this document depends on are argued in the source rather than
here, because the people who maintain the claims are the ones who can check
them. If you go looking for either and do not find it, look there:

- **Why `EIDReader` has no `recordTranscripts:` flag and no transcript
  accessor**, and why re-adding one is not the fix it looks like:
  `Sources/EIDKit/Operations/EIDReader.swift`, on `init(profile:connection:)`.
  The short version is that the recorder sits ABOVE secure messaging, so the
  flag captured the PIN and the new PIN in the clear while exposing no accessor
  to read them — it could only cost. A host that genuinely wants a transcript
  builds `CardSession(profile:transport:recording:)` itself and holds the
  chain, which is where the recorder is reachable.
- **Why `NFCCardTransport` carries an `@unchecked Sendable`** and what its three
  claims are: `Sources/EIDKit/Transport/NFCCardTransport.swift`. The transfer
  section above says why that assertion is written once there rather than once
  per host.

## Testing your host

`EIDReader` takes a `CardConnection`. Give it a `DirectCardConnection` over your
own stub `CardTransport` and the entire library runs with no CoreNFC in the
picture — which is how EIDKit's own suite runs, every test of it. The part you
cannot test is now only the part the platform makes untestable, and it is in
your application, where it is roughly forty lines long and does not decide
anything.
