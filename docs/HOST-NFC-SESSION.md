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

Compiled against this package's public API in Swift 6 language mode. It shows
the four things that are easy to get wrong: the single-tag check, the connect,
invalidation on failure, and the user-cancel path.

```swift
import CoreNFC
import EIDKit

/// Owns one reader session for one operation, then is discarded.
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
        guard NFCTagReaderSession.readingAvailable else {
            return report(.failure(TransportError.readingUnavailable))
        }
        queue.async {
            guard let session = NFCTagReaderSession(pollingOption: [.iso14443],
                                                    delegate: self,
                                                    queue: self.queue) else {
                return self.report(.failure(TransportError.readingUnavailable))
            }
            self.session = session
            session.alertMessage = "Hold your card to the top of the phone."
            session.begin()
        }
    }

    private func report(_ result: Result<SignedChallenge, Error>) {
        queue.async {
            guard !self.reported else { return }
            self.reported = true
            self.completion(result)
        }
    }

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
}

extension SignChallengeSession: NFCTagReaderSessionDelegate {
    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        self.session = nil
        work?.cancel()
        work = nil
        if let reader = error as? NFCReaderError,
           reader.code == .readerSessionInvalidationErrorUserCanceled {
            report(.failure(TransportError.cancelled))
        } else {
            report(.failure(error))
        }
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard tags.count == 1, case let .iso7816(tag) = tags[0] else {
            session.invalidate(errorMessage: "Present exactly one supported card.")
            return
        }
        session.connect(to: tags[0]) { error in
            if let error {
                session.invalidate(errorMessage: error.localizedDescription)
                return
            }
            nonisolated(unsafe) let transport = NFCCardTransport(tag: tag)
            self.work = Task { [profile = self.profile,
                                challenge = self.challenge,
                                pin = self.pin] in
                let reader = EIDReader(profile: profile,
                                       connection: DirectCardConnection(transport: transport))
                do {
                    let signed = try await reader.signChallenge(challenge: challenge,
                                                                pin: pin,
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

## What the four paths are, and why each is in the example

| Path | What the host must do |
|---|---|
| more than one tag, or a tag that is not ISO 7816 | `invalidate(errorMessage:)` without connecting. Asking for the transport before connecting is what makes "unsupported card" a refusal rather than a failed exchange. |
| `connect` reports an error | `invalidate(errorMessage:)`. The tag was found but the link did not come up. |
| the user dismisses the sheet | `didInvalidateWithError` with `readerSessionInvalidationErrorUserCanceled`. **Cancel the task.** Nothing else will; the awaiting operation is blocked on a tag that is gone. |
| the operation finishes | Report first, then invalidate. Invalidating fires `didInvalidateWithError`, so a host that reports from both places reports twice. |

That last row is a real defect, not a hypothetical: `invalidate()` on the
success path calls the delegate back with an error. The example funnels every
outcome through one `report(_:)` that fires at most once, on the queue, first
call wins. **Copy that funnel.** It is the same exactly-once property the
deleted code spent four review rounds failing to establish, and at this size it
is eight lines.

## The one unsafe transfer

```swift
nonisolated(unsafe) let transport = NFCCardTransport(tag: tag)
```

`NFCISO7816Tag` is not `Sendable`, and the tag has to move from the queue
CoreNFC called back on to the task that awaits the operation. The transfer is
safe because CoreNFC does not touch the tag again after the connect completes
and the task is its only remaining user — but the compiler cannot see that, and
this is the honest way to say so. It is the only one in the example; if you find
yourself adding a second, the state it guards probably wants to be on the queue
instead.

## Entitlements

`com.apple.developer.nfc.readersession.formats`, and the
`NFCReaderUsageDescription` key. If your profile selects by AID, that AID must
also appear in
`com.apple.developer.nfc.readersession.iso7816.select-identifiers` — CoreNFC
bakes that list into the binary at build time, so a profile that names an AID
the entitlement does not list will fail against a card and pass every test.

## Testing your host

`EIDReader` takes a `CardConnection`. Give it a `DirectCardConnection` over your
own stub `CardTransport` and the entire library runs with no CoreNFC in the
picture — which is how EIDKit's own 229 tests run. The part you cannot test is
now only the part the platform makes untestable, and it is in your application,
where it is roughly forty lines long and does not decide anything.
