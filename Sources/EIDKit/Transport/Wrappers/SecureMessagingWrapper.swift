//
//  SecureMessagingWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Applies secure messaging to every command once PACE has installed the keys.
///
/// In the source implementation both `EIDReader.send` and `TagReader.send`
/// carried `if let sm = secureMessaging { … }` — an optional check repeated on
/// every single call, and one that could be forgotten by any new call site. As
/// a wrapper it is structurally impossible to forget: the wrapper is in the
/// chain from the moment the session is built, inert until `install` is called
/// exactly once, and every command after that point is protected.
///
/// ## THE SECOND, AND LAST, `@unchecked Sendable` — AND WHY IT IS NOT AVOIDABLE
///
/// `CardTransport` refines `Sendable`, so this wrapper owes a conformance.
/// Every other conformer in this package discharges that obligation to the
/// COMPILER by moving its mutable state inside a lock's generic parameter —
/// `DirectCardConnection`, `RecordingWrapper`, `ReplayTransport`. That
/// technique needs the guarded state to be sendable itself, and the state here
/// is a `SecureMessaging`, which is not.
///
/// **`SecureMessaging` is deliberately NOT `Sendable`, and making it so would
/// be a worse lie than this annotation.** It is a stateful cipher: the send
/// sequence counter advances on every `protect` and every `unprotect`, and a
/// counter that falls out of step ends the session. Locking its fields
/// individually would buy memory safety and advertise a thread safety it would
/// still not have — two overlapping `protect` calls would emit commands
/// carrying SSC n+1 and n+2 in an order nobody chose, which is memory-safe and
/// protocol-dead. A type that is safe to SHARE but not safe to USE concurrently
/// should not claim `Sendable`. So it does not, and the assertion lands here,
/// on the one type that actually carries it across a domain boundary.
///
/// What makes THIS safe, split into the two claims that are usually conflated:
///
///   1. **Memory safety of this class's own storage is guaranteed outright, by
///      the lock.** The optional reference and the exchange flag are read and
///      written only inside `lock`, at every site (`isEstablished`, `install`,
///      `remove`, `transceive`). No caller can observe a torn read of either,
///      whatever they do. This claim rests on nothing but the code below.
///   2. **THE SECOND CLAIM RESTS ON THIS FILE NOW, AND IT USED TO REST ON
///      ANOTHER TYPE.** It said the send sequence counter was well defined
///      because `DirectCardConnection` refuses a second concurrent
///      `withTransport`, and it named the residual hole in its own last
///      paragraph: a caller who obtains the transport and fires two overlapping
///      `transceive` calls breaks the counter. That was not a residual hole. It
///      was the annotation being FALSE.
///
///      `protect` and `unprotect` mutate `SecureMessaging.ssc` — a `var` of a
///      Swift `Array`, with a copy-on-write buffer and a reference count — and
///      the lock above was released before either of them ran. Two overlapping
///      calls are therefore an unsynchronised read-modify-write of that buffer:
///      a DATA RACE, not merely a counter in an order nobody chose. And
///      `@unchecked Sendable` on a PUBLIC type is a promise made to every
///      caller, not to this package's own call graph. `init(base:)` and
///      `transceive` are both public, so a host can build one of these and hand
///      it to two tasks with no `DirectCardConnection` anywhere near it.
///
///      So the refusal lives HERE. The session is CLAIMED for the duration of
///      the exchange and a second concurrent `transceive` is refused with
///      `TransportError.sessionAlreadyInProgress` — the same refusal
///      `DirectCardConnection` already makes, with the same meaning, moved to
///      the type that needs it. Serialising into a queue was the alternative and
///      is worse: it would ACCEPT two commands in an order nobody chose, which
///      is the thing that breaks a card, with a lock around it.
///
/// ## AND THAT FIX WAS STILL UNSOUND, FOR THE SAME REASON ONE LAYER OVER
///
/// **THIS IS THE FOURTH TIME IN THIS PROJECT THAT A REPAIR HAS CARRIED THE
/// DEFECT IT REPAIRED.** The paragraph above moved the exclusion to "the type
/// that needs it" and then put the flag on the WRAPPER, while the mutable state
/// it protects — the send sequence counter — lived in a `SecureMessaging` the
/// wrapper did not own. `install` was public and took an externally supplied
/// reference, so ONE `SecureMessaging` could be installed into TWO wrappers.
/// Each wrapper then consulted its own `isExchanging`, each was satisfied, and
/// both went on to call `protect` on the same object: an unsynchronised
/// read-modify-write of `ssc`, which is a data race, which is exactly what the
/// annotation promises does not happen. The exclusion was per WRAPPER; the state
/// was per `SecureMessaging`; nothing made those the same thing.
///
/// ## THE CHOICE, AND WHY IT WENT THE WAY IT DID
///
/// There were two honest answers: put the exclusion where the state is, or make
/// the state unshareable. **The state is now unshareable, and this wrapper OWNS
/// IT OUTRIGHT.** `install` no longer accepts a `SecureMessaging`; it accepts the
/// session key material and CONSTRUCTS the one it will use, under the lock,
/// keeping the only reference in existence. Two wrappers given the same key
/// material now hold two separate objects with two separate counters — a
/// protocol mistake by whoever did it, and not a data race — and no caller can
/// obtain the instance to install it anywhere else, because no caller is ever
/// handed one.
///
/// PUTTING THE EXCLUSION INSIDE `SecureMessaging` WAS THE OTHER ANSWER AND IT
/// CANNOT WORK. The unit that must be exclusive is not `protect`, and not
/// `unprotect`: it is protect → send → unprotect, a span that contains an
/// `await` on a card. `SecureMessaging` never sees that span — it is handed two
/// separate calls with the transport in between — so a lock inside it would make
/// each half atomic and still allow two exchanges to interleave between the
/// halves. That is memory-safe and protocol-dead, which is the outcome this very
/// file already rejects two paragraphs above as a reason not to make
/// `SecureMessaging` `Sendable`. Rejecting it there and adopting it here would
/// have been the same error a third time.
///
/// `SecureMessaging` itself still does not claim shareability, and must not.
/// That decision is unchanged, and it is now backed by the fact that nothing
/// outside this class can get one that this class is using.
public final class SecureMessagingWrapper: CardTransportWrapper, @unchecked Sendable {
    public let base: CardTransport

    /// Guards both mutable stored properties. See the two claims above: this
    /// lock is the whole of claim 1, and the first half of claim 2.
    private let lock = NSLock()
    private var secureMessaging: SecureMessaging?

    /// Whether an exchange is in flight. NOT a convenience: it is the whole of
    /// what makes the `@unchecked Sendable` above true rather than hopeful.
    private var isExchanging = false

    public init(base: CardTransport) {
        self.base = base
    }

    /// Whether secure messaging is currently established.
    public var isEstablished: Bool { lock.withLock { secureMessaging != nil } }

    /// Installs session keys. Called once, by PACE, on success.
    ///
    /// Re-installing is legitimate: PACE may be run twice in one session, first
    /// with a card access number and then, over that channel, with a PIN. The
    /// second run replaces the first channel's keys.
    ///
    /// ## IT TAKES KEY MATERIAL AND NOT A `SecureMessaging`, AND THAT IS THE FIX
    ///
    /// It used to take one, publicly, which meant a caller could hold the
    /// reference and install the SAME object into a second wrapper. Each wrapper
    /// then applied its own exclusion flag, both were satisfied at once, and both
    /// mutated one send sequence counter — the data race the `@unchecked
    /// Sendable` above exists to deny, sitting inside the change that was made to
    /// make that annotation true.
    ///
    /// The instance is CONSTRUCTED HERE, under the lock, and never handed out. No
    /// second reference to it exists anywhere, so the exclusion this class
    /// enforces covers every access to the state it protects, which is what makes
    /// the assertion sound rather than nearly sound.
    public func install(algorithm: SecureMessagingAlgorithm,
                        ksenc: [UInt8],
                        ksmac: [UInt8],
                        ssc: [UInt8]) {
        lock.withLock {
            self.secureMessaging = SecureMessaging(algorithm: algorithm, ksenc: ksenc, ksmac: ksmac, ssc: ssc)
        }
    }

    /// Tears the channel down.
    public func remove() {
        lock.withLock { secureMessaging = nil }
    }

    /// - Throws: `TransportError.sessionAlreadyInProgress` when another
    ///   exchange is in flight on this wrapper. A card is a single-session
    ///   device and the counter is a single sequence; there is no correct second
    ///   answer to give a concurrent caller, so it is refused rather than
    ///   queued.
    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // CLAIM THE EXCHANGE AND READ THE SESSION AS ONE STEP. Holding the lock
        // across the `await` is not an option — it would block a thread on a
        // card — so exclusion is a FLAG taken under the lock and released under
        // it, which achieves what holding it would and costs nothing.
        //
        // The pass-through path is claimed too, deliberately. Before PACE there
        // is no counter to break, but there is still one card and one link, and
        // a rule that applies only sometimes is one a caller cannot reason
        // about.
        let claimed = try lock.withLock { () throws -> SecureMessaging? in
            guard !isExchanging else { throw TransportError.sessionAlreadyInProgress }
            isExchanging = true
            return secureMessaging
        }
        defer { lock.withLock { isExchanging = false } }

        guard let secureMessaging = claimed else {
            return try await base.transceive(command)
        }
        let protected = try secureMessaging.protect(apdu: command)
        let response = try await base.transceive(protected)
        return try secureMessaging.unprotect(rapdu: response)
    }
}
