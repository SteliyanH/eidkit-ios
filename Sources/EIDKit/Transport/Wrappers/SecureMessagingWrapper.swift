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
///      the lock.** The optional reference is read and written only inside
///      `lock`, at all four sites (`isEstablished`, `install`, `remove`,
///      `transceive`). No caller can observe a torn read of it, whatever they
///      do. This claim rests on nothing but the code below.
///   2. **Protocol safety of the SSC rests on the library's one-operation-at-a-
///      time rule**, enforced by `DirectCardConnection`, which refuses a second
///      concurrent `withTransport` with
///      `TransportError.sessionAlreadyInProgress`. At most one `transceive` is
///      ever in flight on a chain, so `protect` and `unprotect` are never
///      re-entered. That rule exists because a card is a single-session
///      device — it predates this annotation and would be required without it.
///
/// The boundary is worth naming exactly: claim 2 covers the library's own use.
/// A caller who obtains the transport inside a `withTransport` body and fires
/// two overlapping `transceive` calls from it breaks the SSC. Nothing in this
/// package does that, and no `Sendable` annotation, checked or not, would have
/// stopped it.
public final class SecureMessagingWrapper: CardTransportWrapper, @unchecked Sendable {
    public let base: CardTransport

    /// Guards the one mutable stored property. See the two claims above: this
    /// lock is the whole of claim 1.
    private let lock = NSLock()
    private var secureMessaging: SecureMessaging?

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
    public func install(_ secureMessaging: SecureMessaging) {
        lock.withLock { self.secureMessaging = secureMessaging }
    }

    /// Tears the channel down.
    public func remove() {
        lock.withLock { secureMessaging = nil }
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // Read once, then use. Identical to the `guard let` this replaced: the
        // wrapper has always decided protected-or-not from a single read, and a
        // command must be unprotected by the same channel that protected it.
        // Holding the lock across the `await` is not an option and would not be
        // an improvement — see claim 2 above for what actually keeps the SSC in
        // step.
        guard let secureMessaging = lock.withLock({ self.secureMessaging }) else {
            return try await base.transceive(command)
        }
        let protected = try secureMessaging.protect(apdu: command)
        let response = try await base.transceive(protected)
        return try secureMessaging.unprotect(rapdu: response)
    }
}
