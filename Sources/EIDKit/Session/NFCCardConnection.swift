//
//  NFCCardConnection.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

#if canImport(CoreNFC) && !os(macOS)
import Foundation
import CoreNFC
import OSLog

/// A contactless connection, over CoreNFC.
///
/// Owns the system reader sheet: it presents it, waits for exactly one card,
/// hands a transport to the body, and invalidates afterwards with a success or
/// failure message.
///
/// Note what this class does NOT do, and the source implementation did: it does
/// not orchestrate the card protocol. The source's reader delegate ran PACE,
/// read certificates, decided about PIN activation and reached into the host
/// application's user session, all from inside `didDetect`. Here the delegate's
/// entire job is to produce a transport.
///
/// ## Concurrency
///
/// This class is NOT actor-isolated, and that is a decision rather than an
/// omission. `CardConnection.withTransport` takes a non-`Sendable` body and
/// returns a generic `T`; isolating the conformance to an actor would make
/// every caller of the PUBLIC protocol cross an isolation boundary with values
/// that cannot cross it, and `CardConnection` is a naming contract shared with
/// `eidkit-android`. So the class stays unisolated and synchronises itself.
///
/// `lock` guards `session` and `pendingConnect`. Both are genuinely shared:
/// CoreNFC calls the delegate methods on its own queue while `withTransport`
/// and `report` run on whatever executor the caller happens to be on, so these
/// fields were racing before Swift 6 was asked about them.
///
/// Two rules make the locking auditable:
///
/// 1. The lock is NEVER held across a call that leaves this class — not to
///    `messageProvider`, which is the host's closure and may do anything, not
///    to CoreNFC, and not to `resume`, which schedules another task.
/// 2. When both locks are taken, the order is always this class's `lock` first
///    and the `OneShotContinuation`'s second. Nothing inside
///    `OneShotContinuation` calls back into this class, so that order cannot
///    invert and cannot deadlock.
///
/// `@unchecked Sendable` is claimed rather than derived, and the audit is
/// short enough to state in full: the type has three stored properties.
/// `messageProvider` is a `let` holding a `@Sendable` closure; `session` and
/// `pendingConnect` are only ever touched inside the six small `lock`-holding
/// methods below. There is nothing else.
public final class NFCCardConnection: NSObject, CardConnection, @unchecked Sendable {

    /// Supplies the text shown on the system sheet for each state. Returning
    /// nil leaves the current message in place.
    ///
    /// `@Sendable` because this closure is called from at least two threads and
    /// always was: `report(_:)` runs on whatever executor the card session is
    /// on, while the reader-sheet messages are produced inside CoreNFC delegate
    /// callbacks, on CoreNFC's own queue. The previous signature let a host
    /// close over its own mutable state here and be raced without ever being
    /// told. The annotation does not change what the closure is asked to do; it
    /// changes who is told about the concurrency it was already exposed to.
    public typealias StatusMessageProvider = @Sendable (CardSessionStatus) -> String?

    private let messageProvider: StatusMessageProvider

    private let lock = NSLock()
    /// The live reader session, or nil when there is none. Cleared BEFORE
    /// CoreNFC is told to invalidate — see `discardSession(_:)`.
    private var session: NFCTagReaderSession?
    /// The connect awaiting a tag. Replaced per connect, because
    /// `withTransport` may legitimately be called again after a previous one
    /// finished.
    private var pendingConnect: OneShotContinuation<NFCISO7816Tag>?

    public init(messageProvider: @escaping StatusMessageProvider) {
        self.messageProvider = messageProvider
        super.init()
    }

    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        guard NFCTagReaderSession.readingAvailable else {
            throw TransportError.readingUnavailable
        }
        let tag = try await connect()
        let transport = NFCCardTransport(tag: tag)
        do {
            let result = try await body(transport)
            invalidate(success: true, error: nil)
            return result
        } catch {
            invalidate(success: false, error: error as? CardError)
            throw error
        }
    }

    public func report(_ status: CardSessionStatus) {
        guard let message = messageProvider(status) else { return }
        currentSession()?.alertMessage = message
    }

    // MARK: - Private

    /// Presents the reader sheet and waits for one ISO 7816 tag.
    ///
    /// Every path out of this method resumes the continuation exactly once:
    /// the four in `didDetect`, the one in `didInvalidateWithError`, and the
    /// two below. `OneShotContinuation` is what makes "exactly once" true when
    /// several of them fire together — presenting two cards, for instance,
    /// invalidates the session AND reports the failure, so both delegate
    /// methods run for one connect.
    private func connect() async throws -> NFCISO7816Tag {
        let pending = OneShotContinuation<NFCISO7816Tag>()
        guard beginConnect(pending) else {
            throw TransportError.sessionAlreadyInProgress
        }

        return try await withCheckedThrowingContinuation { continuation in
            guard pending.install(continuation) else {
                // Unreachable by construction — `pending` was created above and
                // nothing else can reach it yet. Handled rather than asserted
                // because the cost of being wrong is a task that hangs forever.
                continuation.resume(throwing: TransportError.sessionAlreadyInProgress)
                return
            }
            guard let session = NFCTagReaderSession(pollingOption: [.iso14443],
                                                    delegate: self,
                                                    queue: nil) else {
                // CoreNFC refused to create the session, so no delegate callback
                // will ever arrive. This is the only chance to resume. The
                // previous implementation returned here and left the awaiting
                // task parked on a continuation nothing would ever complete.
                pending.claim()?.resume(throwing: TransportError.readingUnavailable)
                return
            }
            adopt(session)
            if let message = messageProvider(.waitingForCard) {
                session.alertMessage = message
            }
            session.begin()
        }
    }

    /// Installs `pending` as the connect in flight.
    ///
    /// Synchronous and separate from `connect()` on purpose: `NSLock` is
    /// unavailable from an async context, because a lock held across a
    /// suspension point blocks the executor thread. Keeping every critical
    /// section in a non-async method is how that rule is enforced here rather
    /// than merely respected.
    ///
    /// - Returns: false when a connect is already in flight, in which case
    ///   nothing was changed.
    private func beginConnect(_ pending: OneShotContinuation<NFCISO7816Tag>) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard pendingConnect?.isPending != true else { return false }
        pendingConnect = pending
        return true
    }

    private func adopt(_ session: NFCTagReaderSession) {
        lock.lock()
        defer { lock.unlock() }
        self.session = session
    }

    private func invalidate(success: Bool, error: CardError?) {
        lock.lock()
        let session = self.session
        self.session = nil
        lock.unlock()
        // Nil means the session has already gone — CoreNFC invalidated it under
        // us, or this is the second invalidate of a failing teardown. Either
        // way there is nothing left to tell.
        guard let session else { return }
        if success {
            if let message = messageProvider(.success) {
                session.alertMessage = message
            }
            session.invalidate()
        } else if let message = messageProvider(.failed(error ?? .transport(.communicationFailed))) {
            session.invalidate(errorMessage: message)
        } else {
            session.invalidate()
        }
    }

    private func currentSession() -> NFCTagReaderSession? {
        lock.lock()
        defer { lock.unlock() }
        return session
    }

    /// The pending connect, if `session` is still the session it belongs to.
    ///
    /// The identity check is the cross-session guard. A callback from a session
    /// this connection has already torn down must not complete a connect that
    /// has since started; the single continuation slot the previous
    /// implementation used could not tell those two apart.
    private func pendingConnect(from session: NFCTagReaderSession) -> OneShotContinuation<NFCISO7816Tag>? {
        lock.lock()
        defer { lock.unlock() }
        guard self.session === session else { return nil }
        return pendingConnect
    }

    /// Forgets `session` if it is the current one.
    ///
    /// - Returns: false when it is not — meaning the callback belongs to a
    ///   session this connection tore down on purpose. `invalidate` clears
    ///   `self.session` BEFORE asking CoreNFC to invalidate, precisely so that
    ///   the callback CoreNFC then makes is recognisable as ours and is not
    ///   reported to the caller as a user cancellation. That ordering replaces
    ///   the `isTearingDown` flag the previous implementation kept, which was a
    ///   third piece of racing mutable state saying the same thing less
    ///   reliably.
    private func discardSession(_ session: NFCTagReaderSession) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard self.session === session else { return false }
        self.session = nil
        return true
    }

    private func claimPendingConnect() -> CheckedContinuation<NFCISO7816Tag, Error>? {
        lock.lock()
        let pending = pendingConnect
        lock.unlock()
        return pending?.claim()
    }
}

extension NFCCardConnection: NFCTagReaderSessionDelegate {

    public func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        Logger.transport.debug("NFC reader session active")
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        guard discardSession(session) else { return }
        let transportError: TransportError
        if let readerError = error as? NFCReaderError,
           readerError.code == .readerSessionInvalidationErrorUserCanceled {
            transportError = .cancelled
        } else {
            Logger.transport.error("NFC session invalidated: \(error.localizedDescription)")
            transportError = .communicationFailed
        }
        // No-op when the connect already completed and the body was running.
        claimPendingConnect()?.resume(throwing: CardError.transport(transportError))
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let pending = pendingConnect(from: session) else { return }
        guard tags.count == 1 else {
            invalidate(success: false, error: .transport(.moreThanOneCardFound))
            pending.claim()?.resume(throwing: CardError.transport(.moreThanOneCardFound))
            return
        }
        guard let tag = tags.first, case let .iso7816(iso7816Tag) = tag else {
            invalidate(success: false, error: .transport(.unsupportedCard))
            pending.claim()?.resume(throwing: CardError.transport(.unsupportedCard))
            return
        }
        // THE ONE UNCHECKABLE TRANSFER IN THIS LIBRARY, and it is unavoidable:
        // CoreNFC declares no Sendable conformances, so `any NFCISO7816Tag`
        // cannot be proven safe to move from the delegate's queue into the task
        // awaiting `connect()`. The compiler is right that it cannot know. The
        // assertion it is being asked to take on trust is this:
        //
        //   * the tag is HANDED OVER, not shared. Nothing in this class stores
        //     it, and `didDetect` returns immediately after handing it over —
        //     grep the file: `handedOver` appears twice, here and at the resume.
        //   * CoreNFC itself retains it (`NFCTagReaderSession.connectedTag`) and
        //     its tag methods are completion-handler and async based, i.e.
        //     already expected to be called from an arbitrary thread.
        //     `NFCCardTransport` calls exactly one of them, `sendCommand(apdu:)`,
        //     and calls it one at a time.
        //
        // Narrowed to a single local rather than made a property of the type: a
        // `@unchecked Sendable` wrapper around the tag would carry this
        // assertion further than it is true.
        nonisolated(unsafe) let handedOver = iso7816Tag
        // The completion-handler form of `connect`, not the `async` one, and
        // deliberately. Wrapping the async form in a `Task` would send the
        // session and the tag into a closure running on a different executor —
        // two unprovable transfers instead of the one above. The callback form
        // stays on the queue CoreNFC already called us on, which is also where
        // the delegate contract says this work belongs.
        session.connect(to: tag) { [weak self] error in
            guard let self else { return }
            if let error {
                Logger.transport.error("Failed to connect to tag: \(error.localizedDescription)")
                self.invalidate(success: false, error: .transport(.connectionLost))
                pending.claim()?.resume(throwing: CardError.transport(.connectionLost))
            } else {
                self.report(.connected)
                pending.claim()?.resume(returning: handedOver)
            }
        }
    }
}
#endif
