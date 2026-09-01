//
//  NFCCardConnection.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// A contactless connection, over a reader session.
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
/// ## The seam
///
/// This class no longer talks to CoreNFC. It talks to `CardReaderSession`, and
/// `NFCReaderSessionFactory` supplies the CoreNFC implementation of that
/// protocol in an application. THAT IS WHY THIS FILE IS NOW TESTED:
/// `NFCTagReaderSession` cannot be constructed on a simulator, so for as long as
/// the delegate methods were CoreNFC's, not one of the seven paths through them
/// had ever been executed — the exactly-once guarantee was proven on
/// `OneShotContinuation` in isolation while the wiring into it was checked by
/// reading. `NFCCardConnectionSeamTests` executes every path.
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
/// `lock` guards `session` and `pendingConnect`. Both are genuinely shared: the
/// reader calls the delegate methods on its own queue while `withTransport` and
/// `report` run on whatever executor the caller happens to be on, so these
/// fields were racing before Swift 6 was asked about them.
///
/// Two rules make the locking auditable:
///
/// 1. The lock is NEVER held across a call that leaves this class — not to
///    `messageProvider`, which is the host's closure and may do anything, not
///    to the reader session, and not to `resume`, which schedules another task.
/// 2. When both locks are taken, the order is always this class's `lock` first
///    and the `OneShotContinuation`'s second. Nothing inside
///    `OneShotContinuation` calls back into this class, so that order cannot
///    invert and cannot deadlock.
///
/// `@unchecked Sendable` is claimed rather than derived, and the audit is
/// short enough to state in full: the type has four stored properties.
/// `messageProvider` is a `let` holding a `@Sendable` closure, `sessionFactory`
/// is a `let` holding a `Sendable` value; `session` and `pendingConnect` are
/// only ever touched inside the small `lock`-holding methods below. There is
/// nothing else.
public final class NFCCardConnection: NSObject, CardConnection, @unchecked Sendable {

    /// Supplies the text shown on the system sheet for each state. Returning
    /// nil leaves the current message in place.
    ///
    /// `@Sendable` because this closure is called from at least two threads and
    /// always was: `report(_:)` runs on whatever executor the card session is
    /// on, while the reader-sheet messages are produced inside reader delegate
    /// callbacks, on the reader's own queue. The previous signature let a host
    /// close over its own mutable state here and be raced without ever being
    /// told. The annotation does not change what the closure is asked to do; it
    /// changes who is told about the concurrency it was already exposed to.
    public typealias StatusMessageProvider = @Sendable (CardSessionStatus) -> String?

    private let messageProvider: StatusMessageProvider
    private let sessionFactory: CardReaderSessionFactory

    private let lock = NSLock()
    /// The live reader session, or nil when there is none. Cleared BEFORE the
    /// session is told to invalidate — see `discardSession(_:)`.
    private var session: CardReaderSession?
    /// The connect awaiting a card. Replaced per connect, because
    /// `withTransport` may legitimately be called again after a previous one
    /// finished.
    private var pendingConnect: OneShotContinuation<CardTransport>?

    /// - Parameters:
    ///   - sessionFactory: how to obtain a reader session. An application uses
    ///     the CoreNFC convenience initialiser below; a test substitutes its
    ///     own factory here.
    ///   - messageProvider: the sheet text for each state.
    public init(sessionFactory: CardReaderSessionFactory,
                messageProvider: @escaping StatusMessageProvider) {
        self.sessionFactory = sessionFactory
        self.messageProvider = messageProvider
        super.init()
    }

    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        guard sessionFactory.isReadingAvailable else {
            throw TransportError.readingUnavailable
        }
        let transport = try await connect()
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

    /// Presents the reader sheet and waits for one ISO 7816 card.
    ///
    /// Every path out of this method resumes the continuation exactly once:
    /// the four in `didDetect`, the one in `didInvalidateWith`, and the two
    /// below. `OneShotContinuation` is what makes "exactly once" true when
    /// several of them fire together — presenting two cards, for instance,
    /// invalidates the session AND reports the failure, so both delegate
    /// methods run for one connect.
    private func connect() async throws -> CardTransport {
        let pending = OneShotContinuation<CardTransport>()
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
            guard let session = sessionFactory.makeSession() else {
                // The reader refused to create the session, so no delegate
                // callback will ever arrive. This is the only chance to resume.
                // The previous implementation returned here and left the
                // awaiting task parked on a continuation nothing would ever
                // complete.
                pending.claim()?.resume(throwing: TransportError.readingUnavailable)
                return
            }
            // ADOPT BEFORE ATTACHING, AND ATTACH BEFORE BEGINNING. Every
            // delegate method below is matched against `self.session`, so a
            // callback that arrives before `adopt` is indistinguishable from one
            // belonging to a session already torn down — it would be dropped and
            // nothing would ever resume this connect. Taking the delegate off
            // the factory and setting it here is what makes that unrepresentable
            // rather than merely unlikely.
            adopt(session)
            session.delegate = self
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
    private func beginConnect(_ pending: OneShotContinuation<CardTransport>) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard pendingConnect?.isPending != true else { return false }
        pendingConnect = pending
        return true
    }

    private func adopt(_ session: CardReaderSession) {
        lock.lock()
        defer { lock.unlock() }
        self.session = session
    }

    private func invalidate(success: Bool, error: CardError?) {
        lock.lock()
        let session = self.session
        self.session = nil
        lock.unlock()
        // Nil means the session has already gone — the reader invalidated it
        // under us, or this is the second invalidate of a failing teardown.
        // Either way there is nothing left to tell.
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

    private func currentSession() -> CardReaderSession? {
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
    private func pendingConnect(from session: CardReaderSession) -> OneShotContinuation<CardTransport>? {
        lock.lock()
        defer { lock.unlock() }
        guard self.session === session else { return nil }
        return pendingConnect
    }

    /// Forgets `session` if it is the current one.
    ///
    /// - Returns: false when it is not — meaning the callback belongs to a
    ///   session this connection tore down on purpose. `invalidate` clears
    ///   `self.session` BEFORE asking the reader to invalidate, precisely so
    ///   that the callback the reader then makes is recognisable as ours and is
    ///   not reported to the caller as a user cancellation. That ordering
    ///   replaces the `isTearingDown` flag the previous implementation kept,
    ///   which was a third piece of racing mutable state saying the same thing
    ///   less reliably.
    private func discardSession(_ session: CardReaderSession) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard self.session === session else { return false }
        self.session = nil
        return true
    }

    private func claimPendingConnect() -> CheckedContinuation<CardTransport, Error>? {
        lock.lock()
        let pending = pendingConnect
        lock.unlock()
        return pending?.claim()
    }
}

// MARK: - Reader session delegate

extension NFCCardConnection: CardReaderSessionDelegate {

    public func readerSessionDidBecomeActive(_ session: CardReaderSession) {
        Logger.transport.debug("Reader session active")
    }

    public func readerSession(_ session: CardReaderSession,
                              didInvalidateWith reason: ReaderSessionInvalidation) {
        guard discardSession(session) else { return }
        let transportError: TransportError
        switch reason {
        case .userCancelled:
            transportError = .cancelled
        case .failed(let description):
            Logger.transport.error("Reader session invalidated: \(description)")
            transportError = .communicationFailed
        }
        // No-op when the connect already completed and the body was running.
        claimPendingConnect()?.resume(throwing: CardError.transport(transportError))
    }

    public func readerSession(_ session: CardReaderSession, didDetect cards: [DetectedCard]) {
        guard let pending = pendingConnect(from: session) else { return }
        // Zero cards and two cards are both "not exactly one card", and both are
        // reported the same way. Zero is not a theoretical case: nothing in the
        // delegate contract forbids it, and the previous implementation reached
        // `tags.first` through a `guard` that would have read a nil there.
        guard cards.count == 1, let card = cards.first else {
            invalidate(success: false, error: .transport(.moreThanOneCardFound))
            pending.claim()?.resume(throwing: CardError.transport(.moreThanOneCardFound))
            return
        }
        // Asked BEFORE connecting: a card that does not speak ISO 7816-4 is
        // rejected without a connect attempt.
        guard let made = card.makeTransport() else {
            invalidate(success: false, error: .transport(.unsupportedCard))
            pending.claim()?.resume(throwing: CardError.transport(.unsupportedCard))
            return
        }
        // THE ONE UNCHECKABLE TRANSFER IN THIS LIBRARY, and it is unavoidable.
        // `CardTransport` is a class-bound protocol and is not `Sendable`,
        // because its CoreNFC implementation wraps an `NFCISO7816Tag` and
        // CoreNFC declares no `Sendable` conformances at all. So the compiler
        // cannot prove this value safe to move from the reader's callback queue
        // into the task awaiting `connect()`. It is right that it cannot know.
        // The assertion it is being asked to take on trust is this:
        //
        //   * the transport is HANDED OVER, not shared. It is constructed here,
        //     one line above, from a card nothing else holds; this class never
        //     stores it; and `didDetect` returns immediately after handing it
        //     over. Grep the file: `made` appears exactly twice, here and at the
        //     resume.
        //   * the underlying tag is retained by the reader, and its methods are
        //     completion-handler and async based — i.e. already expected to be
        //     called from an arbitrary thread. `NFCCardTransport` calls exactly
        //     one of them, `sendCommand(apdu:)`, and calls it one at a time.
        //
        // Narrowed to a single local rather than expressed as an `@unchecked
        // Sendable` conformance on `CardTransport`: that would carry this
        // assertion to every transport in the library, where it is not true.
        nonisolated(unsafe) let transport = made
        session.connect(to: card) { [weak self] error in
            guard let self else { return }
            if let error {
                Logger.transport.error("Failed to connect to card: \(error.localizedDescription)")
                self.invalidate(success: false, error: .transport(.connectionLost))
                pending.claim()?.resume(throwing: CardError.transport(.connectionLost))
            } else {
                self.report(.connected)
                pending.claim()?.resume(returning: transport)
            }
        }
    }
}

#if canImport(CoreNFC) && !os(macOS)
extension NFCCardConnection {
    /// A connection over CoreNFC. The initialiser an application uses.
    public convenience init(messageProvider: @escaping StatusMessageProvider) {
        self.init(sessionFactory: NFCReaderSessionFactory(), messageProvider: messageProvider)
    }
}
#endif
