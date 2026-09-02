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
    /// Whether a `withTransport` call is in flight.
    ///
    /// EXPLICIT, AND NOT DERIVED FROM THE CONTINUATION. It used to be inferred
    /// from `pendingConnect?.isPending`, and that was wrong twice over:
    ///
    ///   * the continuation is not installed until INSIDE
    ///     `withCheckedThrowingContinuation`, which runs AFTER the guard. A
    ///     second caller arriving in that window saw `isPending == false`,
    ///     passed the guard and overwrote `pendingConnect` — and since
    ///     `claimPendingConnect` only ever reaches the CURRENT one, the first
    ///     caller's continuation became unreachable and its task hung forever.
    ///   * `claim()` nils the continuation, so `isPending` went false again the
    ///     moment a card was found — permitting a second connect while the
    ///     first call's body was still running against the live session.
    ///
    /// Set by `beginOperation()` before anything else happens and cleared by
    /// `endOperation()` when the whole call finishes, which closes both.
    private var isOperationInFlight = false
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

    /// - Throws: always a `CardError`, and specifically `CardError.transport`
    ///   for every failure this class raises itself. The taxonomy is uniform on
    ///   purpose: an earlier version threw a bare `TransportError` on the
    ///   immediate failures and `CardError.transport` on the delegate ones, so a
    ///   host had to catch two types to handle one class of problem, and a drift
    ///   between them was invisible. Errors thrown by `body` pass through
    ///   untouched — those belong to the caller.
    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        guard sessionFactory.isReadingAvailable else {
            throw CardError.transport(.readingUnavailable)
        }
        // TAKEN HERE, BEFORE ANY CONTINUATION EXISTS. This is the whole fix for
        // the overlapping-connect race: the claim on this connection is made
        // before `connect()` is even entered, and released only when the body
        // has finished and the session has been torn down.
        guard beginOperation() else {
            throw CardError.transport(.sessionAlreadyInProgress)
        }
        defer { endOperation() }

        let transport = try await connect()
        do {
            let result = try await body(transport)
            invalidateCurrentSession(success: true, error: nil)
            return result
        } catch {
            invalidateCurrentSession(success: false, error: error as? CardError)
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
        setPendingConnect(pending)

        // CANCELLATION WAS A ZERO-RESUME PATH. Without this handler, cancelling
        // the awaiting task neither claimed the continuation nor invalidated the
        // reader: the task stayed suspended until CoreNFC happened to fire
        // something, and the system sheet stayed on screen in the meantime. A
        // path that resumes ZERO times is exactly as bad as one that resumes
        // twice, and `OneShotContinuation` only ever protected against the
        // second.
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard pending.install(continuation) else {
                    // Reachable only when the task was already cancelled: the
                    // handler below claims the box before anything is installed,
                    // and `install` refuses a claimed box so that its caller
                    // resumes rather than parking on it forever.
                    continuation.resume(throwing: CardError.transport(.cancelled))
                    return
                }
                guard let session = sessionFactory.makeSession() else {
                    // The reader refused to create the session, so no delegate
                    // callback will ever arrive. This is the only chance to
                    // resume. The previous implementation returned here and left
                    // the awaiting task parked on a continuation nothing would
                    // ever complete.
                    pending.claim()?.resume(throwing: CardError.transport(.readingUnavailable))
                    return
                }
                // ADOPT BEFORE ATTACHING, AND ATTACH BEFORE BEGINNING. Every
                // delegate method below is matched against `self.session`, so a
                // callback that arrives before `adopt` is indistinguishable from
                // one belonging to a session already torn down — it would be
                // dropped and nothing would ever resume this connect. Taking the
                // delegate off the factory and setting it here is what makes
                // that unrepresentable rather than merely unlikely.
                adopt(session)
                session.delegate = self
                if let message = messageProvider(.waitingForCard) {
                    session.alertMessage = message
                }
                session.begin()
            }
        } onCancel: {
            cancelConnect()
        }
    }

    /// Completes a cancelled connect and takes the reader down with it.
    ///
    /// Claims first, so the exactly-once guarantee still holds if a delegate
    /// callback is racing this.
    private func cancelConnect() {
        claimPendingConnect()?.resume(throwing: CardError.transport(.cancelled))
        invalidateCurrentSession(success: false, error: .transport(.cancelled))
    }

    /// Claims this connection for one `withTransport` call.
    ///
    /// Synchronous, like every critical section here: `NSLock` is unavailable
    /// from an async context, because a lock held across a suspension point
    /// blocks the executor thread. Keeping every critical section in a
    /// non-async method is how that rule is enforced rather than merely
    /// respected.
    ///
    /// Internal rather than private so that `NFCCardConnectionSeamTests` can
    /// assert the invariant directly. The window this closes — between taking
    /// the claim and installing the continuation — cannot be produced through
    /// the public surface, because there is no injection point inside
    /// `connect()`; asserting it here is the honest alternative to not
    /// asserting it at all.
    ///
    /// - Returns: false when a call is already in flight, in which case nothing
    ///   was changed.
    func beginOperation() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !isOperationInFlight else { return false }
        isOperationInFlight = true
        return true
    }

    /// Releases the claim taken by `beginOperation()`.
    func endOperation() {
        lock.lock()
        isOperationInFlight = false
        lock.unlock()
    }

    private func setPendingConnect(_ pending: OneShotContinuation<CardTransport>) {
        lock.lock()
        pendingConnect = pending
        lock.unlock()
    }

    private func adopt(_ session: CardReaderSession) {
        lock.lock()
        defer { lock.unlock() }
        self.session = session
    }

    /// Tears down `session`, but ONLY if it is still the current one.
    ///
    /// THE IDENTITY CHECK IS THE POINT. Every delegate path can fire late — a
    /// connect completion from a session this connection already discarded
    /// arrives whenever the reader gets round to it. The identity-blind version
    /// of this method tore down whichever session happened to be current at
    /// that moment, so a late completion belonging to connect #1 could
    /// invalidate the live session of connect #2 and kill an operation that had
    /// nothing to do with it.
    private func invalidate(_ session: CardReaderSession, success: Bool, error: CardError?) {
        guard discardSession(session) else { return }
        tearDown(session, success: success, error: error)
    }

    /// Tears down whatever session is current.
    ///
    /// Used only by `withTransport` and by cancellation, which own the whole
    /// operation and therefore own the session for its duration — no other
    /// connect can be in flight, because `beginOperation()` refuses one.
    private func invalidateCurrentSession(success: Bool, error: CardError?) {
        lock.lock()
        let session = self.session
        self.session = nil
        lock.unlock()
        // Nil means the session has already gone — the reader invalidated it
        // under us, or this is the second invalidate of a failing teardown.
        // Either way there is nothing left to tell.
        guard let session else { return }
        tearDown(session, success: success, error: error)
    }

    /// The teardown itself. The caller has already decided that `session` is
    /// theirs to end, and has already removed it.
    private func tearDown(_ session: CardReaderSession, success: Bool, error: CardError?) {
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
            invalidate(session, success: false, error: .transport(.moreThanOneCardFound))
            pending.claim()?.resume(throwing: CardError.transport(.moreThanOneCardFound))
            return
        }
        // Asked BEFORE connecting: a card that does not speak ISO 7816-4 is
        // rejected without a connect attempt.
        guard let made = card.makeTransport() else {
            invalidate(session, success: false, error: .transport(.unsupportedCard))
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
                // `session`, not "the current session": this completion can
                // arrive long after this connect was abandoned.
                self.invalidate(session, success: false, error: .transport(.connectionLost))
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
