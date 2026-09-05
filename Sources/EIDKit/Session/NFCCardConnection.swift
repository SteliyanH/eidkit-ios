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
/// had ever been executed. `NFCCardConnectionSeamTests` executes every path.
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
/// IT NO LONGER SYNCHRONISES ITSELF FIELD BY FIELD. It used to hold three
/// independent pieces of shared state — an in-flight flag, the current reader
/// session and the pending connect — each behind the same lock, each mutated in
/// its own small critical section. Every one of those sections was correct and
/// the class was still wrong three reviews running, because the defects lived in
/// the INTERVALS between them: a continuation resumed in one section while the
/// session it owned stayed reachable until the next.
///
/// All of it is now one value in `ConnectLifecycle`, which is where the argument
/// for this class's correctness now lives. Read that file first. The rules it
/// leaves for this one are short:
///
/// 1. The lifecycle is the ONLY mutable state here. This type's three stored
///    properties are all `let`.
/// 2. A continuation is only ever obtained from a lifecycle transition, and only
///    ever resumed through `settle(_:throwing:showing:)` or, on the one success
///    path, at the site that took it. There is no other way to reach one.
/// 3. Nothing that leaves this class — the host's `messageProvider`, the reader
///    session, `resume` — is called from inside the lifecycle's lock, because
///    the lifecycle never calls out at all. It returns work; this class does it.
///
/// `@unchecked Sendable` is claimed rather than derived, and the audit is short
/// enough to state in full: three stored properties, all `let`.
/// `messageProvider` holds a `@Sendable` closure, `sessionFactory` holds a
/// `Sendable` value, and `lifecycle` is `@unchecked Sendable` for the reasons
/// stated in its own file. There is nothing else.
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
    /// EVERY piece of mutable state this class has.
    private let lifecycle = ConnectLifecycle()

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

    /// Connects, runs `body` with a live transport, and tears the reader down.
    ///
    /// ## WHAT EACH PATH THROWS, EXACTLY
    ///
    /// Two spellings, and the line between them is WHERE the failure is raised:
    ///
    /// | Path | Error |
    /// |---|---|
    /// | reading unavailable on this device | `TransportError.readingUnavailable` |
    /// | a call is already in flight | `TransportError.sessionAlreadyInProgress` |
    /// | the reader refused to make a session | `TransportError.readingUnavailable` |
    /// | anything a reader session completes, cancellation included | `CardError.transport(...)` |
    ///
    /// The first three are raised BEFORE any reader session can deliver a
    /// callback, and they are bare `TransportError`s because THEY ALWAYS WERE.
    /// A previous revision widened them to `CardError.transport(...)` for
    /// uniformity. That was wrong. The widening is legal — `CardError` contains
    /// `TransportError` — but it changes the VALUE a caller catches, from
    /// `TransportError.readingUnavailable` to
    /// `CardError.transport(.readingUnavailable)`, and a host that caught the
    /// old value silently stops matching. `docs/API-NAMES.md` rules exactly that
    /// out for `transceive`, in those words; the same rule binds here.
    /// Inconsistent-but-compatible beats consistent-and-breaking. Unifying the
    /// two spellings is an API change with a migration and a major version, on
    /// both platforms, not a tidy-up.
    ///
    /// Errors thrown by `body` pass through untouched — those belong to the
    /// caller.
    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        guard sessionFactory.isReadingAvailable else {
            throw TransportError.readingUnavailable
        }
        // TAKEN HERE, BEFORE ANY CONTINUATION EXISTS. This is the whole fix for
        // the overlapping-connect race: the claim on this connection is made
        // before `connect()` is even entered, and released only when the body
        // has finished and the session has been torn down.
        guard beginOperation() else {
            throw TransportError.sessionAlreadyInProgress
        }
        defer { endOperation() }

        let transport = try await connect()
        do {
            let result = try await body(transport)
            finishOperation(success: true, error: nil)
            return result
        } catch {
            finishOperation(success: false, error: error as? CardError)
            throw error
        }
    }

    public func report(_ status: CardSessionStatus) {
        guard let message = messageProvider(status) else { return }
        lifecycle.currentSession?.alertMessage = message
    }

    // MARK: - The operation

    /// Claims this connection for one `withTransport` call.
    ///
    /// Internal rather than private so that `NFCCardConnectionLifecycleTests`
    /// can assert the invariant directly. The window this closes — between
    /// taking the claim and installing the continuation — cannot be produced
    /// through the public surface, because there is no injection point between
    /// them; asserting it here is the honest alternative to not asserting it at
    /// all.
    ///
    /// - Returns: false when a call is already in flight.
    func beginOperation() -> Bool {
        lifecycle.claim()
    }

    /// Releases the claim, and sweeps.
    ///
    /// THE BACKSTOP FOR "NO SESSION OUTLIVES THE OPERATION THAT CREATED IT".
    /// Every path is meant to have handed its session to somebody before now.
    /// If one is still here it is ended anyway, so that the property holds
    /// because of the shape of the code rather than because of an argument that
    /// every path was covered — this class has been reviewed three times on
    /// exactly that kind of argument.
    func endOperation() {
        guard let orphan = lifecycle.release() else { return }
        Logger.transport.error("A reader session outlived its operation; invalidating it")
        tearDown(orphan, success: false, error: .transport(.communicationFailed))
    }

    /// Ends the session the body was running against.
    private func finishOperation(success: Bool, error: CardError?) {
        // Nil means the reader ended the session under the body, or
        // cancellation took it. Either way there is nothing left to tell.
        guard let session = lifecycle.takeForFinish() else { return }
        tearDown(session, success: success, error: error)
    }

    // MARK: - Connecting

    /// Presents the reader sheet and waits for one ISO 7816 card.
    ///
    /// Every path out of this method resumes the continuation exactly once, and
    /// that is now a property of `ConnectLifecycle` rather than a claim about
    /// this code: the continuation lives inside the lifecycle, the only way to
    /// obtain it is a transition that removes it, and a transition cannot remove
    /// what is no longer there.
    ///
    /// CANCELLATION IS ONE OF THOSE PATHS, at whatever instant it arrives —
    /// before the continuation is installed, between installing it and making
    /// the session, between making the session and adopting it, after `begin()`,
    /// or after a delegate callback has already resumed the connect. Every one
    /// of those is a state of the lifecycle, and `takeForAbandonment()` is
    /// defined on all of them.
    private func connect() async throws -> CardTransport {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                beginConnect(with: continuation)
            }
        } onCancel: {
            settle(lifecycle.takeForAbandonment(), failing: .transport(.cancelled))
        }
    }

    /// The connect itself, from inside the suspension.
    private func beginConnect(with continuation: ConnectLifecycle.Continuation) {
        guard lifecycle.install(continuation) else {
            // Reachable only when the task was cancelled before the continuation
            // existed. `takeForAbandonment()` moved the operation to `spent`,
            // and `install` refuses a spent operation precisely so that THIS
            // caller — which still owns its continuation — resumes it rather
            // than parking on one nothing will ever come back for.
            continuation.resume(throwing: CardError.transport(.cancelled))
            return
        }
        guard let session = sessionFactory.makeSession() else {
            // The reader refused to create the session, so no delegate callback
            // will ever arrive. This is the only chance to resume.
            settle(lifecycle.takeForAbandonment(),
                   throwing: TransportError.readingUnavailable,
                   showing: .transport(.readingUnavailable))
            return
        }
        guard lifecycle.adopt(session) else {
            // THE ORPHAN WINDOW, CLOSED. Cancellation can arrive between
            // `makeSession()` returning and this line, and when it does it finds
            // no session to end — because at that instant nothing outside this
            // stack frame has ever seen one. The previous implementation carried
            // on regardless, attaching the delegate and calling `begin()` on a
            // reader the operation no longer owned, and then threw out of
            // `connect()` past every teardown: A LIVE READER SESSION, ORPHANED,
            // which on a device is a system sheet the user cannot dismiss.
            //
            // The refusal is what makes that unrepresentable. `adopt` fails
            // exactly when the operation is over, so this session is ours and
            // only ours to end. Nothing is resumed here: the only transitions
            // that end a wait hand the continuation to a caller that resumes it,
            // so whoever ended the operation has already done so.
            tearDown(session, success: false, error: .transport(.cancelled))
            return
        }
        // ATTACH BEFORE BEGINNING. Every delegate method below is matched
        // against the session the lifecycle holds, so a callback that arrives
        // before `adopt` is indistinguishable from one belonging to a session
        // already torn down. Taking the delegate off the factory and setting it
        // here is what makes that unrepresentable rather than merely unlikely.
        session.delegate = self
        if let message = messageProvider(.waitingForCard) {
            session.alertMessage = message
        }
        // Cancellation landing between `adopt` and here has already invalidated
        // this session — it left with the continuation, in one transition. What
        // follows is then inert: an invalidated reader does not begin, and if it
        // says anything at all the operation is `spent` and every callback is
        // dropped. No re-check is written here on purpose. A check between two
        // statements is exactly the kind of ordering rule that produced the
        // defects this file was restructured to remove, and it could not be made
        // atomic with the call it guards anyway.
        session.begin()
    }

    /// THE ONLY PLACE A `Resolution` IS CONSUMED.
    ///
    /// The session goes down first and the continuation is resumed second, but
    /// the ordering is a courtesy rather than the guarantee. The guarantee is
    /// that both came out of ONE transition: by the time either line here runs,
    /// neither value is reachable from the lifecycle, so no other path can find
    /// the session and no later operation can be handed it by mistake.
    ///
    /// - Parameters:
    ///   - thrown: what the awaiting task receives. NOT always a `CardError` —
    ///     see the table on `withTransport`.
    ///   - shown: what the reader sheet says on the way down.
    private func settle(_ resolution: ConnectLifecycle.Resolution,
                        throwing thrown: Error,
                        showing shown: CardError) {
        if let session = resolution.session {
            tearDown(session, success: false, error: shown)
        }
        resolution.continuation?.resume(throwing: thrown)
    }

    /// The common case: the caller sees exactly what the sheet says.
    private func settle(_ resolution: ConnectLifecycle.Resolution, failing error: CardError) {
        settle(resolution, throwing: error, showing: error)
    }

    /// The teardown itself. The caller has already taken `session` out of the
    /// lifecycle and is the only thing holding it.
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
}

// MARK: - Reader session delegate

extension NFCCardConnection: CardReaderSessionDelegate {

    public func readerSessionDidBecomeActive(_ session: CardReaderSession) {
        Logger.transport.debug("Reader session active")
    }

    public func readerSession(_ session: CardReaderSession,
                              didInvalidateWith reason: ReaderSessionInvalidation) {
        // Nil when the callback belongs to a session this connection has already
        // let go of — including one it tore down itself, which is how a
        // deliberate teardown is kept from being reported back to the caller as
        // a user cancellation.
        guard let resolution = lifecycle.takeForReaderEnd(of: session) else { return }
        let transportError: TransportError
        switch reason {
        case .userCancelled:
            transportError = .cancelled
        case .failed(let description):
            Logger.transport.error("Reader session invalidated: \(description)")
            transportError = .communicationFailed
        }
        // The resolution carries no session: the reader has already ended it.
        // And it carries no continuation when the connect had completed and the
        // body was running, in which case this is a no-op by construction.
        settle(resolution, failing: .transport(transportError))
    }

    public func readerSession(_ session: CardReaderSession, didDetect cards: [DetectedCard]) {
        guard lifecycle.isAwaitingCard(on: session) else { return }
        // Zero cards and two cards are both "not exactly one card", and both are
        // reported the same way. Zero is not a theoretical case: nothing in the
        // delegate contract forbids it, and the previous implementation reached
        // `tags.first` through a `guard` that would have read a nil there.
        guard cards.count == 1, let card = cards.first else {
            fail(session, with: .moreThanOneCardFound)
            return
        }
        // Asked BEFORE connecting: a card that does not speak ISO 7816-4 is
        // rejected without a connect attempt.
        guard let made = card.makeTransport() else {
            fail(session, with: .unsupportedCard)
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
        // `session`, not "the current session": this completion can arrive long
        // after this connect was abandoned, and both branches below are resolved
        // against the session they actually belong to.
        session.connect(to: card) { [weak self] error in
            guard let self else { return }
            if let error {
                Logger.transport.error("Failed to connect to card: \(error.localizedDescription)")
                self.fail(session, with: .connectionLost)
            } else {
                self.succeed(session, with: transport)
            }
        }
    }

    /// Ends the wait for `session` badly: the session goes down and the caller
    /// is told, out of one transition — or nothing at all happens, because the
    /// callback belongs to a session this operation no longer owns.
    private func fail(_ session: CardReaderSession, with error: TransportError) {
        guard let resolution = lifecycle.takeForFailure(of: session) else { return }
        settle(resolution, failing: .transport(error))
    }

    /// Ends the wait for `session` well.
    ///
    /// The status message is set on THE SESSION THIS COMPLETION BELONGS TO, and
    /// only after the transition has confirmed it is the one the operation is
    /// waiting on. It used to go through `report(_:)`, which addresses whichever
    /// session is current — so a late success from an abandoned session #1 put
    /// its "connected" text on the sheet of a live session #2 that had nothing
    /// to do with it.
    ///
    /// `sending` on the transport, and not on any other parameter in this file:
    /// it is the one value that is handed from the reader's callback queue into
    /// the awaiting task. The annotation is what lets the `nonisolated(unsafe)`
    /// local at the call site keep its meaning across this call rather than
    /// forcing the whole resume back inline to preserve it.
    private func succeed(_ session: CardReaderSession, with transport: sending CardTransport) {
        guard let continuation = lifecycle.takeForCard(on: session) else { return }
        if let message = messageProvider(.connected) {
            session.alertMessage = message
        }
        continuation.resume(returning: transport)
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
