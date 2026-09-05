//
//  ConnectLifecycle.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// The whole life of ONE `withTransport` call, as a single value under a
/// single lock.
///
/// ## Why this type exists
///
/// `NFCCardConnection` used to keep this information in three independent
/// fields — an in-flight flag, the current reader session and the pending
/// connect — each mutated in its own small, individually correct critical
/// section. The class was still wrong three reviews running, because THE
/// DEFECTS WERE NEVER INSIDE A CRITICAL SECTION. They were in the intervals
/// between two of them:
///
///   * cancellation claimed the continuation in one section and invalidated
///     the session in the next. The resumed task could throw out of
///     `connect()`, release the slot, and let a NEW operation install a NEW
///     session before the second section ran — and the teardown, reaching for
///     "the current session", then took down somebody else's.
///   * cancellation could also land after the continuation was installed and
///     before the session was adopted. It found no session, tore down nothing,
///     and resumed the task — while the connect closure carried on adopting,
///     attaching and beginning a reader nobody was left holding. On a device
///     that is a system sheet the user cannot dismiss.
///
/// Both are one shape: A CONTINUATION WAS RESUMED WHILE THE SESSION IT OWNED
/// WAS STILL REACHABLE BY SOMETHING ELSE. Another ordering rule does not fix
/// that — two rounds of ordering rules is what produced it. The state has to
/// stop being able to express it.
///
/// ## The model
///
/// Five states. Every transition is one critical section.
///
/// ```text
///                claim()          install(c)              adopt(s)
///     idle ────────────▶ claimed ──────────▶ connecting(c, nil) ──────▶ connecting(c, s)
///       ▲                   │                        │                        │
///       │                   │ takeForAbandonment()   │ takeForAbandonment()   │ takeForCard(s)
///       │                   ▼                        ▼                        ▼
///       │                 spent ◀────────────────────┴──────────────    running(s)
///       │                   ▲   takeForFailure(s) / takeForReaderEnd(s) /      │
///       │       release()   │   takeForAbandonment()                           │ takeForFinish()
///       └───────────────────┴──────────────────────────────────────────────────┘
/// ```
///
/// A continuation exists ONLY in `connecting`, and it exists there beside the
/// session it owns. Every transition that ends the wait removes BOTH in the
/// same critical section and returns them TOGETHER as one `Resolution`. There
/// is no method on this type that yields a continuation without also yielding —
/// or deliberately forgetting, which is a decision the transition makes, not
/// its caller — the session that continuation owned.
///
/// So "resumed but not detached" is not a sequence to be avoided by care. It is
/// not a state this type can hold and not a value it can hand out.
///
/// ## What each state means
///
///   * `idle` — no call is in flight. The only state `claim()` accepts.
///   * `claimed` — a `withTransport` call owns the connection and is on its way
///     to installing a continuation. Nothing exists to resume or to tear down.
///   * `connecting(c, s)` — `c` is waiting for a card. `s` is nil only in the
///     instant between installing `c` and adopting the session, which is
///     exactly the instant the orphan bug lived in.
///   * `running(s)` — `c` has been resumed with the transport and the caller's
///     body is running against `s`. `s` is nil when the reader ended the session
///     under the body, or when cancellation took it.
///   * `spent` — everything has been taken. The slot is still held, so no other
///     call may start, until the operation releases it. This is also what
///     cancellation-before-install looks like, which is why `install` refuses
///     it: the caller then resumes its own continuation instead of parking on
///     one that nothing will ever come back for.
///
/// ## Locking
///
/// One `NSLock`, held only across pure state arithmetic. Nothing in this file
/// calls out of it — no reader, no host closure, no `resume`. That is what
/// makes the whole type auditable by reading it, and it is why the transitions
/// RETURN work to be done rather than doing it: the caller performs the
/// teardown and the resume outside the lock, holding values the lifecycle can
/// no longer reach.
///
/// `@unchecked Sendable` is claimed rather than derived, and the audit is the
/// file: two stored properties, one of which is the lock, and every access to
/// the other is inside it.
final class ConnectLifecycle: @unchecked Sendable {

    /// What the awaiting `withTransport` call is parked on.
    typealias Continuation = CheckedContinuation<CardTransport, Error>

    /// What a transition detached, handed over as ONE value.
    ///
    /// The two fields travel together because they were removed together. A
    /// caller cannot obtain one without the other, which is the whole point of
    /// the type.
    struct Resolution {
        /// The continuation to resume, or nil when there was nothing waiting.
        let continuation: Continuation?
        /// The session the caller must now end, or nil when there is nothing
        /// left to end — either none existed yet, or the reader has already
        /// ended it and telling it again would be noise.
        let session: CardReaderSession?
    }

    /// The state, with its values stripped: what a test may assert on.
    ///
    /// Deliberately not the state itself. A test that could read the state
    /// could take the continuation out of it and resume it, which is precisely
    /// the capability this type exists to deny.
    enum Phase: Hashable {
        case idle
        case claimed
        /// `hasSession` is false only between installing the continuation and
        /// adopting the session.
        case connecting(hasSession: Bool)
        case running(hasSession: Bool)
        case spent
    }

    private enum State {
        case idle
        case claimed
        case connecting(Continuation, CardReaderSession?)
        case running(CardReaderSession?)
        case spent
    }

    private let lock = NSLock()
    private var state: State = .idle

    /// For assertions. See `Phase`.
    var phase: Phase {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .idle:
            return .idle
        case .claimed:
            return .claimed
        case .connecting(_, let session):
            return .connecting(hasSession: session != nil)
        case .running(let session):
            return .running(hasSession: session != nil)
        case .spent:
            return .spent
        }
    }

    /// The session `report(_:)` should be talking to, if any.
    var currentSession: CardReaderSession? {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .connecting(_, let session):
            return session
        case .running(let session):
            return session
        case .idle, .claimed, .spent:
            return nil
        }
    }

    // MARK: - Taking and releasing the slot

    /// Claims the connection for one `withTransport` call.
    ///
    /// TAKEN BEFORE ANY CONTINUATION EXISTS, and that is the fix for the
    /// overlapping-connect race: "a call is in flight" is a state of this
    /// machine, never something inferred from whether a continuation happens to
    /// be installed at the moment somebody asks.
    ///
    /// - Returns: false when a call is already in flight, in which case nothing
    ///   was changed.
    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard case .idle = state else { return false }
        state = .claimed
        return true
    }

    /// Releases the slot at the very end of the call, whatever happened.
    ///
    /// THE BACKSTOP THAT MAKES "NO SESSION OUTLIVES ITS OPERATION" TOTAL. Every
    /// path above is meant to have handed its session to somebody by now; if one
    /// is still here, this returns it so the caller can end it. That is a
    /// property of the type rather than of the argument that every path is
    /// covered — and this class has been reviewed three times on exactly that
    /// kind of argument.
    ///
    /// A continuation surviving to here is unreachable: the awaiting task cannot
    /// be at the end of the call unless something resumed it, and everything
    /// that resumes it takes it out first. It is dropped rather than resumed,
    /// because resuming a continuation twice traps the process and dropping one
    /// that was already resumed does nothing at all.
    ///
    /// - Returns: a session that survived, or nil in every expected case.
    func release() -> CardReaderSession? {
        lock.lock()
        defer { lock.unlock() }
        let orphan: CardReaderSession?
        switch state {
        case .connecting(_, let session):
            orphan = session
        case .running(let session):
            orphan = session
        case .idle, .claimed, .spent:
            orphan = nil
        }
        state = .idle
        return orphan
    }

    // MARK: - Building the connect

    /// Adopts the continuation the awaiting call is parked on.
    ///
    /// - Returns: false when the operation is already over — which is what
    ///   cancellation arriving before the continuation existed looks like. THE
    ///   CALLER STILL OWNS ITS CONTINUATION in that case and must resume it
    ///   itself.
    func install(_ continuation: Continuation) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard case .claimed = state else { return false }
        state = .connecting(continuation, nil)
        return true
    }

    /// Adopts the reader session this connect is waiting on.
    ///
    /// - Returns: false when the operation ended while the session was being
    ///   made. THE CALLER OWNS THE SESSION in that case and must invalidate it:
    ///   nothing else can, because nothing else has ever seen it. The
    ///   continuation needs no attention, because the only transitions out of
    ///   `connecting` hand it to a caller that resumes it.
    func adopt(_ session: CardReaderSession) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard case .connecting(let continuation, let adopted) = state, adopted == nil else {
            return false
        }
        state = .connecting(continuation, session)
        return true
    }

    /// Whether this connect is still waiting for a card on `session`.
    ///
    /// A read, and only ever used to drop callbacks early. Nothing is decided on
    /// it: every path that acts takes a `Resolution` afterwards, and a
    /// cancellation landing in between makes that take return nil.
    func isAwaitingCard(on session: CardReaderSession) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard case .connecting(_, let current) = state else { return false }
        return current === session
    }

    // MARK: - Ending the wait. These are the only ways to obtain a continuation

    /// The card arrived on `session` and the transport is ready.
    ///
    /// The one transition that does NOT detach the session: the operation goes
    /// on owning it, because the caller's body is about to run against it. The
    /// continuation is resumed with a value rather than an error, so there is no
    /// teardown to be out of order with.
    ///
    /// - Returns: nil when this completion belongs to a session that is no
    ///   longer the operation's — a connect the reader answered long after the
    ///   session was abandoned. Nothing is resumed and no message is shown for
    ///   one of those, which is how a stale success is kept from putting
    ///   session #1's status text on session #2's sheet.
    func takeForCard(on session: CardReaderSession) -> Continuation? {
        lock.lock()
        defer { lock.unlock() }
        guard case .connecting(let continuation, let current) = state, current === session else {
            return nil
        }
        state = .running(session)
        return continuation
    }

    /// `session` failed, and it is ours to end.
    ///
    /// Two cards, no cards, a card that does not speak ISO 7816-4, a connect
    /// that came back with an error: the connection decided, so the connection
    /// tears the session down and resumes.
    ///
    /// - Returns: nil when `session` is not the one this connect is waiting on,
    ///   which is the cross-session guard. A late failure from an abandoned
    ///   session must not take down the live one.
    func takeForFailure(of session: CardReaderSession) -> Resolution? {
        lock.lock()
        defer { lock.unlock() }
        guard case .connecting(let continuation, let current) = state, current === session else {
            return nil
        }
        state = .spent
        return Resolution(continuation: continuation, session: session)
    }

    /// The reader ended `session` itself.
    ///
    /// The session is FORGOTTEN rather than returned: it is already invalid, and
    /// telling a dead reader to die is how the previous implementation reported
    /// its own teardown back to the caller as a user cancellation.
    ///
    /// - Returns: nil when `session` is not the operation's. When the body is
    ///   already running there is nothing to resume, and the operation carries
    ///   on with no session — its own teardown will then find nothing to do,
    ///   which is correct.
    func takeForReaderEnd(of session: CardReaderSession) -> Resolution? {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .connecting(let continuation, let current) where current === session:
            state = .spent
            return Resolution(continuation: continuation, session: nil)
        case .running(let current) where current === session:
            state = .running(nil)
            return Resolution(continuation: nil, session: nil)
        default:
            return nil
        }
    }

    /// The operation gives up: the awaiting task was cancelled, or the connect
    /// cannot proceed at all because the reader refused to make a session.
    ///
    /// TAKES WHATEVER EXISTS AT THIS INSTANT, FROM ANY STATE, AND TAKES IT ALL
    /// AT ONCE. That totality is the requirement. Cancellation arrives at an
    /// instant nobody chooses, and the five it can arrive at are the five states
    /// below:
    ///
    ///   * `idle` — nothing to do; unreachable while a handler is installed.
    ///   * `claimed` — before the continuation existed. Nothing to resume and
    ///     nothing to end, but the operation becomes `spent` so that the install
    ///     about to happen is REFUSED and its caller resumes itself.
    ///   * `connecting` — the continuation and the session, if one has been
    ///     adopted yet, leave together. This is the interval both cancellation
    ///     defects lived in.
    ///   * `running` — the continuation is gone, the body is running; the reader
    ///     is taken down, because a cancelled task must not leave a sheet on
    ///     screen, and the operation goes on without a session.
    ///   * `spent` — already taken; idempotent.
    func takeForAbandonment() -> Resolution {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .idle, .spent:
            // Nothing was ever taken, or everything already has been. Left
            // exactly as found: a stray abandonment must not wedge a
            // connection that has no operation running.
            return Resolution(continuation: nil, session: nil)
        case .claimed:
            state = .spent
            return Resolution(continuation: nil, session: nil)
        case .connecting(let continuation, let session):
            state = .spent
            return Resolution(continuation: continuation, session: session)
        case .running(let session):
            state = .running(nil)
            return Resolution(continuation: nil, session: session)
        }
    }

    /// The body has finished, one way or the other, and the session is to be
    /// closed with a success or a failure message.
    ///
    /// - Returns: the session to end, or nil when the reader already ended it.
    func takeForFinish() -> CardReaderSession? {
        lock.lock()
        defer { lock.unlock() }
        guard case .running(let session) = state else { return nil }
        state = .spent
        return session
    }
}
