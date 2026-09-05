//
//  NFCCardConnectionLifecycleTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Exercises the LIFETIME of a `withTransport` call rather than the individual
/// delegate paths: who may start one, what happens when the awaiting task is
/// cancelled, and what a callback from an abandoned session may do.
///
/// Every test here fails against the code it replaced — each was checked by
/// restoring the defect and watching it fail, which is the only way to know a
/// regression test regresses anything.
final class NFCCardConnectionLifecycleTests: NFCCardConnectionTestCase {

    // MARK: - One operation at a time

    /// THE INVARIANT, ASSERTED DIRECTLY.
    ///
    /// "A call is in flight" is explicit state, taken before any continuation
    /// exists. It used to be DERIVED from `pendingConnect?.isPending`, and the
    /// continuation is not installed until inside
    /// `withCheckedThrowingContinuation` — which runs after the guard. A second
    /// caller arriving in that window saw `isPending == false`, passed the
    /// guard, and overwrote `pendingConnect`; `claimPendingConnect` only ever
    /// reaches the current one, so the first caller's continuation became
    /// unreachable and its task hung forever.
    ///
    /// THAT INTERLEAVING CANNOT BE PRODUCED THROUGH THE PUBLIC SURFACE. There is
    /// no injection point between taking the claim and installing the
    /// continuation — `makeSession()`, the only hook inside `connect()`, is
    /// called after `install`. So the invariant is asserted here on the state
    /// itself. That is the honest alternative to not asserting it at all, and it
    /// is why `beginOperation`/`endOperation` are internal rather than private.
    func testTheInFlightClaimIsTakenBeforeAnyContinuationExists() {
        let connection = makeConnection(FakeSessionFactory())

        XCTAssertTrue(connection.beginOperation(), "the first claim should succeed")
        // No continuation has been created, let alone installed. Under the old
        // guard this second call returned true.
        XCTAssertFalse(connection.beginOperation(),
                       "a second call was admitted while the first held the claim")
        XCTAssertFalse(connection.beginOperation())

        connection.endOperation()
        XCTAssertTrue(connection.beginOperation(), "the claim was not released")
        connection.endOperation()
    }

    /// A second call while the first call's BODY is still running is refused.
    ///
    /// The other half of the same defect: `claim()` nils the continuation, so
    /// the old `isPending` guard went false again the moment a card was found —
    /// admitting a second connect while the first was still using the live
    /// session.
    func testASecondCallIsRefusedWhileTheFirstBodyIsStillRunning() async throws {
        let factory = FakeSessionFactory()
        let transport = workingTransport()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            session.finishConnect(with: nil)
        }
        let connection = makeConnection(factory)
        let bodyRunning = TestGate()
        let release = TestGate()

        let first = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ -> Int in
                    bodyRunning.open()
                    await release.wait()
                    return 0
                }
                return nil
            } catch {
                return error
            }
        }
        await bodyRunning.wait()

        assertBareTransportError(await failure(of: connection), .sessionAlreadyInProgress)
        XCTAssertEqual(factory.sessions.count, 1, "a second reader session was created")

        release.open()
        let outcome = await first.value
        XCTAssertNil(outcome, "the first call did not complete")
    }

    // MARK: - Cancellation

    /// Cancelling the awaiting task must resume it AND take the reader down.
    ///
    /// Cancellation used to be a ZERO-resume path: `connect` installed the
    /// continuation with no cancellation handler, so cancelling the caller
    /// neither claimed it nor invalidated the session. The task stayed suspended
    /// until the reader happened to fire something, with the system sheet still
    /// on screen. A path that resumes zero times is exactly as bad as one that
    /// resumes twice, and `OneShotContinuation` only ever guarded the second.
    func testCancellingTheAwaitingTaskResumesItAndTearsDownTheReader() async throws {
        let factory = FakeSessionFactory()
        let waitingForCard = TestGate()
        // Detect nothing: the connect parks, exactly as it does while a user is
        // holding the phone near a card that is not there yet.
        factory.onSessionCreated = { _, _ in waitingForCard.open() }
        let connection = makeConnection(factory)

        let task = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await waitingForCard.wait()
        task.cancel()

        assertCardTransportError(await task.value, .cancelled)
        let session = try XCTUnwrap(factory.sessions.first)
        XCTAssertEqual(session.invalidationCount, 1,
                       "cancelling the task left the reader sheet up")
    }

    /// And the connection is reusable afterwards — the claim was released.
    func testAConnectionIsReusableAfterACancelledCall() async throws {
        let factory = FakeSessionFactory()
        let firstStarted = TestGate()
        factory.onSessionCreated = { _, _ in firstStarted.open() }
        let connection = makeConnection(factory)

        let task = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await firstStarted.wait()
        task.cancel()
        assertCardTransportError(await task.value, .cancelled)

        let transport = workingTransport()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            session.finishConnect(with: nil)
        }
        let result = try await connection.withTransport { _ in 99 }
        XCTAssertEqual(result, 99)
        XCTAssertEqual(factory.sessions.count, 2)
    }

    /// CANCELLATION BETWEEN MAKING THE SESSION AND ADOPTING IT.
    ///
    /// The instant a reader session EXISTS and the connection has not taken
    /// ownership of it yet. It is reached exactly, and without a race, by
    /// cancelling from inside `makeSession()`: that call runs synchronously on
    /// the awaiting task, so `withUnsafeCurrentTask` there IS the task the
    /// connect is parked on, and cancelling it runs the cancellation handler
    /// before `makeSession()` has even returned.
    ///
    /// THE DEFECT THIS BITES. Cancellation at this instant finds no session to
    /// tear down, because at that moment nothing outside `makeSession()`'s stack
    /// frame has ever seen one. The previous implementation resumed the task and
    /// then carried on through `adopt`, the delegate attachment and `begin()`,
    /// and `connect()` then threw past every teardown — leaving A LIVE READER
    /// SESSION ORPHANED, which on a device is a system sheet the user cannot
    /// dismiss. Both assertions below fail against it: the session is never
    /// invalidated, and it IS begun.
    func testCancellingBetweenMakingTheSessionAndAdoptingItOrphansNothing() async throws {
        let factory = InterruptingSessionFactory { _ in
            withUnsafeCurrentTask { $0?.cancel() }
        }
        let connection = makeConnection(factory)

        let task = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        assertCardTransportError(await task.value, .cancelled)

        XCTAssertEqual(factory.sessions.count, 1, "exactly one session should have been made")
        let orphan = try XCTUnwrap(factory.sessions.first)
        // See `eventually`: this is the one path that resumes before it tears
        // down, because at the instant it resumed there was no session to tear
        // down. The two run concurrently and the runtime orders neither.
        await eventually("the reader session was left running with nobody holding it") {
            orphan.invalidationCount == 1
        }
        XCTAssertEqual(orphan.invalidationCount, 1, "the orphan was taken down more than once")
        XCTAssertFalse(orphan.events.contains(.began),
                       "a session the operation no longer owned was still begun")

        // And the claim was released: the connection is usable afterwards.
        XCTAssertTrue(connection.beginOperation(), "the cancelled call did not release the slot")
        connection.endOperation()
    }

    /// CANCELLATION BETWEEN ADOPTING THE SESSION AND BEGINNING IT.
    ///
    /// Reached through the message provider, which the connect calls after
    /// adopting and attaching and before `begin()`, on the awaiting task's own
    /// thread.
    ///
    /// The reader here keeps talking after it has been cancelled — it detects a
    /// card and completes the connect from `begin()`. None of it may reach the
    /// resumed task, and none of it may invalidate the session a second time.
    /// Delivering a card to a torn-down session is also the shape that traps if
    /// anything resumes twice, so this test completing is part of the claim.
    func testCancellingBetweenAdoptingTheSessionAndBeginningItSettlesOnce() async throws {
        let transport = workingTransport()
        let factory = InterruptingSessionFactory(interrupt: { _ in },
                                                 onBegin: { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            session.finishConnect(with: nil)
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
        })
        let connection = NFCCardConnection(sessionFactory: factory) { status in
            if case .waitingForCard = status {
                // Adopted, delegate attached, not yet begun.
                withUnsafeCurrentTask { $0?.cancel() }
                return "waiting"
            }
            return "failed"
        }

        let task = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        assertCardTransportError(await task.value, .cancelled)

        let session = try XCTUnwrap(factory.sessions.first)
        XCTAssertEqual(session.invalidationCount, 1,
                       "the session was not taken down exactly once")
        XCTAssertTrue(connection.beginOperation(), "the cancelled call did not release the slot")
        connection.endOperation()
    }

    /// CANCELLATION AT AN INSTANT NOBODY CHOSE.
    ///
    /// The task is cancelled the moment it is created, so where the cancellation
    /// lands — before the continuation is installed, between install and the
    /// session being made, after `begin()` — is decided by the scheduler and
    /// differs between runs. THAT IS THE POINT: this test does not claim to
    /// cover a particular interval. It asserts the OUTCOME that must hold at
    /// every one of them.
    ///
    /// The interval that cannot be reached deterministically here — before the
    /// continuation exists — is asserted on the state directly in
    /// `ConnectLifecycleTests`.
    func testCancellingAtAnUnchosenInstantAlwaysProducesTheSameOutcome() async {
        for iteration in 0..<200 {
            let factory = FakeSessionFactory()
            let connection = makeConnection(factory)
            let task = Task { () -> Error? in
                do {
                    _ = try await connection.withTransport { _ in 0 }
                    return nil
                } catch {
                    return error
                }
            }
            task.cancel()
            assertCardTransportError(await task.value, .cancelled)

            // Whatever instant it landed on: at most one session was made, and
            // any session that WAS made was invalidated exactly once.
            XCTAssertLessThanOrEqual(factory.sessions.count, 1, "iteration \(iteration)")
            for session in factory.sessions {
                await eventually("a reader session was left up at iteration \(iteration)") {
                    session.invalidationCount == 1
                }
                XCTAssertEqual(session.invalidationCount, 1,
                               "a reader session was taken down twice at iteration \(iteration)")
            }
            // And the slot is free again.
            XCTAssertTrue(connection.beginOperation(), "iteration \(iteration) did not release the slot")
            connection.endOperation()
        }
    }

    // MARK: - Late callbacks across sessions

    /// A connect completion belonging to an ABANDONED session must not tear down
    /// the session that replaced it.
    ///
    /// The teardown used to be identity-blind: it invalidated whichever session
    /// happened to be current. So a late completion from connect #1 — which the
    /// reader delivers whenever it gets round to it — killed connect #2's live
    /// session and failed an operation that had nothing to do with it.
    ///
    /// The ordering is the whole test. The earlier "late callback" test delivers
    /// every stale callback BEFORE the second session exists, so it cannot
    /// observe this at all.
    func testALateConnectCompletionCannotTearDownALaterSession() async throws {
        let factory = FakeSessionFactory()
        let transport = workingTransport()
        let firstDetected = TestGate()
        // Session 1 finds a card and asks to connect — and is never answered.
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            firstDetected.open()
        }
        let connection = makeConnection(factory)
        let delegate = try XCTUnwrap(connection as CardReaderSessionDelegate)

        let first = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await firstDetected.wait()
        let abandoned = try XCTUnwrap(factory.sessions.first)
        XCTAssertTrue(abandoned.isConnectPending, "session 1 should be awaiting a connect")

        // The reader gives up on session 1. The first call ends here.
        delegate.readerSession(abandoned, didInvalidateWith: .userCancelled)
        assertCardTransportError(await first.value, .cancelled)

        // A second operation starts and adopts a NEW session.
        let secondStarted = TestGate()
        factory.onSessionCreated = { _, _ in secondStarted.open() }
        let second = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await secondStarted.wait()
        XCTAssertEqual(factory.sessions.count, 2)
        let live = factory.sessions[1]
        XCTAssertEqual(live.invalidationCount, 0)

        // THE LATE CALLBACK. Session 1's connect finally fails, long after
        // session 1 was abandoned and session 2 became current.
        abandoned.finishConnect(with: TransportError.communicationFailed)

        XCTAssertEqual(live.invalidationCount, 0,
                       "a stale completion from an abandoned session tore down the live one")

        // And session 2 is still usable: it ends on its own terms.
        delegate.readerSession(live, didInvalidateWith: .userCancelled)
        assertCardTransportError(await second.value, .cancelled)
    }

    /// A late SUCCESSFUL completion from an abandoned session must not put its
    /// status message on the session that replaced it.
    ///
    /// The sibling test above covers a late FAILURE and asserts an invalidation
    /// count. A late success took a different path: it called `report(.connected)`,
    /// which addresses WHICHEVER SESSION IS CURRENT, so session #1's "connected"
    /// text landed on session #2's sheet — a user told they were connected by an
    /// operation that had already ended. The resume was guarded; the message was
    /// not.
    func testALateSuccessfulConnectCannotMessageALaterSession() async throws {
        let factory = FakeSessionFactory()
        let transport = workingTransport()
        let firstDetected = TestGate()
        // Session 1 finds a card and asks to connect — and is never answered.
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            firstDetected.open()
        }
        let connection = makeConnection(factory)
        let delegate = try XCTUnwrap(connection as CardReaderSessionDelegate)

        let first = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await firstDetected.wait()
        let abandoned = try XCTUnwrap(factory.sessions.first)
        XCTAssertTrue(abandoned.isConnectPending, "session 1 should be awaiting a connect")

        // The reader gives up on session 1. The first call ends here.
        delegate.readerSession(abandoned, didInvalidateWith: .userCancelled)
        assertCardTransportError(await first.value, .cancelled)

        // A second operation starts and adopts a NEW session, which is waiting
        // for a card of its own.
        let secondStarted = TestGate()
        factory.onSessionCreated = { _, _ in secondStarted.open() }
        let second = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await secondStarted.wait()
        XCTAssertEqual(factory.sessions.count, 2)
        let live = factory.sessions[1]

        // THE LATE SUCCESS. Session 1's connect finally succeeds, long after
        // session 1 was abandoned and session 2 became current.
        abandoned.finishConnect(with: nil)

        XCTAssertFalse(live.events.contains(.alertMessage("connected")),
                       "a stale success put its status message on a live session")
        XCTAssertEqual(live.invalidationCount, 0,
                       "a stale success tore down the live session")
        XCTAssertFalse(live.isConnectPending,
                       "the live session was asked to connect by a stale callback")

        // Session 2 is untouched and ends on its own terms.
        delegate.readerSession(live, didInvalidateWith: .userCancelled)
        assertCardTransportError(await second.value, .cancelled)
    }
}

/// A factory that lets a test act at the instant a session HAS BEEN MADE and
/// HAS NOT BEEN ADOPTED.
///
/// `FakeSessionFactory` cannot reach it: its only hook is played from `begin()`,
/// by which time the connection has adopted the session and attached itself as
/// the delegate. That instant is the one the orphaned-reader defect lived in, so
/// it needs a seam of its own.
final class InterruptingSessionFactory: CardReaderSessionFactory, @unchecked Sendable {
    private let lock = NSLock()
    private var made: [FakeReaderSession] = []
    /// Played from INSIDE `makeSession()`, after the session exists and before
    /// it is returned to the connection.
    ///
    /// Not `@Sendable`, exactly as `FakeSessionFactory.onSessionCreated` is not:
    /// a test hook captures the test's own fixtures, and `CardTransport` is not
    /// `Sendable`. The `@unchecked` conformance on this class covers it, and the
    /// hooks are set once at construction and never mutated.
    private let interrupt: (FakeReaderSession) -> Void
    /// Played from the session's `begin()`, like `FakeSessionFactory`'s hook.
    private let onBegin: ((FakeReaderSession, CardReaderSessionDelegate) -> Void)?

    init(interrupt: @escaping (FakeReaderSession) -> Void,
         onBegin: ((FakeReaderSession, CardReaderSessionDelegate) -> Void)? = nil) {
        self.interrupt = interrupt
        self.onBegin = onBegin
    }

    var isReadingAvailable: Bool { true }

    var sessions: [FakeReaderSession] {
        lock.lock()
        defer { lock.unlock() }
        return made
    }

    func makeSession() -> CardReaderSession? {
        let session = FakeReaderSession()
        session.onBegin = onBegin
        lock.lock()
        made.append(session)
        lock.unlock()
        interrupt(session)
        return session
    }
}
