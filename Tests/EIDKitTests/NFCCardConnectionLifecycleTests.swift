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

        assertTransportError(await failure(of: connection), .sessionAlreadyInProgress)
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

        assertTransportError(await task.value, .cancelled)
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
        assertTransportError(await task.value, .cancelled)

        let transport = workingTransport()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            session.finishConnect(with: nil)
        }
        let result = try await connection.withTransport { _ in 99 }
        XCTAssertEqual(result, 99)
        XCTAssertEqual(factory.sessions.count, 2)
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
        assertTransportError(await first.value, .cancelled)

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
        assertTransportError(await second.value, .cancelled)
    }
}
