//
//  ConnectLifecycleTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// The transition table of `ConnectLifecycle`, executed one transition at a
/// time.
///
/// ## Why this suite exists AND the connection suites also exist
///
/// Cancellation arrives at an instant nobody chooses. Some of those instants can
/// be produced through the reader seam and are exercised end to end in
/// `NFCCardConnectionLifecycleTests`; some cannot be produced at all, because
/// there is no injection point between two adjacent statements inside
/// `connect()`. THE ONE THAT CANNOT is cancellation arriving before the
/// continuation has been installed: the only way to reach it through the public
/// surface is to cancel a task that has not started yet and hope, which is a
/// test that sometimes covers what it claims.
///
/// So that instant is asserted here, on the state itself, deliberately — the
/// same call that was made last round for the in-flight claim. Every test below
/// names the instant it stands for.
///
/// Each test installs a REAL `CheckedContinuation` on a REAL suspended task, so
/// the two failure modes are both caught by running: resuming twice traps the
/// process, and never resuming hangs the test rather than passing it.
final class ConnectLifecycleTests: XCTestCase {

    /// The harness left a continuation behind. Never expected; see
    /// `withInstalledContinuation`.
    private struct HarnessSweptTheContinuation: Error {}

    // MARK: - Helpers

    private func makeTransport() -> CardTransport {
        ScriptedCardTransport(script: [.init(response: success([]))])
    }

    /// Runs `body` with a real continuation installed in a fresh lifecycle that
    /// has already claimed its slot, and returns what the continuation was
    /// resumed with — nil when it was resumed with a transport.
    ///
    /// `body` performs the transitions under test and resumes what they hand
    /// back. It asserts on `phase` INSIDE the closure, because the sweep below
    /// would otherwise disturb what it is looking at.
    private func withInstalledContinuation(
        _ lifecycle: ConnectLifecycle,
        _ body: (ConnectLifecycle, ConnectLifecycle.Continuation) -> Void
    ) async -> Error? {
        XCTAssertTrue(lifecycle.claim(), "the fresh lifecycle refused to be claimed")
        do {
            _ = try await withCheckedThrowingContinuation { (continuation: ConnectLifecycle.Continuation) in
                XCTAssertTrue(lifecycle.install(continuation), "install refused a freshly claimed lifecycle")
                body(lifecycle, continuation)
                // A body that resumed nothing would HANG the suite instead of
                // failing it, so anything left installed is swept and reported.
                if case .connecting = lifecycle.phase {
                    XCTFail("the transition under test left the continuation installed")
                    lifecycle.takeForAbandonment().continuation?
                        .resume(throwing: HarnessSweptTheContinuation())
                }
            }
            return nil
        } catch {
            return error
        }
    }

    // MARK: - The slot

    func testTheSlotAdmitsOneCallAtATimeAndIsReleasedAtTheEnd() {
        let lifecycle = ConnectLifecycle()
        XCTAssertEqual(lifecycle.phase, .idle)
        XCTAssertTrue(lifecycle.claim())
        XCTAssertEqual(lifecycle.phase, .claimed)
        XCTAssertFalse(lifecycle.claim(), "a second call was admitted while the first held the slot")
        XCTAssertNil(lifecycle.release())
        XCTAssertEqual(lifecycle.phase, .idle)
        XCTAssertTrue(lifecycle.claim(), "the slot was not released")
    }

    /// THE SWEEP. A session that no path took away is still ended.
    ///
    /// This is the backstop that makes "no session outlives the operation that
    /// created it" a property of the type rather than of an argument that every
    /// path was covered.
    func testReleasingTheSlotHandsBackASessionNoTransitionTook() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, continuation in
            XCTAssertTrue(lifecycle.adopt(session))
            // Nobody takes the session. The slot is released anyway.
            XCTAssertTrue(lifecycle.release() === session)
            XCTAssertEqual(lifecycle.phase, .idle)
            continuation.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    // MARK: - Cancellation, instant by instant

    /// INSTANT 1: before the continuation exists.
    ///
    /// UNREACHABLE THROUGH THE PUBLIC SURFACE, and asserted here on the state
    /// instead. There is no injection point between claiming the slot and
    /// installing the continuation; a test that cancels a task which has not
    /// started yet may or may not land here, and one that claims to cover this
    /// by doing so would be claiming more than it knows.
    ///
    /// The requirement is that the install is REFUSED, because the caller still
    /// owns its continuation at that point and must resume it itself. An install
    /// that succeeded here would park a task on a continuation that nothing will
    /// ever come back for: a zero-resume path, as bad as a double resume.
    func testCancellationBeforeTheContinuationExistsMakesTheInstallRefuseIt() async {
        let lifecycle = ConnectLifecycle()
        XCTAssertTrue(lifecycle.claim())

        let taken = lifecycle.takeForAbandonment()
        XCTAssertNil(taken.continuation, "there was nothing installed to take")
        XCTAssertNil(taken.session, "there was no session to take")
        XCTAssertEqual(lifecycle.phase, .spent)

        var installed = true
        var outcome: Error?
        do {
            _ = try await withCheckedThrowingContinuation { (continuation: ConnectLifecycle.Continuation) in
                installed = lifecycle.install(continuation)
                // Refused, so this caller still owns it and resumes it itself —
                // exactly as `beginConnect(with:)` does.
                continuation.resume(throwing: CardError.transport(.cancelled))
            }
        } catch {
            outcome = error
        }
        XCTAssertFalse(installed, "a cancelled operation adopted a continuation nothing would resume")
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    /// INSTANT 2: after the continuation is installed, before a session has been
    /// adopted — i.e. while `makeSession()` is still running or has just
    /// returned.
    ///
    /// THIS IS THE ORPHAN. The continuation must be taken, no session may be
    /// handed back for teardown because none is known yet, and the subsequent
    /// `adopt` MUST FAIL so that the caller — the only thing holding the session
    /// it just made — ends it instead of attaching a delegate and calling
    /// `begin()` on a reader the operation no longer owns.
    func testCancellationBetweenInstallingAndAdoptingRefusesTheAdopt() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertEqual(lifecycle.phase, .connecting(hasSession: false))

            let taken = lifecycle.takeForAbandonment()
            XCTAssertNotNil(taken.continuation, "cancellation did not take the continuation")
            XCTAssertNil(taken.session, "there was no session to take at this instant")
            XCTAssertEqual(lifecycle.phase, .spent)

            XCTAssertFalse(lifecycle.adopt(session),
                           "a cancelled operation adopted a session, orphaning the reader")
            XCTAssertNil(lifecycle.currentSession)
            taken.continuation?.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    /// INSTANT 3: after the session has been adopted, while the connect is still
    /// waiting for a card.
    ///
    /// The continuation and the session leave in ONE transition. That is the
    /// whole requirement: there is no instant at which the continuation has been
    /// resumed while the session it owned is still reachable from the lifecycle.
    func testCancellationAfterAdoptingTakesTheContinuationAndTheSessionTogether() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(session))
            XCTAssertEqual(lifecycle.phase, .connecting(hasSession: true))

            let taken = lifecycle.takeForAbandonment()
            XCTAssertNotNil(taken.continuation)
            XCTAssertTrue(taken.session === session, "the session did not leave with the continuation")
            XCTAssertNil(lifecycle.currentSession, "the session was still reachable after the resume")
            XCTAssertEqual(lifecycle.phase, .spent)
            taken.continuation?.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    /// INSTANT 4: after the connect was resumed with a transport and the body is
    /// running.
    ///
    /// Nothing is left to resume, so the reader is taken down and the operation
    /// carries on — its own teardown then finds nothing, which is correct rather
    /// than a second invalidation.
    func testCancellationWhileTheBodyRunsTakesTheReaderAndNothingElse() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        // `nonisolated(unsafe)` for the same reason the production code needs
        // it at the resume: `CardTransport` is not `Sendable`, and this hands
        // one from here into the suspended task. Nothing else touches it.
        nonisolated(unsafe) let transport = makeTransport()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(session))
            guard let continuation = lifecycle.takeForCard(on: session) else {
                return XCTFail("the card did not complete the connect")
            }
            XCTAssertEqual(lifecycle.phase, .running(hasSession: true))

            let taken = lifecycle.takeForAbandonment()
            XCTAssertNil(taken.continuation, "there was nothing left to resume")
            XCTAssertTrue(taken.session === session)
            XCTAssertEqual(lifecycle.phase, .running(hasSession: false))
            XCTAssertNil(lifecycle.takeForFinish(), "the operation's own teardown invalidated it twice")

            continuation.resume(returning: transport)
        }
        XCTAssertNil(outcome, "the body should have been handed the transport")
    }

    /// INSTANT 5: after everything has already been taken. Idempotent.
    func testCancellationAfterTheOperationIsOverTakesNothing() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(session))
            let first = lifecycle.takeForAbandonment()
            let second = lifecycle.takeForAbandonment()
            XCTAssertNil(second.continuation, "a second cancellation produced a second resume")
            XCTAssertNil(second.session, "a second cancellation produced a second teardown")
            XCTAssertEqual(lifecycle.phase, .spent)
            first.continuation?.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    /// A cancellation aimed at a connection with no operation running must not
    /// wedge it. `spent` refuses new claims; `idle` must stay `idle`.
    func testAbandoningAnIdleLifecycleLeavesItClaimable() {
        let lifecycle = ConnectLifecycle()
        let taken = lifecycle.takeForAbandonment()
        XCTAssertNil(taken.continuation)
        XCTAssertNil(taken.session)
        XCTAssertEqual(lifecycle.phase, .idle)
        XCTAssertTrue(lifecycle.claim(), "a stray cancellation wedged an idle connection")
    }

    // MARK: - THE INVARIANT, over every transition that can resume

    /// NO TRANSITION HANDS BACK A CONTINUATION WHILE THE SESSION IT OWNED IS
    /// STILL REACHABLE.
    ///
    /// Stated over every transition that can end a wait, on the state itself.
    /// This is the property both cancellation defects violated, and it is
    /// asserted here rather than argued in a comment.
    func testEveryTransitionThatResumesAlsoDetachesTheSession() async {
        let takes: [(String, (ConnectLifecycle, FakeReaderSession) -> ConnectLifecycle.Resolution?)] = [
            ("failure", { $0.takeForFailure(of: $1) }),
            ("the reader ending the session", { $0.takeForReaderEnd(of: $1) }),
            ("abandonment", { lifecycle, _ in lifecycle.takeForAbandonment() })
        ]
        for (label, take) in takes {
            let lifecycle = ConnectLifecycle()
            let session = FakeReaderSession()
            let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
                XCTAssertTrue(lifecycle.adopt(session))
                guard let resolution = take(lifecycle, session) else {
                    return XCTFail("\(label) took nothing from a live connect")
                }
                XCTAssertNotNil(resolution.continuation, "\(label) resumed nothing")
                XCTAssertNil(lifecycle.currentSession,
                             "after \(label) the session was still reachable from the lifecycle")
                XCTAssertNil(lifecycle.takeForFinish(),
                             "after \(label) the session could still be taken a second time")
                resolution.continuation?.resume(throwing: CardError.transport(.communicationFailed))
            }
            XCTAssertEqual(outcome as? CardError, .transport(.communicationFailed), label)
        }
    }

    /// The reader ended the session itself, so it is FORGOTTEN rather than
    /// handed back: telling a dead reader to die is what the previous
    /// implementation reported to the caller as a user cancellation.
    func testTheReaderEndingTheSessionDoesNotHandItBackForTeardown() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(session))
            guard let resolution = lifecycle.takeForReaderEnd(of: session) else {
                return XCTFail("the reader's own invalidation took nothing")
            }
            XCTAssertNotNil(resolution.continuation)
            XCTAssertNil(resolution.session, "a session the reader already ended was handed back to be ended")
            resolution.continuation?.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    // MARK: - Identity

    /// Every take is matched against the session it names. A callback from an
    /// abandoned session must move nothing.
    func testTakesForAForeignSessionChangeNothing() async {
        let lifecycle = ConnectLifecycle()
        let mine = FakeReaderSession()
        let foreign = FakeReaderSession()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(mine))
            XCTAssertNil(lifecycle.takeForFailure(of: foreign))
            XCTAssertNil(lifecycle.takeForReaderEnd(of: foreign))
            XCTAssertNil(lifecycle.takeForCard(on: foreign))
            XCTAssertFalse(lifecycle.isAwaitingCard(on: foreign))
            XCTAssertTrue(lifecycle.isAwaitingCard(on: mine))
            XCTAssertEqual(lifecycle.phase, .connecting(hasSession: true),
                           "a foreign session moved the operation")

            lifecycle.takeForAbandonment().continuation?.resume(throwing: CardError.transport(.cancelled))
        }
        XCTAssertEqual(outcome as? CardError, .transport(.cancelled))
    }

    /// The success path is the one transition that does NOT detach the session:
    /// the body is about to run against it, and the operation goes on owning it
    /// until it finishes.
    func testTheCardArrivingKeepsTheSessionForTheBody() async {
        let lifecycle = ConnectLifecycle()
        let session = FakeReaderSession()
        // `nonisolated(unsafe)` for the same reason the production code needs
        // it at the resume: `CardTransport` is not `Sendable`, and this hands
        // one from here into the suspended task. Nothing else touches it.
        nonisolated(unsafe) let transport = makeTransport()
        let outcome = await withInstalledContinuation(lifecycle) { lifecycle, _ in
            XCTAssertTrue(lifecycle.adopt(session))
            guard let continuation = lifecycle.takeForCard(on: session) else {
                return XCTFail("the card did not complete the connect")
            }
            XCTAssertTrue(lifecycle.currentSession === session,
                          "the body was left with no session to report progress on")
            XCTAssertNil(lifecycle.takeForCard(on: session), "a second completion resumed a second time")
            XCTAssertTrue(lifecycle.takeForFinish() === session)
            XCTAssertEqual(lifecycle.phase, .spent)
            continuation.resume(returning: transport)
        }
        XCTAssertNil(outcome)
    }
}
