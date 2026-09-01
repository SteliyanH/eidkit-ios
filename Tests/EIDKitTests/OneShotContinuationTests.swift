//
//  OneShotContinuationTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Proves the property `NFCCardConnection` depends on and cannot demonstrate
/// itself.
///
/// The reader connection cannot be exercised here: `NFCTagReaderSession` cannot
/// be constructed on a simulator, so its delegate methods cannot be called and
/// the racing callbacks that make this hard cannot be staged. What CAN be
/// staged is the object those callbacks all funnel through.
///
/// `NFCCardConnection` has seven `resume` sites. SIX are
/// `pending.claim()?.resume(...)` — four in `didDetect`, one in
/// `didInvalidateWithError`, one in `connect()` — so the number of times a
/// connect is resumed is the number of times `claim()` returns non-nil, and
/// that is what these tests measure. The SEVENTH is the one case where
/// `install(_:)` came back refused and the caller therefore still owns its
/// own continuation; the test named for that case covers exactly it.
///
/// A `CheckedContinuation` resumed twice traps and takes the process with it.
/// These tests race real continuations, not mocks, so a regression here does
/// not fail an assertion — it crashes the test run, which is the loudest
/// failure available and the appropriate one.
final class OneShotContinuationTests: XCTestCase {

    /// Counts winners without being the race it is measuring.
    private actor Winners {
        private(set) var count = 0
        func record() { count += 1 }
    }

    /// Eight claimants, three hundred times, one continuation each.
    ///
    /// This is the field case: presenting two cards makes CoreNFC call
    /// `didDetect` AND `didInvalidateWithError` for a single connect, and a tag
    /// that drops mid-connect makes the `connect(to:)` completion handler race
    /// the invalidation callback. Eight is more claimants than the connection
    /// has paths, on purpose.
    func testExactlyOneOfManyRacingClaimantsResumesTheContinuation() async throws {
        for _ in 0..<300 {
            let box = OneShotContinuation<Int>()
            let winners = Winners()

            async let resumed: Int = withCheckedThrowingContinuation { continuation in
                XCTAssertTrue(box.install(continuation), "the first install must be accepted")
            }
            // The child task above has to reach `install` before the claimants
            // run, or this is a different test. Spinning on `isPending` is the
            // whole handshake; if install never happened the test hangs and
            // XCTest reports it, which is also a correct outcome.
            while !box.isPending {
                await Task.yield()
            }

            await withTaskGroup(of: Void.self) { group in
                for claimant in 0..<8 {
                    group.addTask {
                        if let continuation = box.claim() {
                            await winners.record()
                            continuation.resume(returning: claimant)
                        }
                    }
                }
            }

            let value = try await resumed
            XCTAssertTrue((0..<8).contains(value))
            let count = await winners.count
            XCTAssertEqual(count, 1, "exactly one claimant may resume the continuation")
        }
    }

    /// The other half of "exactly once": it must also be AT LEAST once.
    ///
    /// Every claim after the first returns nil, so a connection that resumed
    /// only on a non-nil claim would leave its caller hung if the first claim
    /// were somehow lost. It cannot be: the first claim is the one that takes
    /// the continuation out.
    func testEveryClaimAfterTheFirstReturnsNil() async throws {
        let box = OneShotContinuation<Int>()
        async let resumed: Int = withCheckedThrowingContinuation { continuation in
            XCTAssertTrue(box.install(continuation))
        }
        while !box.isPending {
            await Task.yield()
        }

        let first = box.claim()
        XCTAssertNotNil(first)
        XCTAssertNil(box.claim())
        XCTAssertNil(box.claim())
        XCTAssertNil(box.claim())

        first?.resume(returning: 7)
        let value = try await resumed
        XCTAssertEqual(value, 7)
    }

    /// A claim that somehow arrives before the install must not swallow it.
    ///
    /// The box refuses the late install and says so, and the caller — which
    /// still owns its continuation — resumes it itself. The awaiting task
    /// completes either way. This is the ordering assumption `connect()` is
    /// built on, tested rather than asserted, because the cost of being wrong
    /// about it is a task parked forever.
    func testAClaimBeforeInstallRefusesTheInstallRatherThanHanging() async {
        let box = OneShotContinuation<Int>()
        XCTAssertNil(box.claim(), "there is nothing to claim yet")

        do {
            _ = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Int, Error>) in
                XCTAssertFalse(box.install(continuation), "an install after a claim must be refused")
                continuation.resume(throwing: TransportError.sessionAlreadyInProgress)
            }
            XCTFail("expected the caller's own resume to surface")
        } catch {
            XCTAssertEqual(error as? TransportError, .sessionAlreadyInProgress)
        }
    }

    /// A second connect while one is in flight is refused, not silently
    /// substituted. The previous implementation kept one continuation slot and
    /// overwrote it, orphaning the first caller forever.
    func testASecondInstallIsRefusedWhileTheFirstIsPending() async throws {
        let box = OneShotContinuation<Int>()
        async let resumed: Int = withCheckedThrowingContinuation { continuation in
            XCTAssertTrue(box.install(continuation))
        }
        while !box.isPending {
            await Task.yield()
        }

        // A real second continuation, offered to a box that already has one.
        // It must come back refused, leaving this caller to resume it — which
        // is exactly what `connect()` does when it turns a refusal into
        // `TransportError.sessionAlreadyInProgress`.
        do {
            _ = try await withCheckedThrowingContinuation { (second: CheckedContinuation<Int, Error>) in
                XCTAssertFalse(box.install(second), "a second install must be refused while one is pending")
                second.resume(throwing: TransportError.sessionAlreadyInProgress)
            }
            XCTFail("expected the refused install to surface as an error")
        } catch {
            XCTAssertEqual(error as? TransportError, .sessionAlreadyInProgress)
        }

        // The first connect is untouched by the refusal and still completes.
        box.claim()?.resume(returning: 1)
        let value = try await resumed
        XCTAssertEqual(value, 1)
    }

    /// `isPending` is what tells "a connect is in flight" from "the last one
    /// finished", which is the gate on starting a new reader session.
    func testIsPendingTracksTheInstalledContinuation() async throws {
        let box = OneShotContinuation<Int>()
        XCTAssertFalse(box.isPending)

        async let resumed: Int = withCheckedThrowingContinuation { continuation in
            XCTAssertTrue(box.install(continuation))
        }
        while !box.isPending {
            await Task.yield()
        }
        XCTAssertTrue(box.isPending)

        box.claim()?.resume(returning: 3)
        XCTAssertFalse(box.isPending)
        _ = try await resumed
    }

    /// The box is single-use. `NFCCardConnection` makes a NEW one per connect
    /// rather than resetting this one, so a callback arriving late from a
    /// finished session cannot reach the connect that replaced it.
    func testTheBoxIsSingleUse() async throws {
        let box = OneShotContinuation<Int>()
        async let resumed: Int = withCheckedThrowingContinuation { continuation in
            XCTAssertTrue(box.install(continuation))
        }
        while !box.isPending {
            await Task.yield()
        }
        box.claim()?.resume(returning: 5)
        _ = try await resumed

        XCTAssertFalse(box.isPending)
        XCTAssertNil(box.claim())

        // And it will not adopt a new continuation either: a box that has been
        // claimed stays claimed.
        do {
            _ = try await withCheckedThrowingContinuation { (later: CheckedContinuation<Int, Error>) in
                XCTAssertFalse(box.install(later), "a claimed box must not be reused")
                later.resume(throwing: TransportError.sessionAlreadyInProgress)
            }
            XCTFail("expected the refused install to surface as an error")
        } catch {
            XCTAssertEqual(error as? TransportError, .sessionAlreadyInProgress)
        }
    }
}
