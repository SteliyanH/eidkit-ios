//
//  CardConnectionTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import os
@testable import EIDKit

/// `DirectCardConnection` is the host path, not a test helper, and a card is a
/// single-session device: two operations interleaved on one tag would corrupt
/// the secure-messaging send-sequence counter and the PIN retry counter, and
/// the result would look like a card fault rather than a programming error.
/// These tests hold the refusal that prevents it.
///
/// THEY ALSO HOLD THE SENDABLE CONTRACT, and that is why this file changed.
/// Xcode 26.3 rejected the `Task` capture below — "passing closure as a
/// 'sending' parameter risks causing data races" — where 26.6 accepted it. The
/// first repair swapped an `XCTestExpectation` for a sendable gate and the
/// error simply moved, which was the evidence that the expectation was never
/// the cause. The cause was that `CardConnection` and `CardTransport` were bare
/// `AnyObject` protocols, so a connection could not legally cross a concurrency
/// domain — in a test, or in the host that `docs/HOST-NFC-SESSION.md` tells
/// people to write, which does exactly this with a real tag. Both protocols now
/// refine `Sendable`; there is no `nonisolated(unsafe)` anywhere below, and
/// there must not be one again.
final class CardConnectionTests: XCTestCase {

    private func makeConnection() -> DirectCardConnection {
        DirectCardConnection(transport: ScriptedCardTransport(script: []))
    }

    func testASecondConcurrentWithTransportIsRefused() async throws {
        // A host in Swift 5 language mode reaches this concurrency with a
        // warning at most — two taps, two tasks, one connection — which is why
        // the refusal is in the library rather than in the host's discipline.
        let connection = makeConnection()
        // An AsyncGate rather than an XCTestExpectation: `XCTestExpectation` is
        // not `Sendable`, and this closure is passed to a `Task`, whose
        // parameter is `sending`. The five second hang guard the expectation
        // provided is kept below.
        let entered = AsyncGate()
        let gate = AsyncGate()

        let first = Task { () -> Int in
            try await connection.withTransport { _ in
                entered.open()
                await gate.wait()
                return 7
            }
        }
        // The guard the expectation used to carry: if the first body never
        // runs, fail rather than hang the suite forever.
        let started = await entered.wait(timeout: .seconds(5))
        XCTAssertTrue(started, "the first body never started")

        do {
            _ = try await connection.withTransport { _ -> Int in
                XCTFail("the second body must not run")
                return 0
            }
            XCTFail("expected the second concurrent operation to be refused")
        } catch let error as TransportError {
            XCTAssertEqual(error, .sessionAlreadyInProgress)
        }

        // The refusal must not disturb the operation already running.
        gate.open()
        let value = try await first.value
        XCTAssertEqual(value, 7)
    }

    /// The regression, reduced to its smallest form.
    ///
    /// This is what a host does: build a connection in one domain, hand it to a
    /// task that runs the operation. It is not an assertion about behaviour —
    /// it is an assertion about the API, and the way it fails is that the suite
    /// stops compiling. Which is what happened on Xcode 26.3.
    func testAConnectionCrossesIntoATask() async throws {
        let connection = makeConnection()
        let value = try await Task {
            try await connection.withTransport { _ in 42 }
        }.value
        XCTAssertEqual(value, 42)
    }

    /// Pins the Sendable contract to the types that owe it.
    ///
    /// Nothing here executes anything interesting; the point is that removing
    /// `Sendable` from any of these declarations makes the TEST TARGET FAIL TO
    /// BUILD, naming the type, instead of failing months later in somebody's
    /// application on a compiler this machine cannot run. The list is the
    /// contract recorded in `docs/API-NAMES.md`, and the two change together.
    func testTheSendableContractIsPinned() {
        requireSendable((any CardConnection).self)
        requireSendable((any CardTransport).self)
        requireSendable((any CardTransportWrapper).self)
        requireSendable(DirectCardConnection.self)
        requireSendable(EIDReader.self)
        requireSendable(SecureMessagingWrapper.self)
        requireSendable(RecordingWrapper.self)
        requireSendable(ReplayTransport.self)
        requireSendable(GetResponseWrapper.self)
        requireSendable(ExtendedLengthAdapter.self)
        requireSendable(WrongLengthRetryWrapper.self)
        requireSendable(LoggingWrapper.self)
        #if canImport(CoreNFC) && !os(macOS)
        requireSendable(NFCCardTransport.self)
        #endif
    }

    func testTheSlotIsReleasedAfterTheOperationCompletes() async throws {
        let connection = makeConnection()
        let first = try await connection.withTransport { _ in 1 }
        let second = try await connection.withTransport { _ in 2 }
        XCTAssertEqual([first, second], [1, 2])
    }

    func testTheSlotIsReleasedWhenTheBodyThrows() async throws {
        let connection = makeConnection()
        struct HostFailure: Error {}

        do {
            _ = try await connection.withTransport { _ -> Int in throw HostFailure() }
            XCTFail("expected the host's error to reach the caller")
        } catch is HostFailure {
            // The body's error belongs to the caller and arrives unchanged.
        }

        // A connection wedged by a failed operation would need the host to
        // rebuild it after every wrong PIN.
        let value = try await connection.withTransport { _ in 3 }
        XCTAssertEqual(value, 3)
    }

    func testReportedStatusesAreRecordedInOrder() {
        let connection = makeConnection()
        connection.report(.establishingSecureChannel)
        connection.report(.running(operation: "signChallenge"))
        XCTAssertEqual(connection.statuses, [.establishingSecureChannel, .running(operation: "signChallenge")])
    }
}

/// Fails to compile if `T` is not `Sendable`. Has no runtime meaning.
private func requireSendable<T: Sendable>(_: T.Type) {}

/// Holds a body open until the test releases it.
///
/// Every piece of mutable state is inside the lock's own generic parameter, so
/// this class stores nothing but immutable sendable values and its `Sendable`
/// conformance is CHECKED — there is no `@unchecked` here, for the same reason
/// there is none on `DirectCardConnection`. Continuations are resumed after the
/// lock is released, never under it.
private final class AsyncGate: Sendable {
    private struct State {
        var isOpen = false
        var waiters: [CheckedContinuation<Void, Never>] = []
    }
    private let state = OSAllocatedUnfairLock(initialState: State())

    func wait() async {
        await withCheckedContinuation { continuation in
            let alreadyOpen = state.withLock { state -> Bool in
                if state.isOpen { return true }
                state.waiters.append(continuation)
                return false
            }
            if alreadyOpen { continuation.resume() }
        }
    }

    /// Waits, but never forever. Returns false if the gate did not open in time.
    func wait(timeout: Duration) async -> Bool {
        await withTaskGroup(of: Bool.self) { group in
            group.addTask { await self.wait(); return true }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
    }

    func open() {
        let pending = state.withLock { state -> [CheckedContinuation<Void, Never>] in
            state.isOpen = true
            let waiters = state.waiters
            state.waiters = []
            return waiters
        }
        pending.forEach { $0.resume() }
    }
}
