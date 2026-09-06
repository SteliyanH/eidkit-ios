//
//  CardConnectionTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// `DirectCardConnection` is the host path, not a test helper, and a card is a
/// single-session device: two operations interleaved on one tag would corrupt
/// the secure-messaging send-sequence counter and the PIN retry counter, and
/// the result would look like a card fault rather than a programming error.
/// These tests hold the refusal that prevents it.
final class CardConnectionTests: XCTestCase {

    private func makeConnection() -> DirectCardConnection {
        DirectCardConnection(transport: ScriptedCardTransport(script: []))
    }

    func testASecondConcurrentWithTransportIsRefused() async throws {
        // A host in Swift 5 language mode reaches this concurrency with a
        // warning at most — two taps, two tasks, one connection — which is why
        // the refusal is in the library rather than in the host's discipline.
        nonisolated(unsafe) let connection = makeConnection()
        // AN AsyncGate RATHER THAN AN XCTestExpectation, because this closure is
        // passed to a Task. Xcode 26.3's compiler treats that as a `sending`
        // parameter and rejects the capture of a non-Sendable expectation;
        // 26.6 accepts it. CI caught what this machine could not. The five
        // second hang guard the expectation provided is kept below.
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

/// Holds a body open until the test releases it.
///
/// Every mutation is under the lock, which is what `@unchecked Sendable`
/// asserts here.
private final class AsyncGate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            if isOpen {
                lock.unlock()
                continuation.resume()
            } else {
                waiters.append(continuation)
                lock.unlock()
            }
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
        lock.lock()
        isOpen = true
        let pending = waiters
        waiters = []
        lock.unlock()
        pending.forEach { $0.resume() }
    }
}
