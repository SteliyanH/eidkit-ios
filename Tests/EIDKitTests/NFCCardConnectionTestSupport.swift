//
//  NFCCardConnectionTestSupport.swift
//  EIDKitTests
//
//  Helpers shared by the two NFCCardConnection suites: the one that exercises
//  the seven delegate paths, and the one that exercises the operation lifecycle.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Base case carrying the fixtures both NFCCardConnection suites need.
class NFCCardConnectionTestCase: XCTestCase {

    // MARK: - Helpers

    /// Takes the PROTOCOL, not `FakeSessionFactory`: reaching the instant
    /// between making a session and adopting it needs a factory with a hook of
    /// its own, and it is still the same connection under test.
    func makeConnection(_ factory: CardReaderSessionFactory) -> NFCCardConnection {
        NFCCardConnection(sessionFactory: factory) { status in
            switch status {
            case .waitingForCard: return "waiting"
            case .connected: return "connected"
            case .success: return "done"
            case .failed: return "failed"
            default: return nil
            }
        }
    }

    func workingTransport() -> CardTransport {
        ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x90, sw2: 0x00))
        ])
    }

    /// Runs `withTransport` and returns what it threw, or nil when it returned.
    func failure(of connection: NFCCardConnection) async -> Error? {
        do {
            _ = try await connection.withTransport { _ in 0 }
            return nil
        } catch {
            return error
        }
    }

    /// Waits, briefly, for something the runtime promises will happen but does
    /// not promise WHEN.
    ///
    /// NOT a courtesy, and used in exactly one situation: cancellation arriving
    /// between `makeSession()` returning and the session being adopted resumes
    /// the awaiting task FIRST — the cancellation handler cannot end a session
    /// it has never seen — and the connect closure ends the orphan immediately
    /// afterwards, on its own thread. Those two run concurrently. Asserting the
    /// teardown the instant `task.value` returns would be asserting an ordering
    /// nothing guarantees: it would pass on this machine and flake on a busier
    /// one, which is worse than not asserting it.
    ///
    /// Everything else in these suites is asserted without waiting, because
    /// every other path tears the session down BEFORE it resumes.
    func eventually(_ description: String,
                    within seconds: Double = 2,
                    file: StaticString = #filePath,
                    line: UInt = #line,
                    _ condition: () -> Bool) async {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return }
            try? await Task.sleep(nanoseconds: 2_000_000)
        }
        XCTAssertTrue(condition(), description, file: file, line: line)
    }

    /// THE TAXONOMY, PINNED. Asserts the error is EXACTLY
    /// `CardError.transport(expected)` — and is NOT a bare `TransportError`.
    ///
    /// Both directions are asserted, and that is the point of the helper. One
    /// that accepts either spelling cannot detect a drift between them, which is
    /// how the class came to throw one spelling on its immediate failures and
    /// the other from its delegate paths without any test noticing. Which paths
    /// throw which is documented on `withTransport` and in
    /// `docs/API-NAMES.md` §2.1, and each path below names its own.
    func assertCardTransportError(_ error: Error?,
                                  _ expected: TransportError,
                                  file: StaticString = #filePath,
                                  line: UInt = #line) {
        guard let error else {
            XCTFail("expected CardError.transport(\(expected)), but the call succeeded",
                    file: file, line: line)
            return
        }
        XCTAssertEqual(error as? CardError, .transport(expected),
                       "expected CardError.transport(\(expected)), got \(error)",
                       file: file, line: line)
        XCTAssertNil(error as? TransportError,
                     "this path must throw CardError.transport, not a bare TransportError",
                     file: file, line: line)
    }

    /// Asserts the error is EXACTLY a bare `TransportError` — and is NOT
    /// wrapped in `CardError.transport`.
    ///
    /// The three paths that fail before any reader session can deliver a
    /// callback throw the bare value, and have since the class was written.
    /// Widening them would change the value a host already catches.
    func assertBareTransportError(_ error: Error?,
                                  _ expected: TransportError,
                                  file: StaticString = #filePath,
                                  line: UInt = #line) {
        guard let error else {
            XCTFail("expected TransportError.\(expected), but the call succeeded",
                    file: file, line: line)
            return
        }
        XCTAssertEqual(error as? TransportError, expected,
                       "expected a bare TransportError.\(expected), got \(error)",
                       file: file, line: line)
        XCTAssertNil(error as? CardError,
                     "this path must throw a bare TransportError, not CardError.transport",
                     file: file, line: line)
    }
}
