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

    func makeConnection(_ factory: FakeSessionFactory) -> NFCCardConnection {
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

    /// Every failure this class raises must be EXACTLY `CardError.transport`.
    ///
    /// This helper used to accept a bare `TransportError` as well, which is
    /// precisely why it could not detect that the class was throwing one
    /// spelling on its immediate failures and the other from its delegate
    /// paths. An assertion that accepts both spellings cannot catch a drift
    /// between them.
    func assertTransportError(_ error: Error?,
                              _ expected: TransportError,
                              file: StaticString = #filePath,
                              line: UInt = #line) {
        guard let error else {
            XCTFail("expected \(expected), but the call succeeded", file: file, line: line)
            return
        }
        XCTAssertEqual(error as? CardError, .transport(expected),
                       "expected CardError.transport(\(expected)), got \(error)",
                       file: file, line: line)
    }
}
