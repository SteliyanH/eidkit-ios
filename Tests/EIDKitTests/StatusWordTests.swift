//
//  StatusWordTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// The typed-error rework, tested at the point that matters: no code path may
/// need an error's TEXT to decide what to do next.
final class StatusWordTests: XCTestCase {

    private func table(_ entries: [(String, StatusWordMapping)] = []) -> StatusWordTable {
        StatusWordTable(profileEntries: entries.compactMap { pattern, mapping in
            StatusWordPattern(pattern).map { ($0, mapping) }
        })
    }

    func testRetryCounterIsRecoveredFromTheWildcardNibble() {
        let table = table()
        XCTAssertEqual(table.error(for: StatusWord(0x63C2)), .wrongPin(attemptsLeft: 2))
        XCTAssertEqual(table.error(for: StatusWord(0x63C1)), .wrongPin(attemptsLeft: 1))
        XCTAssertEqual(table.error(for: StatusWord(0x63C0)), .wrongPin(attemptsLeft: 0))
    }

    func testGenericISOMappings() {
        let table = table()
        XCTAssertEqual(table.error(for: StatusWord(0x6983)), .authenticationMethodBlocked)
        XCTAssertEqual(table.error(for: StatusWord(0x6985)), .conditionsOfUseNotSatisfied)
        XCTAssertEqual(table.error(for: StatusWord(0x6982)), .securityStatusNotSatisfied)
        XCTAssertEqual(table.error(for: StatusWord(0x6A82)), .fileNotFound)
        XCTAssertEqual(table.error(for: StatusWord(0x6300)), .verificationFailed)
    }

    func testSuccessIsNotAnError() {
        XCTAssertNil(table().error(for: .success))
    }

    func testUnmappedStatusWordSurfacesAsItself() {
        // Never as a sentence, and never as "unknown". The caller gets the
        // bytes and can decide.
        XCTAssertEqual(table().error(for: StatusWord(0x6F00)), .unexpectedStatusWord(StatusWord(0x6F00)))
    }

    func testProfileCanGiveAStatusWordACardSpecificMeaning() {
        // The mechanism that keeps card knowledge out of the library: the
        // profile names the meaning, and the library carries it opaquely.
        let table = table([("6F01", .custom(name: "EXAMPLE_CARD_ASLEEP"))])
        XCTAssertEqual(table.error(for: StatusWord(0x6F01)),
                       .profileDefined(name: "EXAMPLE_CARD_ASLEEP", statusWord: StatusWord(0x6F01)))
    }

    func testProfileEntryOverridesTheGenericMeaning() {
        let table = table([("6A82", .custom(name: "EXAMPLE_SLOT_EMPTY"))])
        XCTAssertEqual(table.error(for: StatusWord(0x6A82)),
                       .profileDefined(name: "EXAMPLE_SLOT_EMPTY", statusWord: StatusWord(0x6A82)))
    }

    func testAnExactPatternBeatsAWildcardOne() {
        let table = table([("63C0", .known(.authenticationMethodBlocked))])
        XCTAssertEqual(table.error(for: StatusWord(0x63C0)), .authenticationMethodBlocked)
        XCTAssertEqual(table.error(for: StatusWord(0x63C3)), .wrongPin(attemptsLeft: 3))
    }

    func testPatternValidation() {
        XCTAssertNil(StatusWordPattern("63C"))
        XCTAssertNil(StatusWordPattern("63C22"))
        XCTAssertNil(StatusWordPattern("63CZ"))
        XCTAssertNotNil(StatusWordPattern("????"))
        XCTAssertEqual(StatusWordPattern("63C?")?.specificity, 3)
    }
}
