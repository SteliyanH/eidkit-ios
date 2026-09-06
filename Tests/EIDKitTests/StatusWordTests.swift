//
//  StatusWordTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// The typed-error rework, tested at the point that matters: no code path may
/// need an error's TEXT to decide what to do next.
@Suite
struct StatusWordTests {

    private func table(_ entries: [(String, StatusWordMapping)] = []) -> StatusWordTable {
        StatusWordTable(profileEntries: entries.compactMap { pattern, mapping in
            StatusWordPattern(pattern).map { ($0, mapping) }
        })
    }

    @Test
    func retryCounterIsRecoveredFromTheWildcardNibble() {
        let table = table()
        #expect(table.error(for: StatusWord(0x63C2)) == .wrongPin(attemptsLeft: 2))
        #expect(table.error(for: StatusWord(0x63C1)) == .wrongPin(attemptsLeft: 1))
        #expect(table.error(for: StatusWord(0x63C0)) == .wrongPin(attemptsLeft: 0))
    }

    @Test
    func genericISOMappings() {
        let table = table()
        #expect(table.error(for: StatusWord(0x6983)) == .authenticationMethodBlocked)
        #expect(table.error(for: StatusWord(0x6985)) == .conditionsOfUseNotSatisfied)
        #expect(table.error(for: StatusWord(0x6982)) == .securityStatusNotSatisfied)
        #expect(table.error(for: StatusWord(0x6A82)) == .fileNotFound)
        #expect(table.error(for: StatusWord(0x6300)) == .verificationFailed)
    }

    @Test
    func successIsNotAnError() {
        #expect(table().error(for: .success) == nil)
    }

    @Test
    func unmappedStatusWordSurfacesAsItself() {
        // Never as a sentence, and never as "unknown". The caller gets the
        // bytes and can decide.
        #expect(table().error(for: StatusWord(0x6F00)) == .unexpectedStatusWord(StatusWord(0x6F00)))
    }

    @Test
    func profileCanGiveAStatusWordACardSpecificMeaning() {
        // The mechanism that keeps card knowledge out of the library: the
        // profile names the meaning, and the library carries it opaquely.
        let table = table([("6F01", .custom(name: "EXAMPLE_CARD_ASLEEP"))])
        #expect(table.error(for: StatusWord(0x6F01)) ==
                       .profileDefined(name: "EXAMPLE_CARD_ASLEEP", statusWord: StatusWord(0x6F01)))
    }

    @Test
    func profileEntryOverridesTheGenericMeaning() {
        let table = table([("6A82", .custom(name: "EXAMPLE_SLOT_EMPTY"))])
        #expect(table.error(for: StatusWord(0x6A82)) ==
                       .profileDefined(name: "EXAMPLE_SLOT_EMPTY", statusWord: StatusWord(0x6A82)))
    }

    @Test
    func anExactPatternBeatsAWildcardOne() {
        let table = table([("63C0", .known(.authenticationMethodBlocked))])
        #expect(table.error(for: StatusWord(0x63C0)) == .authenticationMethodBlocked)
        #expect(table.error(for: StatusWord(0x63C3)) == .wrongPin(attemptsLeft: 3))
    }

    @Test
    func patternValidation() {
        #expect(StatusWordPattern("63C") == nil)
        #expect(StatusWordPattern("63C22") == nil)
        #expect(StatusWordPattern("63CZ") == nil)
        #expect(StatusWordPattern("????") != nil)
        #expect(StatusWordPattern("63C?")?.specificity == 3)
    }
}
