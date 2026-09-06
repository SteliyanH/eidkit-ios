//
//  StatusWordPattern.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A four-character status word pattern, where `?` matches any nibble.
///
/// `"63C?"` matches the whole verification-failure family and lets the retry
/// counter be recovered from the matched nibble. Patterns are compared
/// most-specific-first so an exact entry always beats a wildcard one.
public struct StatusWordPattern: Hashable, Sendable, CustomStringConvertible {
    private let nibbles: [Character]
    public let description: String

    public init?(_ pattern: String) {
        let upper = pattern.uppercased()
        guard upper.count == 4 else { return nil }
        let characters = Array(upper)
        guard characters.allSatisfy({ $0 == "?" || $0.isHexDigit }) else { return nil }
        self.nibbles = characters
        self.description = upper
    }

    /// How many nibbles are fixed. Higher binds tighter.
    public var specificity: Int {
        nibbles.filter { $0 != "?" }.count
    }

    public func matches(_ statusWord: StatusWord) -> Bool {
        let actual = Array(statusWord.hexString)
        for (index, expected) in nibbles.enumerated() where expected != "?" {
            if actual[index] != expected { return false }
        }
        return true
    }

    /// The value of the last nibble of `statusWord`, used to recover a retry
    /// counter from a pattern such as `"63C?"`.
    public func wildcardNibble(of statusWord: StatusWord) -> Int? {
        guard nibbles[3] == "?" else { return nil }
        return Int(statusWord.sw2 & 0x0F)
    }
}

/// The typed error a status word maps to.
public enum StatusWordMapping: Hashable, Sendable {
    /// One of the errors the library defines. `wrongPin` takes its retry
    /// counter from the pattern's wildcard nibble.
    case known(KnownError)
    /// A card-specific meaning the profile assigns. This is the escape hatch
    /// that keeps reinterpretations of generic ISO status words — such as a
    /// card that answers "file invalidated" to mean "credential never
    /// activated" — out of the library and inside the profile.
    case custom(name: String)

    public enum KnownError: String, Hashable, Sendable, CaseIterable {
        case wrongPin
        case authenticationMethodBlocked
        case conditionsOfUseNotSatisfied
        case securityStatusNotSatisfied
        case fileNotFound
        case verificationFailed
    }
}

/// The profile's status word table, plus the generic ISO 7816-4 fallbacks.
public struct StatusWordTable: Sendable {
    private let entries: [(pattern: StatusWordPattern, mapping: StatusWordMapping)]

    /// The generic ISO 7816-4 meanings, used when the profile says nothing.
    ///
    /// Note what is NOT here: any reinterpretation of a status word for a
    /// particular card. This table carries only the meanings ISO 7816-4 itself
    /// assigns. A card that reads a status word more narrowly than the standard
    /// does says so in its own profile, which overrides an entry below by
    /// listing the same pattern.
    public static let isoDefaults: [(String, StatusWordMapping)] = [
        ("63C?", .known(.wrongPin)),
        // spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
        ("6300", .known(.verificationFailed)),
        ("6982", .known(.securityStatusNotSatisfied)),
        ("6983", .known(.authenticationMethodBlocked)),
        ("6985", .known(.conditionsOfUseNotSatisfied)),
        ("6A82", .known(.fileNotFound))
    ]

    /// - Parameter includeISODefaults: merge in the generic ISO 7816-4 table
    ///   below for every pattern `profileEntries` does not itself cover.
    ///   `false` builds a table that knows ONLY what `profileEntries` says —
    ///   used for the step-local override table `CardSession.transmit`
    ///   builds ad hoc, which must not silently reintroduce the full ISO
    ///   table (and so pre-empt the PROFILE's own table, which is supposed to
    ///   outrank ISO) for every status word the step happens not to mention.
    init(profileEntries: [(StatusWordPattern, StatusWordMapping)], includeISODefaults: Bool = true) {
        var all = profileEntries
        if includeISODefaults {
            let overridden = Set(profileEntries.map { $0.0.description })
            for (pattern, mapping) in Self.isoDefaults {
                guard let parsed = StatusWordPattern(pattern), !overridden.contains(parsed.description) else {
                    continue
                }
                all.append((parsed, mapping))
            }
        }
        // Most specific first, so an exact entry beats a wildcard one and a
        // profile entry beats the ISO default it replaces.
        self.entries = all
            .sorted { $0.0.specificity > $1.0.specificity }
            .map { (pattern: $0.0, mapping: $0.1) }
    }

    /// Maps a status word to a typed error, or nil if it means success.
    public func error(for statusWord: StatusWord) -> CardError? {
        guard !statusWord.isSuccess else { return nil }
        for entry in entries where entry.pattern.matches(statusWord) {
            switch entry.mapping {
            case .known(.wrongPin):
                let attempts = entry.pattern.wildcardNibble(of: statusWord) ?? Int(statusWord.sw2 & 0x0F)
                return .wrongPin(attemptsLeft: attempts)
            case .known(.authenticationMethodBlocked):
                return .authenticationMethodBlocked
            case .known(.conditionsOfUseNotSatisfied):
                return .conditionsOfUseNotSatisfied
            case .known(.securityStatusNotSatisfied):
                return .securityStatusNotSatisfied
            case .known(.fileNotFound):
                return .fileNotFound
            case .known(.verificationFailed):
                return .verificationFailed
            case .custom(let name):
                return .profileDefined(name: name, statusWord: statusWord)
            }
        }
        return .unexpectedStatusWord(statusWord)
    }
}
