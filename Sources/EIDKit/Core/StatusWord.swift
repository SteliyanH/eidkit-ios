//
//  StatusWord.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// An ISO 7816-4 status word — the two trailing bytes of every response APDU.
///
/// Modelled as a value type rather than a pair of loose `UInt8`s so that status
/// words can be compared, switched over and carried inside typed errors without
/// anyone reaching for a string description.
public struct StatusWord: Hashable, Sendable, CustomStringConvertible {
    public let sw1: UInt8
    public let sw2: UInt8

    public init(sw1: UInt8, sw2: UInt8) {
        self.sw1 = sw1
        self.sw2 = sw2
    }

    public init(_ value: UInt16) {
        self.sw1 = UInt8(truncatingIfNeeded: value >> 8)
        self.sw2 = UInt8(truncatingIfNeeded: value)
    }

    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// The status word as a single 16-bit value, e.g. `0x9000`.
    public var value: UInt16 {
        (UInt16(sw1) << 8) | UInt16(sw2)
    }

    /// `90 00` — normal processing.
    public static let success = StatusWord(sw1: 0x90, sw2: 0x00)

    public var isSuccess: Bool { self == StatusWord.success }

    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// `61 xx` — SW2 encodes the number of bytes still available via GET RESPONSE.
    public var hasMoreDataAvailable: Bool { sw1 == 0x61 }

    /// `6C xx` — wrong Le; SW2 encodes the exact length the card expects.
    public var indicatesWrongLength: Bool { sw1 == 0x6C }

    // spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// The uppercase four-digit hexadecimal spelling, e.g. `"9000"`.
    public var hexString: String {
        String(format: "%02X%02X", sw1, sw2)
    }

    public var description: String { hexString }
}
