//
//  ConstantTime.swift
//  EIDKit
//
//  Comparisons whose running time does not depend on the CONTENT of their
//  operands.
//
//  This file exists for one reason: secure messaging verifies a checksum that
//  an attacker in the middle of the contactless link can choose. A comparison
//  that returns early on the first differing byte turns that check into an
//  oracle — an attacker who can measure the rejection time learns the checksum
//  one byte at a time and forges a response in 8 x 256 attempts instead of
//  2^64. `==` on `[UInt8]` is exactly such a comparison.
//
//  SPDX-License-Identifier: MIT
//

import Darwin
import Foundation

/// Compares two byte sequences without leaking, through timing, WHERE they
/// differ.
///
/// The lengths are compared first and in the clear. That is intentional and
/// safe: the length of a data object read off the wire is not a secret, and it
/// is already observable from the response's own length field.
///
/// Backed by `timingsafe_bcmp(3)`, which libSystem provides precisely for this
/// purpose. A hand-rolled accumulating XOR loop would be correct as written but
/// is not contractually protected from an optimiser turning it back into an
/// early exit; `timingsafe_bcmp` is.
public func constantTimeEquals(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
    guard lhs.count == rhs.count else { return false }
    guard !lhs.isEmpty else { return true }
    return lhs.withUnsafeBytes { lhsBuffer in
        rhs.withUnsafeBytes { rhsBuffer in
            timingsafe_bcmp(lhsBuffer.baseAddress, rhsBuffer.baseAddress, lhs.count) == 0
        }
    }
}

/// `constantTimeEquals` over slices, for callers holding a window into a
/// larger buffer.
public func constantTimeEquals(_ lhs: ArraySlice<UInt8>, _ rhs: ArraySlice<UInt8>) -> Bool {
    constantTimeEquals([UInt8](lhs), [UInt8](rhs))
}
