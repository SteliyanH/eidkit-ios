//
//  Bytes.swift
//  EIDKit
//
//  Byte, hexadecimal and BER-TLV helpers.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils.swift. See NOTICE.
//
//  The arithmetic here is load-bearing for secure messaging and PACE: `pad`,
//  `unpad`, `xor`, `asn1Length`, `toAsn1Length`, `wrapDO` and `unwrapDO` all sit
//  directly in a byte-flow that must not change. Their behaviour on well-formed
//  input is identical to the source. What changed is their behaviour on
//  MALFORMED input: where the source force-unwrapped or ran an index off the
//  end of a buffer, these throw. Every one of those buffers is filled from a
//  card this process does not control, so each removed crash was a remotely
//  triggerable one.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import CryptoTokenKit

// MARK: - Hexadecimal rendering

/// Renders bytes as hexadecimal, either as a plain uppercase string or as a
/// bracketed `0x`-prefixed list for log output.
public func binToHexRep(_ val: [UInt8], asArray: Bool = false) -> String {
    guard asArray else {
        return val.map { String(format: "%02X", $0) }.joined()
    }
    return "[" + val.map { String(format: "0x%02x, ", $0) }.joined() + "]"
}

public func binToHexRep(_ val: UInt8) -> String {
    String(format: "%02X", val)
}

// MARK: - Numeric conversion

/// Folds up to the last eight bytes of `val` into a single unsigned integer,
/// most significant byte first.
///
/// For inputs of eight bytes or fewer this is byte-for-byte the same result the
/// source produced by round-tripping through a hexadecimal string. Inputs
/// longer than eight bytes previously crashed on a force-unwrapped
/// `UInt64(_:radix:)`; they now keep the low-order eight bytes.
public func binToHex(_ val: [UInt8]) -> UInt64 {
    var out: UInt64 = 0
    for byte in val.suffix(8) {
        out = (out << 8) | UInt64(byte)
    }
    return out
}

public func binToHex(_ val: ArraySlice<UInt8>) -> UInt64 {
    binToHex([UInt8](val))
}

public func binToHex(_ val: UInt8) -> Int {
    Int(val)
}

/// Folds bytes into a signed integer, most significant byte first.
public func binToInt(_ val: [UInt8]) -> Int {
    Int(bitPattern: UInt(binToHex(val)))
}

public func binToInt(_ val: ArraySlice<UInt8>) -> Int {
    binToInt([UInt8](val))
}

/// Encodes `data` as either one byte (`pad == 2`) or two bytes (`pad == 4`).
///
/// The source spelled this as `String(format:)` followed by a hexadecimal
/// re-parse whose `UInt8(_:radix:)` was force-unwrapped. The chunking of that
/// re-parse is reproduced exactly, including its behaviour for values wider
/// than the requested padding, so that callers such as secure messaging's
/// length field see identical bytes.
public func intToBin(_ data: Int, pad: Int = 2) -> [UInt8] {
    let width = (pad == 2) ? 2 : 4
    var digits = String(data, radix: 16)
    if digits.count < width {
        digits = String(repeating: "0", count: width - digits.count) + digits
    }
    return hexDigitsToBytes(digits)
}

/// Splits a hexadecimal string into bytes, two characters at a time, with a
/// trailing odd character taken as a single low nibble.
///
/// Non-hexadecimal characters contribute zero. Every call site in this library
/// feeds this function the output of a hexadecimal formatter, so that branch is
/// unreachable — it exists only so the function is total.
func hexDigitsToBytes(_ digits: String) -> [UInt8] {
    let characters = Array(digits)
    var output: [UInt8] = []
    var index = 0
    while index < characters.count {
        if index + 2 <= characters.count {
            output.append(UInt8(String(characters[index..<index + 2]), radix: 16) ?? 0)
        } else {
            output.append(UInt8(String(characters[index]), radix: 16) ?? 0)
        }
        index += 2
    }
    return output
}

// MARK: - Padding

/// spec-cite ISO/IEC 7816-4 10.2.4 padding method 2 — the 0x80 marker and 0x00 fill are the standard's.
/// ISO/IEC 7816-4 padding method 2: append `0x80`, then `0x00` to the block boundary.
public func pad(_ toPad: [UInt8], blockSize: Int) -> [UInt8] {
    var ret = toPad + [0x80]
    while ret.count % blockSize != 0 {
        ret.append(0x00)
    }
    return ret
}

/// Removes ISO/IEC 7816-4 padding method 2.
///
/// The source walked backwards over trailing zero bytes with no lower bound and
/// crashed on an all-zero buffer. That buffer is decrypted card data, so this
/// now throws instead.
public func unpad(_ toUnpad: [UInt8]) throws(CardError) -> [UInt8] {
    var index = toUnpad.count - 1
    while index >= 0 && toUnpad[index] == 0x00 {
        index -= 1
    }
    guard index >= 0 else {
        throw CardError.malformedResponse(reason: "padded block contains no data")
    }
    if toUnpad[index] == 0x80 {
        return [UInt8](toUnpad[0..<index])
    }
    // No padding present.
    return toUnpad
}

// MARK: - Miscellaneous

public func xor(_ lhs: [UInt8], _ rhs: [UInt8]) -> [UInt8] {
    zip(lhs, rhs).map { $0 ^ $1 }
}

public func generateRandomUInt8Array(_ size: Int) -> [UInt8] {
    (0..<size).map { _ in UInt8.random(in: UInt8.min...UInt8.max) }
}

public func intToBytes(val: Int, removePadding: Bool) -> [UInt8] {
    if val == 0 {
        return [0]
    }
    var data = withUnsafeBytes(of: val.bigEndian, Array.init)
    if removePadding, let firstNonZero = data.firstIndex(where: { $0 != 0 }) {
        data = [UInt8](data[firstNonZero...])
    }
    return data
}

extension Array where Element == UInt8 {
    /// Drops trailing `0x00` bytes. Card file reads are zero-filled to the end
    /// of the elementary file.
    public func trimEnd() -> [UInt8] {
        guard let lastSignificant = self.lastIndex(where: { $0 != 0x00 }) else {
            return []
        }
        return [UInt8](self[...lastSignificant])
    }
}

/// The single BER object `data` starts with, cut at the length it declares,
/// when nothing but zero octets follows it; nil when `data` is not shaped that
/// way. Mirrors `leadingEncodedObject` on the Android twin.
///
/// WHY A WHOLE-FILE READ ASKS THIS FIRST. A card pads a whole-file READ BINARY
/// with zeroes, and `trimEnd` takes them off, but it cannot tell padding from
/// the file's own last octets. A certificate whose signature happens to end in
/// a zero — about one in 256 — came back shorter than the card stored it and
/// no longer parsed. An object that says how long it is needs no guessing.
///
/// A leading zero octet is never an object here: tag zero is BER's
/// end-of-contents marker, and an all-zero answer is an empty file. Nor is an
/// object with no content: a file holding the single octet `X` would otherwise
/// read as "tag X, length zero" and keep a padding octet as its length.
func leadingEncodedObject(_ data: [UInt8]) -> [UInt8]? {
    guard let first = data.first, first != 0x00 else { return nil }
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.2.4 — a first octet whose low five
    // bits are all set begins a high-tag-number form, continued while bit 8 of
    // each following octet is set.
    var index = 1
    if first & 0x1F == 0x1F {
        while index < data.count, data[index] & 0x80 != 0 { index += 1 }
        index += 1
    }
    guard index < data.count, let (length, lengthFieldSize) = try? asn1Length(data[index...]), length > 0 else {
        return nil
    }
    let end = index + lengthFieldSize + length
    guard end <= data.count, data[end...].allSatisfy({ $0 == 0x00 }) else { return nil }
    return Array(data[..<end])
}

// MARK: - BER-TLV length

/// Decodes a BER length field, returning the decoded length and the number of
/// bytes the field occupied.
///
/// Using Basic Encoding Rules: a leading byte below `0x80` is the length
/// spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the long-form length prefixes are the encoding's, not a card's.
/// itself; `0x81` means the length is in the next byte; `0x82` means the next
/// two bytes. The source indexed into `data` without checking its size.
public func asn1Length(_ data: [UInt8]) throws(CardError) -> (Int, Int) {
    guard let first = data.first else {
        throw CardError.cannotDecodeASN1Length
    }
    if first < 0x80 {
        return (Int(first), 1)
    }
    if first == 0x81 {
        // spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the long-form length prefixes are the encoding's, not a card's.
        guard data.count >= 2 else { throw CardError.cannotDecodeASN1Length }
        return (Int(data[1]), 2)
    }
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the long-form length prefixes are the encoding's, not a card's.
    if first == 0x82 {
        guard data.count >= 3 else { throw CardError.cannotDecodeASN1Length }
        return (Int(binToHex([UInt8](data[1..<3]))), 3)
    }
    throw CardError.cannotDecodeASN1Length
}

public func asn1Length(_ data: ArraySlice<UInt8>) throws(CardError) -> (Int, Int) {
    try asn1Length(Array(data))
}

/// Encodes a length in BER form. Lengths above `0xFFFF` are rejected.
public func toAsn1Length(_ data: Int) throws(CardError) -> [UInt8] {
    if data >= 0 && data < 0x80 {
        return hexDigitsToBytes(String(format: "%02x", data))
    }
    // spec-cite ISO/IEC 8825-1 (BER) 8.1.3 — the long-form length prefixes are the encoding's, not a card's.
    if data >= 0x80 && data <= 0xFF {
        return [0x81] + hexDigitsToBytes(String(format: "%02x", data))
    }
    if data >= 0x0100 && data <= 0xFFFF {
        return [0x82] + hexDigitsToBytes(String(format: "%04x", data))
    }
    throw CardError.invalidASN1Value(expectedTag: nil)
}

// MARK: - BER-TLV data objects

/// Wraps `arr` in a BER-TLV data object with tag `b`.
public func wrapDO(b: UInt8, arr: [UInt8]) -> [UInt8] {
    [UInt8](TKBERTLVRecord(tag: TKTLVTag(b), value: Data(arr)).data)
}

/// Unwraps a BER-TLV data object, requiring it to carry the expected tag.
public func unwrapDO(tag: UInt8, wrappedData: [UInt8]) throws(CardError) -> [UInt8] {
    guard let record = TKBERTLVRecord(from: Data(wrappedData)), record.tag == tag else {
        throw CardError.invalidASN1Value(expectedTag: tag)
    }
    return [UInt8](record.value)
}

/// Overwrites `bytes` in place and then empties it.
///
/// ## WHAT THIS GUARANTEES, AND WHAT IT CANNOT
///
/// It guarantees that THIS buffer no longer holds the secret when the call
/// returns, and that the array is empty afterwards so a later reader gets
/// nothing rather than stale material. That is worth having: a key that lives
/// for one step of a ceremony is a smaller target than one that lives for the
/// whole session.
///
/// It does NOT guarantee that no copy survives, and saying otherwise would be
/// the kind of comfortable lie this project does not write down. A Swift `Array`
/// is copy-on-write: any earlier assignment, any value passed into a function
/// that retained it, and any reallocation the runtime performed while the array
/// grew may have left a copy on the heap that nothing here can reach. Neither
/// the language nor the allocator offers a way to find them.
///
/// `withUnsafeMutableBufferPointer` is used rather than a loop over subscripts
/// so that the write cannot be optimised away as a store to a value that is
/// about to be discarded — the same reason C code reaches for `explicit_bzero`.
func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBufferPointer { buffer in
        guard let base = buffer.baseAddress else { return }
        memset_s(base, buffer.count, 0, buffer.count)
    }
    bytes.removeAll(keepingCapacity: false)
}
