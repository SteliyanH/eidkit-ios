//
//  BytesTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// These helpers sit inside the secure-messaging byte flow. The point of these
/// tests is twofold: that well-formed input produces the same bytes the source
/// produced, and that MALFORMED input now throws where it used to trap.
final class BytesTests: XCTestCase {

    func testPaddingIsISO7816Method2() {
        XCTAssertEqual(pad([0x01, 0x02], blockSize: 8), [0x01, 0x02, 0x80, 0, 0, 0, 0, 0])
        // A full block gains a whole block of padding.
        XCTAssertEqual(pad([UInt8](repeating: 0xAA, count: 8), blockSize: 8).count, 16)
    }

    func testUnpadRoundTrips() throws {
        for length in 0...20 {
            let original = [UInt8](repeating: 0x5A, count: length)
            XCTAssertEqual(try unpad(pad(original, blockSize: 16)), original)
        }
    }

    func testUnpadThrowsOnAnAllZeroBlockInsteadOfTrapping() {
        // The source walked backwards over trailing zeros with no lower bound
        // and ran the index off the front of the buffer. That buffer is
        // decrypted card data, so the trap was remotely reachable.
        XCTAssertThrowsError(try unpad([UInt8](repeating: 0x00, count: 16))) { error in
            guard case .malformedResponse = error as? CardError else {
                return XCTFail("unexpected error \(error)")
            }
        }
        XCTAssertThrowsError(try unpad([]))
    }

    func testUnpadLeavesUnpaddedDataAlone() throws {
        XCTAssertEqual(try unpad([0x01, 0x02, 0x03]), [0x01, 0x02, 0x03])
    }

    func testAsn1LengthDecoding() throws {
        XCTAssertEqual(try asn1Length([0x05]).0, 5)
        XCTAssertEqual(try asn1Length([0x05]).1, 1)
        XCTAssertEqual(try asn1Length([0x81, 0x80]).0, 128)
        XCTAssertEqual(try asn1Length([0x81, 0x80]).1, 2)
        XCTAssertEqual(try asn1Length([0x82, 0x01, 0x01]).0, 257)
        XCTAssertEqual(try asn1Length([0x82, 0x01, 0x01]).1, 3)
    }

    func testAsn1LengthThrowsOnTruncatedInput() {
        XCTAssertThrowsError(try asn1Length([]))
        XCTAssertThrowsError(try asn1Length([0x81]))
        XCTAssertThrowsError(try asn1Length([0x82, 0x01]))
        XCTAssertThrowsError(try asn1Length([0x83, 0x01, 0x02, 0x03]))
    }

    func testAsn1LengthEncodingRoundTrips() throws {
        for value in [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF] {
            let encoded = try toAsn1Length(value)
            XCTAssertEqual(try asn1Length(encoded).0, value, "value \(value)")
            XCTAssertEqual(try asn1Length(encoded).1, encoded.count, "value \(value)")
        }
        XCTAssertThrowsError(try toAsn1Length(0x10000))
    }

    func testIntToBinMatchesTheSourceEncoding() {
        XCTAssertEqual(intToBin(0), [0x00])
        XCTAssertEqual(intToBin(255), [0xFF])
        XCTAssertEqual(intToBin(4, pad: 4), [0x00, 0x04])
        XCTAssertEqual(intToBin(0x0110, pad: 4), [0x01, 0x10])
        // The source's odd-nibble chunking for a value wider than the requested
        // padding is preserved: 300 -> "12c" -> [0x12, 0x0C].
        XCTAssertEqual(intToBin(300), [0x12, 0x0C])
    }

    func testBinToHexFoldsBytesBigEndian() {
        XCTAssertEqual(binToHex([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]), 1)
        XCTAssertEqual(binToHex([0x01, 0x02]), 0x0102)
        // Longer than eight bytes used to trap on a force-unwrapped parse.
        XCTAssertEqual(binToHex([UInt8](repeating: 0xFF, count: 12)), UInt64.max)
    }

    func testTrimEnd() {
        XCTAssertEqual([0x01, 0x02, 0x00, 0x00].trimEnd(), [0x01, 0x02])
        XCTAssertEqual([UInt8]().trimEnd(), [])
        XCTAssertEqual([0x00, 0x00].trimEnd(), [])
        XCTAssertEqual([0x00, 0x01].trimEnd(), [0x00, 0x01])
    }

    func testDataObjectWrapAndUnwrap() throws {
        let wrapped = wrapDO(b: 0x7C, arr: [0xAA, 0xBB])
        XCTAssertEqual(wrapped, [0x7C, 0x02, 0xAA, 0xBB])
        XCTAssertEqual(try unwrapDO(tag: 0x7C, wrappedData: wrapped), [0xAA, 0xBB])
    }

    func testUnwrapRejectsTheWrongTag() {
        XCTAssertThrowsError(try unwrapDO(tag: 0x80, wrappedData: [0x7C, 0x02, 0xAA, 0xBB])) { error in
            XCTAssertEqual(error as? CardError, .invalidASN1Value(expectedTag: 0x80))
        }
        XCTAssertThrowsError(try unwrapDO(tag: 0x80, wrappedData: []))
    }

    func testXorAndRandom() {
        XCTAssertEqual(xor([0x0F, 0xF0], [0xFF, 0xFF]), [0xF0, 0x0F])
        XCTAssertEqual(generateRandomUInt8Array(16).count, 16)
    }
}
