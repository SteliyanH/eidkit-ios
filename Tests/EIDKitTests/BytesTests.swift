//
//  BytesTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// These helpers sit inside the secure-messaging byte flow. The point of these
/// tests is twofold: that well-formed input produces the same bytes the source
/// produced, and that MALFORMED input now throws where it used to trap.
@Suite
struct BytesTests {

    @Test
    func paddingIsISO7816Method2() {
        #expect(pad([0x01, 0x02], blockSize: 8) == [0x01, 0x02, 0x80, 0, 0, 0, 0, 0])
        // A full block gains a whole block of padding.
        #expect(pad([UInt8](repeating: 0xAA, count: 8), blockSize: 8).count == 16)
    }

    @Test
    func unpadRoundTrips() throws {
        for length in 0...20 {
            let original = [UInt8](repeating: 0x5A, count: length)
            #expect(try unpad(pad(original, blockSize: 16)) == original)
        }
    }

    @Test
    func unpadThrowsOnAnAllZeroBlockInsteadOfTrapping() {
        // The source walked backwards over trailing zeros with no lower bound
        // and ran the index off the front of the buffer. That buffer is
        // decrypted card data, so the trap was remotely reachable.
        let error = #expect(throws: CardError.self) {
            try unpad([UInt8](repeating: 0x00, count: 16))
        }
        if let error {
            if case .malformedResponse = error {
                // expected case
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
        #expect(throws: (any Error).self) {
            try unpad([])
        }
    }

    @Test
    func unpadLeavesUnpaddedDataAlone() throws {
        #expect(try unpad([0x01, 0x02, 0x03]) == [0x01, 0x02, 0x03])
    }

    @Test
    func asn1LengthDecoding() throws {
        #expect(try asn1Length([0x05]).0 == 5)
        #expect(try asn1Length([0x05]).1 == 1)
        #expect(try asn1Length([0x81, 0x80]).0 == 128)
        #expect(try asn1Length([0x81, 0x80]).1 == 2)
        #expect(try asn1Length([0x82, 0x01, 0x01]).0 == 257)
        #expect(try asn1Length([0x82, 0x01, 0x01]).1 == 3)
    }

    @Test
    func asn1LengthThrowsOnTruncatedInput() {
        #expect(throws: (any Error).self) { try asn1Length([]) }
        #expect(throws: (any Error).self) { try asn1Length([0x81]) }
        #expect(throws: (any Error).self) { try asn1Length([0x82, 0x01]) }
        #expect(throws: (any Error).self) { try asn1Length([0x83, 0x01, 0x02, 0x03]) }
    }

    @Test
    func asn1LengthEncodingRoundTrips() throws {
        for value in [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF] {
            let encoded = try toAsn1Length(value)
            #expect(try asn1Length(encoded).0 == value, "value \(value)")
            #expect(try asn1Length(encoded).1 == encoded.count, "value \(value)")
        }
        #expect(throws: (any Error).self) { try toAsn1Length(0x10000) }
    }

    @Test
    func intToBinMatchesTheSourceEncoding() {
        #expect(intToBin(0) == [0x00])
        #expect(intToBin(255) == [0xFF])
        #expect(intToBin(4, pad: 4) == [0x00, 0x04])
        #expect(intToBin(0x0110, pad: 4) == [0x01, 0x10])
        // The source's odd-nibble chunking for a value wider than the requested
        // padding is preserved: 300 -> "12c" -> [0x12, 0x0C].
        #expect(intToBin(300) == [0x12, 0x0C])
    }

    @Test
    func binToHexFoldsBytesBigEndian() {
        #expect(binToHex([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]) == 1)
        #expect(binToHex([0x01, 0x02]) == 0x0102)
        // Longer than eight bytes used to trap on a force-unwrapped parse.
        #expect(binToHex([UInt8](repeating: 0xFF, count: 12)) == UInt64.max)
    }

    @Test
    func trimEnd() {
        #expect([0x01, 0x02, 0x00, 0x00].trimEnd() == [0x01, 0x02])
        #expect([UInt8]().trimEnd().isEmpty)
        #expect([0x00, 0x00].trimEnd().isEmpty)
        #expect([0x00, 0x01].trimEnd() == [0x00, 0x01])
    }

    @Test
    func dataObjectWrapAndUnwrap() throws {
        let wrapped = wrapDO(b: 0x7C, arr: [0xAA, 0xBB])
        #expect(wrapped == [0x7C, 0x02, 0xAA, 0xBB])
        #expect(try unwrapDO(tag: 0x7C, wrappedData: wrapped) == [0xAA, 0xBB])
    }

    @Test
    func unwrapRejectsTheWrongTag() {
        let error = #expect(throws: CardError.self) {
            try unwrapDO(tag: 0x80, wrappedData: [0x7C, 0x02, 0xAA, 0xBB])
        }
        #expect(error == .invalidASN1Value(expectedTag: 0x80))
        #expect(throws: (any Error).self) {
            try unwrapDO(tag: 0x80, wrappedData: [])
        }
    }

    @Test
    func xorAndRandom() {
        #expect(xor([0x0F, 0xF0], [0xFF, 0xFF]) == [0xF0, 0x0F])
        #expect(generateRandomUInt8Array(16).count == 16)
    }
}
