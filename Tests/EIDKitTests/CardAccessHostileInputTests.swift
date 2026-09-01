//
//  CardAccessHostileInputTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// EF.CardAccess comes off a card this library does not control, and what it
/// says decides which curve and which cipher PACE negotiates. So the parser has
/// three obligations, in this order:
///
///   1. never crash — no force-unwrap, no unchecked index, no unbounded
///      recursion, whatever the bytes are;
///   2. never configure PACE from bytes it did not fully understand;
///   3. fail with a TYPED error, so a caller can tell "this card is broken"
///      from "this card does not do PACE".
///
/// These tests are the adversary. Every byte string here is invented.
final class CardAccessHostileInputTests: XCTestCase {

    private func assertThrowsCardError(_ bytes: [UInt8],
                                       expecting expected: CardError? = nil,
                                       because message: String,
                                       file: StaticString = #filePath,
                                       line: UInt = #line) {
        XCTAssertThrowsError(try CardAccess(bytes), message, file: file, line: line) { error in
            guard let cardError = error as? CardError else {
                return XCTFail("\(message): expected a typed CardError, got \(error)", file: file, line: line)
            }
            if let expected {
                XCTAssertEqual(cardError, expected, message, file: file, line: line)
            }
        }
    }

    // MARK: - Nothing, and nearly nothing

    func testEmptyInputThrows() {
        assertThrowsCardError([], because: "no bytes at all")
    }

    func testATagWithNoLengthThrows() {
        assertThrowsCardError([0x31], expecting: .cannotDecodeASN1Length, because: "a tag and nothing after it")
    }

    func testASingleStrayByteThrows() {
        assertThrowsCardError([0xFF], because: "one byte that is neither a complete tag nor a length")
    }

    // MARK: - Lengths that lie

    func testAnIndefiniteLengthIsRejected() {
        // 0x80 is BER's indefinite form. DER forbids it, and accepting it would
        // mean scanning forward for an end-of-contents marker supplied by the
        // same card that supplied the length.
        assertThrowsCardError([0x31, 0x80, 0x30, 0x00, 0x00, 0x00],
                              expecting: .cannotDecodeASN1Length,
                              because: "indefinite length")
    }

    func testALengthNeedingMoreThanTwoOctetsIsRejected() {
        // 0x83 announces a three-octet length: at least 64 KiB of SecurityInfos.
        assertThrowsCardError([0x31, 0x83, 0x01, 0x00, 0x00],
                              expecting: .cannotDecodeASN1Length,
                              because: "three-octet length")
        assertThrowsCardError([0x31, 0x84, 0x7F, 0xFF, 0xFF, 0xFF],
                              expecting: .cannotDecodeASN1Length,
                              because: "four-octet length")
    }

    func testAnAbsurdLengthWithNothingBehindItThrows() {
        // Sixty-five thousand bytes promised, two delivered.
        assertThrowsCardError([0x31, 0x82, 0xFF, 0xFF, 0x30, 0x00], because: "declared 65535 content bytes")
    }

    func testATruncatedSetThrows() {
        assertThrowsCardError([0x31, 0x0A, 0x30, 0x08, 0x06], because: "the SET stops mid-element")
    }

    func testATruncatedLengthPrefixThrows() {
        assertThrowsCardError([0x31, 0x82, 0x01],
                              expecting: .cannotDecodeASN1Length,
                              because: "two-octet length with one octet")
    }

    // MARK: - Structures that are not EF.CardAccess

    func testANonContainerTopLevelObjectThrows() {
        // An OCTET STRING where a SET OF SecurityInfo should be.
        assertThrowsCardError([0x04, 0x02, 0xAB, 0xCD], because: "top-level OCTET STRING")
    }

    func testAnIntegerTopLevelObjectThrows() {
        assertThrowsCardError([0x02, 0x01, 0x07], because: "top-level INTEGER")
    }

    func testAnElementThatOverrunsItsContainerThrows() {
        // The SET says its contents are 4 bytes; the SEQUENCE inside says it is
        // 16. The extra bytes exist in the buffer, so only the container check
        // catches this — and it must, because those bytes belong to whatever
        // follows the SET.
        var bytes: [UInt8] = [0x31, 0x04, 0x30, 0x10]
        bytes += [UInt8](repeating: 0x00, count: 16)
        assertThrowsCardError(bytes, because: "an element longer than the SET containing it")
    }

    // MARK: - Structures that are hostile but survivable

    func testTrailingBytesAfterAValidSetAreIgnored() throws {
        // A card that pads EF.CardAccess to the file's allocated size returns
        // the padding. The parameters are inside the SET; the padding is not
        // this library's business, and refusing the file over it would break a
        // card that is behaving reasonably.
        let valid = try validCardAccess()
        for padding in [[0x00] as [UInt8], [0xFF, 0xFF, 0xFF, 0xFF], [UInt8](repeating: 0x00, count: 64)] {
            let access = try CardAccess(valid + padding)
            XCTAssertEqual(access.paceInfo?.oid, SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                           "padding of \(padding.count) byte(s)")
            XCTAssertEqual(access.paceInfo?.parameterId, 13)
        }
    }

    func testAnUnreadableElementIsSkippedAndItsNeighboursSurvive() throws {
        // A SEQUENCE whose declared length is right but whose contents are not
        // valid DER. The old text-scraping parser skipped what it could not
        // read; this one must too, or one unimplemented protocol on a card
        // takes PACE down with it.
        let rubbish: [UInt8] = [0x30, 0x04, 0x06, 0x40, 0x00, 0x00]
        let good = try paceSecurityInfo()
        let body = rubbish + good
        let bytes = try [0x31] + toAsn1Length(body.count) + body

        let access = try CardAccess(bytes)
        XCTAssertEqual(access.securityInfos.count, 1, "the readable neighbour survives")
        XCTAssertEqual(access.paceInfo?.oid, SecurityInfo.idPACEECDHGMAESCBCCMAC128)
    }

    func testADeeplyNestedElementIsSkippedRatherThanExhaustingTheStack() throws {
        // A thousand nested SEQUENCEs in place of a SecurityInfo. The splitter
        // is iterative and never descends; swift-asn1 bounds its own nesting.
        // Neither may be persuaded to recurse a thousand deep on a card's say-so.
        var nested: [UInt8] = [0x30, 0x00]
        for _ in 0..<1000 {
            nested = try [0x30] + toAsn1Length(nested.count) + nested
        }
        let good = try paceSecurityInfo()
        let body = nested + good
        let bytes = try [0x31] + toAsn1Length(body.count) + body

        let access = try CardAccess(bytes)
        XCTAssertEqual(access.securityInfos.count, 1, "the bomb is skipped, the real entry is found")
        XCTAssertEqual(access.paceInfo?.parameterId, 13)
    }

    func testAHighTagNumberElementIsSteppedOverNotMisread() throws {
        // Tag 0x3F introduces a multi-octet tag number. Nothing in TR-03110
        // uses one, so the requirement is only that the splitter can MEASURE it
        // and carry on to the element after it.
        let exotic: [UInt8] = [0x3F, 0x81, 0x7F, 0x02, 0xAA, 0xBB]
        let good = try paceSecurityInfo()
        let body = exotic + good
        let bytes = try [0x31] + toAsn1Length(body.count) + body

        let access = try CardAccess(bytes)
        XCTAssertEqual(access.securityInfos.count, 1)
        XCTAssertEqual(access.paceInfo?.oid, SecurityInfo.idPACEECDHGMAESCBCCMAC128)
    }

    func testAnUnterminatedHighTagNumberThrows() {
        // Every octet has bit 8 set, so the tag never ends. The loop must be
        // bounded by the buffer, not by the card's cooperation.
        assertThrowsCardError([0x31, 0x04, 0x3F, 0xFF, 0xFF, 0xFF], because: "a tag number that never terminates")
    }

    // MARK: - The fuzz

    /// Every single-byte mutation of a valid EF.CardAccess, at every position.
    ///
    /// The obligation is not that these parse. It is that NONE of them crashes,
    /// and that any `PACEInfo` that does come out carries an object identifier
    /// this library actually implements — because a `PACEInfo` built from bytes
    /// the parser did not understand is precisely the silently-wrong PACE
    /// configuration this migration exists to make impossible.
    func testNoSingleByteMutationCrashesOrProducesAnUnknownProtocol() throws {
        let valid = try validCardAccess()
        var parsed = 0
        var rejected = 0

        for index in valid.indices {
            for replacement in [0x00, 0x01, 0x7F, 0x80, 0x81, 0x82, 0xA0, 0xFE, 0xFF] as [UInt8] {
                var mutated = valid
                mutated[index] = replacement
                do {
                    let access = try CardAccess(mutated)
                    parsed += 1
                    for info in access.securityInfos {
                        XCTAssertTrue(PACEInfo.allowedIdentifiers.contains(info.oid),
                                      "byte \(index) := \(replacement) produced protocol \(info.oid)")
                    }
                } catch is CardError {
                    rejected += 1
                } catch {
                    XCTFail("byte \(index) := \(replacement) threw an untyped \(error)")
                }
            }
        }
        // Both outcomes must actually occur, or this test is measuring nothing.
        XCTAssertGreaterThan(parsed, 0, "some mutations should still parse")
        XCTAssertGreaterThan(rejected, 0, "some mutations should be rejected")
    }

    /// Pseudo-random byte strings, from a fixed seed so a failure is
    /// reproducible. Same obligation: no crash, no untyped error, no protocol
    /// this library does not implement.
    func testRandomBytesNeverCrashAndNeverConfigurePACE() {
        var state: UInt64 = 0x5EED_1234_ABCD_0001
        func next() -> UInt8 {
            // xorshift64*, deterministic and dependency-free.
            state ^= state >> 12
            state ^= state << 25
            state ^= state >> 27
            return UInt8(truncatingIfNeeded: (state &* 0x2545_F491_4F6C_DD1D) >> 33)
        }

        for iteration in 0..<3000 {
            let length = Int(next()) % 64
            let bytes = (0..<length).map { _ in next() }
            do {
                let access = try CardAccess(bytes)
                for info in access.securityInfos {
                    XCTAssertTrue(PACEInfo.allowedIdentifiers.contains(info.oid),
                                  "iteration \(iteration) produced protocol \(info.oid)")
                }
            } catch is CardError {
                continue
            } catch {
                XCTFail("iteration \(iteration) threw an untyped \(error)")
            }
        }
    }

    // MARK: - Fixtures

    private func paceSecurityInfo() throws -> [UInt8] {
        var body = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        body += [0x02, 0x01, 0x02]
        body += [0x02, 0x01, 0x0D]
        return try [0x30] + toAsn1Length(body.count) + body
    }

    private func validCardAccess() throws -> [UInt8] {
        let body = try paceSecurityInfo()
        return try [0x31] + toAsn1Length(body.count) + body
    }
}
