//
//  APDUTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// The APDU model has to reproduce CoreNFC's field semantics exactly, because
/// secure messaging branches on them. The expectations below were MEASURED
/// against CoreNFC on iOS 26.0, not assumed.
final class APDUTests: XCTestCase {

    func testEmptyCommandBodyIsNormalisedToNil() {
        // CoreNFC reports NFCISO7816APDU(… data: Data() …).data as nil.
        // Secure messaging builds DO'87' only when the body is non-nil, so an
        // empty array surviving as "present" would add a data object to every
        // chunked read that no card has ever seen.
        let command = CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: [], le: 0xE7)
        XCTAssertNil(command.data)

        let withBody = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02], le: nil)
        XCTAssertEqual(withBody.data, [0x01, 0x02])
    }

    func testCaseTwoExtendedParse() throws {
        // A read-header command: no Lc, extended Le of four.
        let command = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04])
        XCTAssertNil(command.data)
        XCTAssertEqual(command.le, 4)
        XCTAssertEqual(command.ins, 0xB0)
    }

    func testExtendedLeOfZeroMeansMaximum() throws {
        let command = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        XCTAssertNil(command.data)
        XCTAssertEqual(command.le, 65536)
    }

    func testShortCaseFourLeOfZeroStaysZero() throws {
        // CoreNFC does NOT normalise a short-form trailing 0x00 to 256.
        // Reproducing that keeps the re-encoded bytes identical.
        let body = [UInt8](repeating: 0xAA, count: 0x15)
        let command = try CommandAPDU(rawEncoding: [0x0C, 0xA4, 0x08, 0x00, 0x15] + body + [0x00])
        XCTAssertEqual(command.data, body)
        XCTAssertEqual(command.le, 0)
    }

    func testExtendedCaseFourParse() throws {
        let body = [UInt8](repeating: 0xAA, count: 0x110)
        let command = try CommandAPDU(rawEncoding: [0x0C, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x10]
                                      + body + [0x00, 0x00])
        XCTAssertEqual(command.data?.count, 0x110)
        XCTAssertEqual(command.le, 65536)
    }

    func testRawEncodingIsSentVerbatim() throws {
        let bytes: [UInt8] = [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04]
        let command = try CommandAPDU(rawEncoding: bytes)
        XCTAssertEqual(try command.serialize(), bytes)
    }

    func testSerializeShortCases() throws {
        XCTAssertEqual(try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C).serialize(),
                       [0x00, 0xA4, 0x00, 0x0C])
        XCTAssertEqual(try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00,
                                       data: [0x01, 0x02]).serialize(),
                       [0x00, 0xA4, 0x08, 0x00, 0x02, 0x01, 0x02])
        XCTAssertEqual(try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00,
                                       data: nil, le: 8).serialize(),
                       [0x00, 0xB0, 0x00, 0x00, 0x08])
        XCTAssertEqual(try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00,
                                       data: nil, le: 256).serialize(),
                       [0x00, 0xB0, 0x00, 0x00, 0x00])
    }

    func testResponseTooShortForAStatusWordThrows() {
        XCTAssertThrowsError(try ResponseAPDU(rawEncoding: [0x90])) { error in
            XCTAssertEqual(error as? TransportError, .truncatedResponse(byteCount: 1))
        }
    }

    func testStatusWordClassification() {
        XCTAssertTrue(StatusWord(0x9000).isSuccess)
        XCTAssertTrue(StatusWord(0x6115).hasMoreDataAvailable)
        XCTAssertTrue(StatusWord(0x6C20).indicatesWrongLength)
        XCTAssertEqual(StatusWord(0x63C2).hexString, "63C2")
    }
}
