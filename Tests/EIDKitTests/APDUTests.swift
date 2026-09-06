//
//  APDUTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// The APDU model has to reproduce CoreNFC's field semantics exactly, because
/// secure messaging branches on them. The expectations below were MEASURED
/// against CoreNFC on iOS 26.0, not assumed.
@Suite
struct APDUTests {

    @Test
    func emptyCommandBodyIsNormalisedToNil() {
        // CoreNFC reports NFCISO7816APDU(… data: Data() …).data as nil.
        // Secure messaging builds DO'87' only when the body is non-nil, so an
        // empty array surviving as "present" would add a data object to every
        // chunked read that no card has ever seen.
        let command = CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: [], le: 0xE7)
        #expect(command.data == nil)

        let withBody = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02], le: nil)
        #expect(withBody.data == [0x01, 0x02])
    }

    @Test
    func caseTwoExtendedParse() throws {
        // A read-header command: no Lc, extended Le of four.
        let command = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04])
        #expect(command.data == nil)
        #expect(command.le == 4)
        #expect(command.ins == 0xB0)
    }

    @Test
    func extendedLeOfZeroMeansMaximum() throws {
        let command = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        #expect(command.data == nil)
        #expect(command.le == 65536)
    }

    @Test
    func shortCaseFourLeOfZeroStaysZero() throws {
        // CoreNFC does NOT normalise a short-form trailing 0x00 to 256.
        // Reproducing that keeps the re-encoded bytes identical.
        let body = [UInt8](repeating: 0xAA, count: 0x15)
        let command = try CommandAPDU(rawEncoding: [0x0C, 0xA4, 0x08, 0x00, 0x15] + body + [0x00])
        #expect(command.data == body)
        #expect(command.le == 0)
    }

    @Test
    func extendedCaseFourParse() throws {
        let body = [UInt8](repeating: 0xAA, count: 0x110)
        let command = try CommandAPDU(rawEncoding: [0x0C, 0xB0, 0x00, 0x00, 0x00, 0x01, 0x10]
                                      + body + [0x00, 0x00])
        #expect(command.data?.count == 0x110)
        #expect(command.le == 65536)
    }

    @Test
    func rawEncodingIsSentVerbatim() throws {
        let bytes: [UInt8] = [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04]
        let command = try CommandAPDU(rawEncoding: bytes)
        #expect(try command.serialize() == bytes)
    }

    @Test
    func serializeShortCases() throws {
        #expect(try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C).serialize() ==
                       [0x00, 0xA4, 0x00, 0x0C])
        #expect(try CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00,
                                       data: [0x01, 0x02]).serialize() ==
                       [0x00, 0xA4, 0x08, 0x00, 0x02, 0x01, 0x02])
        #expect(try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00,
                                       data: nil, le: 8).serialize() ==
                       [0x00, 0xB0, 0x00, 0x00, 0x08])
        #expect(try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00,
                                       data: nil, le: 256).serialize() ==
                       [0x00, 0xB0, 0x00, 0x00, 0x00])
    }

    @Test
    func responseTooShortForAStatusWordThrows() {
        let error = #expect(throws: TransportError.self) {
            try ResponseAPDU(rawEncoding: [0x90])
        }
        #expect(error == .truncatedResponse(byteCount: 1))
    }

    @Test
    func statusWordClassification() {
        #expect(StatusWord(0x9000).isSuccess)
        #expect(StatusWord(0x6115).hasMoreDataAvailable)
        #expect(StatusWord(0x6C20).indicatesWrongLength)
        #expect(StatusWord(0x63C2).hexString == "63C2")
    }
}
