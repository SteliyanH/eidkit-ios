//
//  CMACKnownAnswerTests.swift
//  EIDKitTests
//
//  KNOWN-ANSWER TESTS for AES-CMAC, from RFC 4493 §4 (AES-128) and
//  NIST SP 800-38B Appendix D.2 and D.3 (AES-192 and AES-256).
//
//  Byte parity against the pre-migration implementation proves the migration
//  did not CHANGE anything. It does not prove the thing being preserved was
//  ever right — two implementations of the same mistake agree perfectly. These
//  vectors are the independent check: they come from the standards themselves,
//  and BSI TR-03110 is what makes AES-CMAC the secure messaging checksum for
//  every AES PACE cipher suite.
//
//  These are published standard test vectors. They identify no card.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

final class CMACKnownAnswerTests: XCTestCase {

    // The four message blocks the standards share.
    private static let m1 = "6BC1BEE22E409F96E93D7E117393172A"
    private static let m2 = "AE2D8A571E03AC9C9EB76FAC45AF8E51"
    private static let m3 = "30C81C46A35CE411E5FBC1191A0A52EF"
    private static let m4 = "F69F2445DF4F9B17AD2B417BE66C3710"

    private static var messages: [String] {
        [
            "",
            m1,
            m1 + m2 + String(m3.prefix(16)),
            m1 + m2 + m3 + m4
        ]
    }

    private func assertCMAC(key: String, expected: [String], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(expected.count, Self.messages.count, file: file, line: line)
        for (message, want) in zip(Self.messages, expected) {
            let produced = OpenSSLUtils.generateAESCMAC(key: hexToBytes(key), message: hexToBytes(message))
            XCTAssertEqual(bytesToHex(produced), want,
                           "CMAC mismatch for a \(message.count / 2)-byte message", file: file, line: line)
        }
    }

    /// RFC 4493 §4 — the reference AES-128 CMAC vectors.
    func testAES128MatchesRFC4493() {
        assertCMAC(key: "2B7E151628AED2A6ABF7158809CF4F3C",
                   expected: [
                    "BB1D6929E95937287FA37D129B756746",
                    "070A16B46B4D4144F79BDD9DD04A287C",
                    "DFA66747DE9AE63030CA32611497C827",
                    "51F0BEBF7E3B9D92FC49741779363CFE"
                   ])
    }

    /// NIST SP 800-38B Appendix D.2 — AES-192.
    func testAES192MatchesSP80038B() {
        assertCMAC(key: "8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B",
                   expected: [
                    "D17DDF46ADAACDE531CAC483DE7A9367",
                    "9E99A7BF31E710900662F65E617C5184",
                    "8A1DE5BE2EB31AAD089A82E6EE908B0E",
                    "A1D5DF0EED790F794D77589659F39A11"
                   ])
    }

    /// NIST SP 800-38B Appendix D.3 — AES-256.
    func testAES256MatchesSP80038B() {
        assertCMAC(key: "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4",
                   expected: [
                    "028962F61B7BF89EFC6B551F4667D983",
                    "28A7023F452E8F82BD4BF28D8C37C35C",
                    "AAF3D8F1DE5640C232F5B169B9C911E6",
                    "E1992190549F6ED5696A2C056C315410"
                   ])
    }

    /// The CMAC is 16 bytes for all three key lengths; secure messaging then
    /// truncates to 8 for DO'8E'. Pinned because the truncation is the step the
    /// wave 1 defect got wrong.
    func testTheMACIsAlwaysSixteenBytesBeforeTruncation() {
        for key in ["2B7E151628AED2A6ABF7158809CF4F3C",
                    "8E73B0F7DA0E6452C810F32B809079E562F8EAD2522C6B7B",
                    "603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4"] {
            XCTAssertEqual(OpenSSLUtils.generateAESCMAC(key: hexToBytes(key), message: []).count, 16)
        }
    }

    /// A key length AES does not have must fail cleanly rather than run the MAC
    /// over an uninitialised context, which is what the CMAC_* version did.
    func testAnUnsupportedKeyLengthReturnsEmptyRatherThanGarbage() {
        for length in [0, 1, 8, 15, 17, 20, 31, 33, 64] {
            let produced = OpenSSLUtils.generateAESCMAC(key: [UInt8](repeating: 0xAB, count: length),
                                                        message: [0x00])
            XCTAssertTrue(produced.isEmpty, "a \(length)-byte key produced \(produced.count) bytes")
        }
    }

    /// The MAC must depend on every byte of the message, including the last.
    /// A padding or block-count error typically survives every fixed vector
    /// above and shows up only here.
    func testEveryMessageByteAffectsTheMAC() {
        let key = hexToBytes("2B7E151628AED2A6ABF7158809CF4F3C")
        for length in [1, 15, 16, 17, 31, 32, 33] {
            let base = [UInt8](repeating: 0x00, count: length)
            let reference = OpenSSLUtils.generateAESCMAC(key: key, message: base)
            for index in 0..<length {
                var altered = base
                altered[index] = 0x01
                XCTAssertNotEqual(OpenSSLUtils.generateAESCMAC(key: key, message: altered), reference,
                                  "byte \(index) of a \(length)-byte message does not affect the MAC")
            }
        }
    }
}
