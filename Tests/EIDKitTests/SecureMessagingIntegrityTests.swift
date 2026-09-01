//
//  SecureMessagingIntegrityTests.swift
//  EIDKitTests
//
//  THE PROOF THAT THE DO'8E' DEFECT WAS REAL.
//
//  Before the fix, `unprotect` truncated the checksum the CARD sent and
//  compared it against itself. Under AES — where the CMAC is 16 bytes and the
//  truncation branch therefore always ran — the guard could not fail for any
//  input whatsoever. `testForgedChecksumIsRejectedUnderAES` fails against that
//  code (no error thrown) and passes against the fixed code.
//
//  These tests build the checksum with the SAME primitive the implementation
//  uses, which is deliberate: they are not known-answer tests for AES-CMAC —
//  CMACKnownAnswerTests owns that — they are tests that the VERIFICATION path
//  is wired up at all.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

final class SecureMessagingIntegrityTests: XCTestCase {

    // Invented key material. Nothing here came off a card.
    private let ksenc = [UInt8](repeating: 0x11, count: 16)
    private let ksmac = [UInt8](repeating: 0x22, count: 16)

    private func makeSecureMessaging(algorithm: SecureMessagingAlgorithm = .aes) -> SecureMessaging {
        SecureMessaging(algorithm: algorithm,
                        ksenc: ksenc,
                        ksmac: ksmac,
                        ssc: [UInt8](repeating: 0x00, count: 8))
    }

    /// The DO'99' the card returns for a plain success, and the checksum a
    /// correctly behaving card would compute over it at send-sequence-counter 1.
    private func do99() -> [UInt8] {
        [0x99, 0x02, 0x90, 0x00]
    }

    private func honestChecksum(algorithm: SecureMessagingAlgorithm, ssc: UInt64) -> [UInt8] {
        let sscBytes = withUnsafeBytes(of: ssc.bigEndian, Array.init)
        let paddedSSC = algorithm == .des ? sscBytes : [UInt8](repeating: 0, count: 8) + sscBytes
        let blockSize = algorithm == .des ? 8 : 16
        let K = pad(paddedSSC + do99(), blockSize: blockSize)
        return [UInt8](mac(algorithm: algorithm, key: ksmac, msg: K)[0..<8])
    }

    private func response(checksum: [UInt8]) -> ResponseAPDU {
        ResponseAPDU(data: do99() + [0x8E, UInt8(checksum.count)] + checksum, sw1: 0x90, sw2: 0x00)
    }

    // MARK: - The defect

    /// THE REGRESSION TEST. A response carrying a checksum the card could not
    /// have computed must be rejected. Against the pre-fix implementation this
    /// assertion does not fire: `unprotect` returned normally.
    func testForgedChecksumIsRejectedUnderAES() {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let forged = response(checksum: [0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF])
        XCTAssertThrowsError(try secureMessaging.unprotect(rapdu: forged)) { error in
            XCTAssertEqual(error as? CardError, .secureMessagingChecksumMismatch)
        }
    }

    /// Every single-byte alteration of an otherwise valid checksum must be
    /// rejected. The pre-fix code accepted all sixty-four of these.
    func testEverySingleBitFlipInTheChecksumIsRejectedUnderAES() {
        let honest = honestChecksum(algorithm: .aes, ssc: 1)
        for byteIndex in 0..<8 {
            for bit in 0..<8 {
                var tampered = honest
                tampered[byteIndex] ^= UInt8(1 << bit)
                let secureMessaging = makeSecureMessaging(algorithm: .aes)
                XCTAssertThrowsError(try secureMessaging.unprotect(rapdu: response(checksum: tampered)),
                                     "byte \(byteIndex) bit \(bit) was accepted") { error in
                    XCTAssertEqual(error as? CardError, .secureMessagingChecksumMismatch)
                }
            }
        }
    }

    /// The other half of the proof: the fix must not reject honest responses.
    /// A verifier that throws on everything would pass the test above.
    func testHonestChecksumIsAcceptedUnderAES() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let honest = response(checksum: honestChecksum(algorithm: .aes, ssc: 1))
        let unprotected = try secureMessaging.unprotect(rapdu: honest)
        XCTAssertEqual(unprotected.sw1, 0x90)
        XCTAssertEqual(unprotected.sw2, 0x00)
        XCTAssertTrue(unprotected.data.isEmpty)
    }

    /// The 3DES path was never broken — its retail MAC is already 8 bytes, so
    /// the truncation branch never ran. Pinned so the fix did not regress it.
    func testHonestChecksumIsAcceptedUnderTripleDES() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .des)
        let honest = response(checksum: honestChecksum(algorithm: .des, ssc: 1))
        XCTAssertNoThrow(try secureMessaging.unprotect(rapdu: honest))
    }

    func testForgedChecksumIsRejectedUnderTripleDES() {
        let secureMessaging = makeSecureMessaging(algorithm: .des)
        let forged = response(checksum: [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        XCTAssertThrowsError(try secureMessaging.unprotect(rapdu: forged))
    }

    /// A checksum of the wrong LENGTH is a mismatch, not a crash and not an
    /// accidental acceptance through a short comparison.
    func testChecksumOfTheWrongLengthIsRejected() {
        for length in [0, 1, 4, 7, 9, 16] {
            let secureMessaging = makeSecureMessaging(algorithm: .aes)
            let forged = response(checksum: [UInt8](repeating: 0xAA, count: length))
            XCTAssertThrowsError(try secureMessaging.unprotect(rapdu: forged),
                                 "a \(length)-byte checksum was accepted")
        }
    }

    /// A response whose ENCRYPTED BODY has been altered must be rejected even
    /// though the checksum bytes themselves were left alone: DO'87' is inside
    /// the MAC input.
    func testTamperedCipherTextIsRejected() throws {
        let plaintext: [UInt8] = [0x01, 0x02, 0x03, 0x04]
        let sscBytes = withUnsafeBytes(of: UInt64(1).bigEndian, Array.init)
        let paddedSSC = [UInt8](repeating: 0, count: 8) + sscBytes
        let iv = aesECBEncrypt(key: ksenc, message: paddedSSC)
        let cipher = aesEncrypt(key: ksenc, message: pad(plaintext, blockSize: 16), iv: iv)
        let do87 = try [0x87] + toAsn1Length(cipher.count + 1) + [0x01] + cipher
        let K = pad(paddedSSC + do87 + do99(), blockSize: 16)
        let checksum = [UInt8](mac(algorithm: .aes, key: ksmac, msg: K)[0..<8])

        // Honest first, so the fixture is known to be well-formed.
        let honest = ResponseAPDU(data: do87 + do99() + [0x8E, 0x08] + checksum, sw1: 0x90, sw2: 0x00)
        let recovered = try makeSecureMessaging().unprotect(rapdu: honest)
        XCTAssertEqual(recovered.data, plaintext)

        // Now flip one bit of ciphertext and leave the checksum untouched.
        var tamperedDO87 = do87
        tamperedDO87[tamperedDO87.count - 1] ^= 0x01
        let tampered = ResponseAPDU(data: tamperedDO87 + do99() + [0x8E, 0x08] + checksum, sw1: 0x90, sw2: 0x00)
        XCTAssertThrowsError(try makeSecureMessaging().unprotect(rapdu: tampered)) { error in
            XCTAssertEqual(error as? CardError, .secureMessagingChecksumMismatch)
        }
    }

    // MARK: - The comparison primitive

    func testConstantTimeEqualsAgreesWithEqualityOnEveryShape() {
        XCTAssertTrue(constantTimeEquals([], []))
        XCTAssertTrue(constantTimeEquals([0x00], [0x00]))
        XCTAssertFalse(constantTimeEquals([], [0x00]))
        XCTAssertFalse(constantTimeEquals([0x00], []))
        XCTAssertFalse(constantTimeEquals([0x00, 0x01], [0x00, 0x01, 0x02]))

        // Differences at the first, middle and last byte must all be caught —
        // the failure mode of a length-only or prefix-only comparison.
        let base: [UInt8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]
        for index in base.indices {
            var other = base
            other[index] ^= 0xFF
            XCTAssertFalse(constantTimeEquals(base, other), "difference at index \(index) was missed")
        }
        XCTAssertTrue(constantTimeEquals(base, base))
    }
}
