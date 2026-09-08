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

import Foundation
import Testing
@testable import EIDKit

@Suite
struct SecureMessagingIntegrityTests {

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

    // MARK: - Nothing may follow the checksum

    /// TRAILING DATA AFTER DO'8E' WAS ACCEPTED, UNAUTHENTICATED, AND DISCARDED.
    ///
    /// The checksum is computed over the counter, DO'87' and DO'99' only, so
    /// anything appended after DO'8E' is authenticated by nothing at all. The
    /// bounds check was `<=` rather than `==`, so it was read past and dropped,
    /// and a response the card never sent verified exactly as one it did.
    ///
    /// The appended bytes are an HONEST checksum with rubbish behind it: the
    /// point is precisely that everything the old code checked still passes.
    @Test
    func dataFollowingTheChecksumIsRejected() {
        let honest = honestChecksum(algorithm: .aes, ssc: 1)
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let trailing = ResponseAPDU(data: do99() + [0x8E, UInt8(honest.count)] + honest + [0x00, 0x00],
                                    sw1: 0x90,
                                    sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            _ = try secureMessaging.unprotect(rapdu: trailing)
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x8E))
    }

    /// One octet is enough. There is no length of unauthenticated tail that is
    /// small enough to wave through.
    @Test
    func evenOneOctetAfterTheChecksumIsRejected() {
        let honest = honestChecksum(algorithm: .aes, ssc: 1)
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let trailing = ResponseAPDU(data: do99() + [0x8E, UInt8(honest.count)] + honest + [0x00],
                                    sw1: 0x90,
                                    sw2: 0x00)
        #expect(throws: CardError.self) {
            _ = try secureMessaging.unprotect(rapdu: trailing)
        }
    }

    /// And the well-formed response — DO'8E' ending exactly where the outer
    /// status word begins — is still accepted, so the guard is about the tail
    /// and not about the format.
    @Test
    func aResponseThatEndsAtTheChecksumIsStillAccepted() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let honest = response(checksum: honestChecksum(algorithm: .aes, ssc: 1))
        #expect(throws: Never.self) {
            _ = try secureMessaging.unprotect(rapdu: honest)
        }
    }

    // MARK: - The defect

    /// THE REGRESSION TEST. A response carrying a checksum the card could not
    /// have computed must be rejected. Against the pre-fix implementation this
    /// assertion does not fire: `unprotect` returned normally.
    @Test
    func forgedChecksumIsRejectedUnderAES() {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let forged = response(checksum: [0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF])
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: forged)
        }
        #expect(error == .secureMessagingChecksumMismatch)
    }

    /// Every single-byte alteration of an otherwise valid checksum must be
    /// rejected. The pre-fix code accepted all sixty-four of these.
    @Test
    func everySingleBitFlipInTheChecksumIsRejectedUnderAES() {
        let honest = honestChecksum(algorithm: .aes, ssc: 1)
        for byteIndex in 0..<8 {
            for bit in 0..<8 {
                var tampered = honest
                tampered[byteIndex] ^= UInt8(1 << bit)
                let secureMessaging = makeSecureMessaging(algorithm: .aes)
                let error = #expect(throws: CardError.self, "byte \(byteIndex) bit \(bit) was accepted") {
                    try secureMessaging.unprotect(rapdu: response(checksum: tampered))
                }
                #expect(error == .secureMessagingChecksumMismatch)
            }
        }
    }

    /// The other half of the proof: the fix must not reject honest responses.
    /// A verifier that throws on everything would pass the test above.
    @Test
    func honestChecksumIsAcceptedUnderAES() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let honest = response(checksum: honestChecksum(algorithm: .aes, ssc: 1))
        let unprotected = try secureMessaging.unprotect(rapdu: honest)
        #expect(unprotected.sw1 == 0x90)
        #expect(unprotected.sw2 == 0x00)
        #expect(unprotected.data.isEmpty)
    }

    /// The 3DES path was never broken — its retail MAC is already 8 bytes, so
    /// the truncation branch never ran. Pinned so the fix did not regress it.
    @Test
    func honestChecksumIsAcceptedUnderTripleDES() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .des)
        let honest = response(checksum: honestChecksum(algorithm: .des, ssc: 1))
        #expect(throws: Never.self) {
            try secureMessaging.unprotect(rapdu: honest)
        }
    }

    @Test
    func forgedChecksumIsRejectedUnderTripleDES() {
        let secureMessaging = makeSecureMessaging(algorithm: .des)
        let forged = response(checksum: [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        #expect(throws: (any Error).self) {
            try secureMessaging.unprotect(rapdu: forged)
        }
    }

    /// A checksum of the wrong LENGTH is rejected ON LENGTH, before any
    /// comparison of content.
    ///
    /// The previous version of this test supplied `AA AA …` at each length and
    /// so proved nothing about length at all: those were rejected for having
    /// the wrong CONTENT, and a 16-byte checksum was in fact being ACCEPTED for
    /// comparison against the full untruncated CMAC. The distinction matters
    /// because it decides what the accepted set actually is.
    @Test
    func checksumOfTheWrongLengthIsRejectedOnLength() {
        for length in [0, 1, 4, 7, 9, 16, 32] {
            let secureMessaging = makeSecureMessaging(algorithm: .aes)
            let forged = response(checksum: [UInt8](repeating: 0xAA, count: length))
            let error = #expect(throws: CardError.self, "a \(length)-byte checksum was accepted") {
                try secureMessaging.unprotect(rapdu: forged)
            }
            #expect(error == .secureMessagingDataObjectMalformed(tag: 0x8E),
                           "a \(length)-byte checksum was rejected for the wrong reason")
        }
    }

    /// THE TEST THAT ISOLATES LENGTH FROM CONTENT. The full, UNTRUNCATED,
    /// CORRECT 16-byte CMAC is offered as the DO'8E' value. Every byte of it is
    /// right; only the length is wrong. It must still be rejected, and rejected
    /// as a malformed data object rather than as a checksum mismatch.
    ///
    /// This is the case the old test could not distinguish, and the one the
    /// implementation used to wave through.
    @Test
    func theFullUntruncatedCMACIsRejectedEvenThoughItsContentIsCorrect() {
        let sscBytes = withUnsafeBytes(of: UInt64(1).bigEndian, Array.init)
        let paddedSSC = [UInt8](repeating: 0, count: 8) + sscBytes
        let K = pad(paddedSSC + do99(), blockSize: 16)
        let fullCMAC = mac(algorithm: .aes, key: ksmac, msg: K)
        #expect(fullCMAC.count == 16, "the AES CMAC should be 16 bytes before truncation")

        // Sanity: its first eight bytes ARE the checksum a card would send.
        #expect([UInt8](fullCMAC[0..<8]) == honestChecksum(algorithm: .aes, ssc: 1))

        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: response(checksum: fullCMAC))
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x8E))
    }

    /// A response whose ENCRYPTED BODY has been altered must be rejected even
    /// though the checksum bytes themselves were left alone: DO'87' is inside
    /// the MAC input.
    @Test
    func tamperedCipherTextIsRejected() throws {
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
        #expect(recovered.data == plaintext)

        // Now flip one bit of ciphertext and leave the checksum untouched.
        var tamperedDO87 = do87
        tamperedDO87[tamperedDO87.count - 1] ^= 0x01
        let tampered = ResponseAPDU(data: tamperedDO87 + do99() + [0x8E, 0x08] + checksum, sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try makeSecureMessaging().unprotect(rapdu: tampered)
        }
        #expect(error == .secureMessagingChecksumMismatch)
    }

    // MARK: - Unauthenticated returns

    /// THE FORGERY. Two bytes of body under a success status word: raw
    /// `90 00 90 00`. Too short to hold a DO'99', so `unprotect` used to take
    /// its length-guard branch and RETURN a synthesised `90 00` — a success the
    /// card never authenticated, produced without a single MAC computation.
    ///
    /// Any operation whose outcome the caller reads from the status word could
    /// be faked outright: a PIN change accepted, a card unblocked.
    @Test
    func aShortResponseCannotForgeAnUnauthenticatedSuccess() {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let forged = ResponseAPDU(data: [0x90, 0x00], sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: forged)
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x99))
    }

    /// The same hole with a DO'87' in front of it, which is what made the
    /// forged status word ARBITRARY rather than just `90 00`: the two bytes
    /// returned were `rapduBin[offset + 2]` and `[offset + 3]`, and with the
    /// offset pushed past a DO'87' those sit anywhere in an attacker-supplied
    /// body. Here they are `63 C0` — "PIN wrong, no attempts left" — but any
    /// pair would do, including a success.
    @Test
    func anArbitraryStatusWordCannotBeForgedBehindADO87() throws {
        let cipher = [UInt8](repeating: 0x00, count: 16)
        let do87 = try [0x87] + toAsn1Length(cipher.count + 1) + [0x01] + cipher
        // Four body bytes after DO'87', so the response stops one short of the
        // five the DO'99' guard requires.
        let forged = ResponseAPDU(data: do87 + [0xAA, 0xBB, 0x63, 0xC0], sw1: 0x90, sw2: 0x00)
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: forged)
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x99))
    }

    /// Every length short of a complete DO'99' plus a DO'8E' tag must throw,
    /// not return.
    @Test
    func everyTruncatedProtectedResponseThrows() {
        for bodyLength in 0...4 {
            let secureMessaging = makeSecureMessaging(algorithm: .aes)
            let body = [UInt8](repeating: 0x99, count: bodyLength)
            #expect(throws: (any Error).self, "a \(bodyLength)-byte body returned instead of throwing") {
                try secureMessaging.unprotect(rapdu: ResponseAPDU(data: body,
                                                                   sw1: 0x90,
                                                                   sw2: 0x00))
            }
        }
    }

    /// A malformed DO'99' must throw. The old check was
    /// `do99[0] != 0x99 && do99[1] != 0x02`, so it fired only when BOTH the tag
    /// and the length were wrong — and when it did fire it RETURNED, again
    /// unauthenticated, with `sw1` and `sw2` taken from the attacker's bytes.
    ///
    /// Both shapes the `&&` let through are covered: right tag with a wrong
    /// length, and wrong tag with the right length.
    @Test
    func everyMalformedDO99Throws() {
        let checksum: [UInt8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
        let shapes: [(name: String, do99: [UInt8])] = [
            ("both wrong", [0xAA, 0x07, 0x63, 0xC0]),
            ("right tag, wrong length", [0x99, 0x07, 0x63, 0xC0]),
            ("wrong tag, right length", [0xAA, 0x02, 0x63, 0xC0]),
            ("right tag, zero length", [0x99, 0x00, 0x90, 0x00])
        ]
        for shape in shapes {
            let secureMessaging = makeSecureMessaging(algorithm: .aes)
            let forged = ResponseAPDU(data: shape.do99 + [0x8E, 0x08] + checksum, sw1: 0x90, sw2: 0x00)
            let error = #expect(throws: CardError.self, "DO'99' shape \"\(shape.name)\" was accepted") {
                try secureMessaging.unprotect(rapdu: forged)
            }
            #expect(error == .secureMessagingDataObjectMalformed(tag: 0x99),
                           "DO'99' shape \"\(shape.name)\" failed for the wrong reason")
        }
    }

    /// A well-formed DO'99' with NO DO'8E' after it must throw. This is the
    /// path `needCC` used to guard, and which neither early return ever
    /// reached.
    @Test
    func aWellFormedDO99WithoutAChecksumThrows() {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let forged = ResponseAPDU(data: do99() + [0x00], sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: forged)
        }
        #expect(error == .secureMessagingMissingMandatoryObject)
    }

    /// THE INVARIANT, stated directly. Once secure messaging is established,
    /// every response that `unprotect` RETURNS has either had its checksum
    /// verified or arrived with a failure status word in the clear. Nothing
    /// else may come back.
    ///
    /// Swept over every body up to four bytes drawn from the tag alphabet that
    /// matters, which is enough to reach both former early returns.
    @Test
    func noSuccessfulResponseIsEverReturnedUnverified() {
        let alphabet: [UInt8] = [0x87, 0x8E, 0x99, 0x02, 0x90, 0x00]
        var checked = 0
        for first in alphabet {
            for second in alphabet {
                for third in alphabet {
                    for fourth in alphabet {
                        let secureMessaging = makeSecureMessaging(algorithm: .aes)
                        let body = [first, second, third, fourth]
                        checked += 1
                        // No body of four bytes can carry a DO'99' AND a
                        // DO'8E', so every one of these must throw.
                        #expect(throws: (any Error).self, "body \(binToHexRep(body)) was returned unverified") {
                            try secureMessaging.unprotect(rapdu: ResponseAPDU(data: body,
                                                                              sw1: 0x90,
                                                                              sw2: 0x00))
                        }
                    }
                }
            }
        }
        #expect(checked == 1296)
    }

    /// A failure status word still passes through in the clear, unverified and
    /// on purpose: a secure messaging error is reported outside the channel.
    /// The fix must not have swallowed that.
    @Test
    func aFailureStatusWordStillPassesThroughInTheClear() throws {
        let secureMessaging = makeSecureMessaging(algorithm: .aes)
        let failure = ResponseAPDU(data: [], sw1: 0x69, sw2: 0x88)
        #expect(try secureMessaging.unprotect(rapdu: failure) == failure)
    }

    // MARK: - The comparison primitive

    @Test
    func constantTimeEqualsAgreesWithEqualityOnEveryShape() {
        #expect(constantTimeEquals([], []))
        #expect(constantTimeEquals([0x00], [0x00]))
        #expect(!constantTimeEquals([], [0x00]))
        #expect(!constantTimeEquals([0x00], []))
        #expect(!constantTimeEquals([0x00, 0x01], [0x00, 0x01, 0x02]))

        // Differences at the first, middle and last byte must all be caught —
        // the failure mode of a length-only or prefix-only comparison.
        let base: [UInt8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]
        for index in base.indices {
            var other = base
            other[index] ^= 0xFF
            #expect(!constantTimeEquals(base, other), "difference at index \(index) was missed")
        }
        #expect(constantTimeEquals(base, base))
    }
}
