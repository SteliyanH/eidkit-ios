//
//  SecureMessagingTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// Secure messaging was transplanted, not rewritten, so these tests assert its
/// STRUCTURE — that the wrapped command has the right shape and the counter
/// advances — rather than pinning cryptographic output. Byte-parity against the
/// pre-extraction implementation and known-answer vectors from TR-03110 are
/// wave 2's, and are what the proof ladder requires before a push.
@Suite
struct SecureMessagingTests {

    private func makeSecureMessaging() -> SecureMessaging {
        SecureMessaging(algorithm: .aes,
                        ksenc: [UInt8](repeating: 0x11, count: 16),
                        ksmac: [UInt8](repeating: 0x22, count: 16),
                        ssc: [UInt8](repeating: 0x00, count: 8))
    }

    @Test
    func protectedCommandHasSecureMessagingClassAndAChecksum() throws {
        let secureMessaging = makeSecureMessaging()
        let protected = try secureMessaging.protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02], le: nil)
        )
        let bytes = try #require(protected.rawEncoding)
        // Class byte carries the secure messaging indication.
        #expect(bytes[0] == 0x0C)
        #expect(bytes[1] == 0xA4)
        // DO'87' for the encrypted body, then DO'8E' for the checksum.
        #expect(bytes[5] == 0x87)
        #expect(bytes.contains(0x8E))
    }

    @Test
    func aCommandWithNoBodyGetsNoDO87() throws {
        // This is the reason CommandAPDU normalises an empty body to nil, the
        // way CoreNFC does. A chunked read carries no data field, and adding a
        // DO'87' to it would be a command no card has ever answered.
        let secureMessaging = makeSecureMessaging()
        let protected = try secureMessaging.protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: [], le: 0xE7)
        )
        let bytes = try #require(protected.rawEncoding)
        #expect(bytes[0] == 0x0C)
        // First data object is DO'97' (expected length), not DO'87'.
        #expect(bytes[5] == 0x97)
    }

    @Test
    func sendSequenceCounterAdvancesEveryCommand() throws {
        let secureMessaging = makeSecureMessaging()
        let command = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02], le: nil)
        let first = try #require(try secureMessaging.protect(apdu: command).rawEncoding)
        let second = try #require(try secureMessaging.protect(apdu: command).rawEncoding)
        // Same plaintext, different counter, therefore different ciphertext and
        // a different checksum. A counter that failed to advance would show up
        // here as identical bytes.
        #expect(first != second)
    }

    @Test
    func secureMessagingErrorPassesThroughUnwrapped() throws {
        let secureMessaging = makeSecureMessaging()
        let failure = ResponseAPDU(data: [], sw1: 0x69, sw2: 0x88)
        #expect(try secureMessaging.unprotect(rapdu: failure) == failure)
    }

    @Test
    func malformedDataObjectThrowsRatherThanTrapping() {
        let secureMessaging = makeSecureMessaging()
        // DO'87' claiming far more content than the response contains.
        let malformed = ResponseAPDU(data: [0x87, 0x40, 0x01, 0xAA], sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: malformed)
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x87))
    }

    @Test
    func dataObjectWithABadPaddingIndicatorIsRejected() {
        let secureMessaging = makeSecureMessaging()
        // The byte after the length must be 0x01.
        let malformed = ResponseAPDU(data: [0x87, 0x03, 0x02, 0xAA, 0xBB], sw1: 0x90, sw2: 0x00)
        #expect(throws: (any Error).self) {
            try secureMessaging.unprotect(rapdu: malformed)
        }
    }

    @Test
    func missingChecksumIsRejected() {
        let secureMessaging = makeSecureMessaging()
        // DO'99' present, DO'8E' absent.
        let response = ResponseAPDU(data: [0x99, 0x02, 0x90, 0x00, 0x00], sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: response)
        }
        #expect(error == .secureMessagingMissingMandatoryObject)
    }

    /// THIS TEST USED TO ASSERT THE BUG. It required `unprotect` to return
    /// normally for a response too short to carry a DO'99' — which is exactly
    /// the path that returned a forged, unauthenticated status word without
    /// ever checking a MAC. "Does not trap" was the right instinct; "does not
    /// throw" was the wrong conclusion. It must throw.
    ///
    /// The full argument and the forgery it permitted are in
    /// SecureMessagingIntegrityTests.
    @Test
    func truncatedResponseThrowsRatherThanTrapping() {
        let secureMessaging = makeSecureMessaging()
        let response = ResponseAPDU(data: [0x99], sw1: 0x90, sw2: 0x00)
        let error = #expect(throws: CardError.self) {
            try secureMessaging.unprotect(rapdu: response)
        }
        #expect(error == .secureMessagingDataObjectMalformed(tag: 0x99))
    }
}
