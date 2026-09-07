//
//  SpecSendSequenceCounterTests.swift
//  EIDKitTests
//
//  THE SEND SEQUENCE COUNTER — its increment rule and its width.
//
//  ICAO Doc 9303 Part 11 §9.8.7 makes the counter eight octets for 3DES and
//  SIXTEEN for AES, sets it to zero when PACE completes, and increments it
//  before every command and before every response. It is not a nonce that only
//  has to be unique: it is an input to the checksum and, under AES, the source
//  of the encipherment initialisation vector, so a counter that repeats repeats
//  an initialisation vector.
//
//  THE INCREMENT RULE IS PROVED BY THE TRANSCRIPT, not here. Replaying ICAO's
//  three published exchanges on one session only works if the counter advances
//  by exactly one, six times, in the right places — see
//  `SpecSecureMessagingVectorTests.theThreeDESTranscriptReplaysExactly`. That
//  is stronger than any assertion this file could make, because the document
//  prints the counter at every step.
//
//  WHAT IS LEFT FOR THIS FILE IS THE WIDTH, and it is where the implementation
//  and the document USED TO part company. The counter was stored eight octets
//  wide whatever the cipher and widened with a zero prefix at each point of
//  use, so it carried across eight octets and wrapped there. It is now stored
//  at the width its cipher specifies and carries across all of it. The test
//  that pinned the wrap is now `theCounterCarriesPastTheEighthOctetInsteadOfWrapping`.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("The send sequence counter")
struct SpecSendSequenceCounterTests {

    private let corpus: SpecCorpus

    init() throws { corpus = try SpecCorpus.load() }

    private func aesSession(startingAt counter: [UInt8]) -> SecureMessaging {
        let vector = corpus.vector(named: "sm-aes-protect")
        return SecureMessaging(algorithm: .aes,
                               ksenc: vector.inputBytes("sessionEncHex"),
                               ksmac: vector.inputBytes("sessionMacHex"),
                               ssc: counter)
    }

    private func sampleCommand() throws -> CommandAPDU {
        try CommandAPDU(rawEncoding: corpus.vector(named: "sm-aes-protect")
            .inputBytes("plainCommandHex"))
    }

    private func desSession(startingAt counter: [UInt8]) -> SecureMessaging {
        let vector = corpus.vector(named: "sm-3des-select")
        return SecureMessaging(algorithm: .des,
                               ksenc: vector.inputBytes("sessionEncHex"),
                               ksmac: vector.inputBytes("sessionMacHex"),
                               ssc: counter)
    }

    private func desCommand() throws -> CommandAPDU {
        try CommandAPDU(rawEncoding: corpus.vector(named: "sm-3des-select")
            .inputBytes("plainCommandHex"))
    }

    /// A session that has just completed PACE starts from zero, so its first
    /// command is protected under one. The AES transcript is built on exactly
    /// that assumption and would not reproduce if it were wrong.
    @Test
    func theFirstCommandAfterPACEIsProtectedUnderCounterOne() throws {
        let vector = corpus.vector(named: "sm-aes-protect")
        #expect(bytesToHex(vector.inputBytes("counterBeforeCommandHex"))
                == "0000000000000000" + "0000000000000001",
                "the corpus expects the first command under counter one")
        let session = aesSession(startingAt: [UInt8](repeating: 0, count: 8))
        let produced = try #require(try session.protect(apdu: sampleCommand()).rawEncoding)
        #expect(bytesToHex(produced) == vector.expectedHex("protectedCommandHex"), "\(vector.citation)")
    }

    /// Under AES the counter enters the checksum and the initialisation vector
    /// as sixteen octets, not eight. The corpus's initialisation vectors are
    /// computed over the full sixteen, and they reproduce, so the widening
    /// itself is right.
    @Test
    func theAESCounterIsSixteenOctetsWide() {
        for vector in corpus.vectors(in: "secureMessagingAES")
        where vector.vectorName.hasPrefix("sm-aes-iv-") {
            #expect(vector.inputBytes("counterHex").count == 16, "\(vector.citation)")
            let produced = aesECBEncrypt(key: vector.inputBytes("sessionEncHex"),
                                         message: vector.inputBytes("counterHex"))
            #expect(bytesToHex(produced) == vector.expectedHex("ivHex"), "\(vector.citation)")
        }
    }

    /// ICAO Doc 9303 Part 11 §9.8.7: under AES the counter is SIXTEEN octets,
    /// and an increment carries across all sixteen.
    ///
    /// THIS TEST USED TO ASSERT THE DEFECT. `SecureMessaging` stored the
    /// counter in eight octets whatever the cipher and prefixed eight zeros at
    /// the moment of use, so the stored value was a 64-bit counter sitting in
    /// the low half of a 128-bit field and `incSSC` wrapped it with `&+`. At
    /// 2^64 exchanges the counter returned to zero instead of carrying into the
    /// upper half, and a session that had wrapped was byte-for-byte
    /// indistinguishable from a fresh one — the same counter, the same
    /// initialisation vector, the same checksum input. That is the one failure
    /// a counter exists to prevent, and this file asserted it.
    ///
    /// It now carries. Below the boundary nothing moved: zero-prefixing an
    /// eight-octet counter yields the same sixteen octets as storing sixteen,
    /// which is why the published 3DES transcript and every AES vector
    /// reproduce unchanged.
    @Test
    func theCounterCarriesPastTheEighthOctetInsteadOfWrapping() throws {
        let vector = corpus.vector(named: "sm-aes-protect")
        // A session at what used to be the end of the stored width. Its first
        // command takes the counter past the eighth octet.
        let carrying = aesSession(startingAt: [UInt8](repeating: 0xFF, count: 8))
        _ = try carrying.protect(apdu: sampleCommand())          // counter -> 2^64
        let afterCarry = try #require(try carrying.protect(apdu: sampleCommand()).rawEncoding)

        // 1. THE CARRY ITSELF. The upper half holds one and the lower half has
        //    resumed counting; it did not return to zero.
        let expectedCounter: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0x01,
                                        0, 0, 0, 0, 0, 0, 0, 0x01]
        #expect(carrying.sendSequenceCounter == expectedCounter,
                "the counter did not carry into its upper half")

        // 2. AND IT REACHED THE BYTES. The initialisation vector is the counter
        //    enciphered in ECB mode, so a carry that never left the stored
        //    value would still be invisible on the wire. Recomputed here from
        //    the sixteen-octet counter literal above, not from the session.
        let sessionEnc = vector.inputBytes("sessionEncHex")
        let iv = aesECBEncrypt(key: sessionEnc, message: expectedCounter)
        let body = aesEncrypt(key: sessionEnc,
                              message: pad(vector.inputBytes("commandBodyHex"), blockSize: 16),
                              iv: iv)
        #expect(bytesToHex(afterCarry).contains(bytesToHex(body)),
                "the protected command was not enciphered under the carried counter")

        // 3. THE OLD ASSERTION, INVERTED. A fresh session's second command was
        //    byte-for-byte identical to this one before the fix, because both
        //    ran at counter one. They must now differ.
        let fresh = aesSession(startingAt: [UInt8](repeating: 0, count: 8))
        let atOne = try #require(try fresh.protect(apdu: sampleCommand()).rawEncoding)
        #expect(bytesToHex(afterCarry) != bytesToHex(atOne),
                "a session past 2^64 is still indistinguishable from a fresh one")
    }

    /// §9.8.7 makes the 3DES counter EIGHT octets, and eight is the whole
    /// field — so it is the 3DES session that wraps there, and it must keep
    /// doing so. The widening is for AES only; applying it to 3DES would put
    /// eight extra octets into every retail MAC and break the published
    /// transcript, which is the regression this asserts from the other side.
    @Test
    func theThreeDESCounterIsEightOctetsAndWrapsThere() throws {
        let atTheEnd = desSession(startingAt: [UInt8](repeating: 0xFF, count: 8))
        #expect(atTheEnd.sendSequenceCounter.count == 8, "the 3DES counter is eight octets")

        _ = try atTheEnd.protect(apdu: desCommand())             // counter -> 0
        #expect(atTheEnd.sendSequenceCounter == [UInt8](repeating: 0, count: 8),
                "the 3DES counter did not wrap within its eight-octet field")
        let afterWrap = try #require(try atTheEnd.protect(apdu: desCommand()).rawEncoding)

        let fresh = desSession(startingAt: [UInt8](repeating: 0, count: 8))
        let atOne = try #require(try fresh.protect(apdu: desCommand()).rawEncoding)
        #expect(bytesToHex(afterWrap) == bytesToHex(atOne),
                "the 3DES counter carried past a field that is only eight octets wide")
    }

    /// The AES session stores sixteen octets even when it is handed eight, and
    /// the eight it is handed are the LOW half. Every caller in this repository
    /// and every vector in the corpus passes a counter below 2^64, so this is
    /// the equivalence that makes the fix invisible to them.
    @Test
    func anEightOctetCounterIsWidenedIntoTheLowHalfUnderAES() {
        let widened = aesSession(startingAt: [UInt8](repeating: 0xAB, count: 8))
        #expect(widened.sendSequenceCounter
                == [UInt8](repeating: 0, count: 8) + [UInt8](repeating: 0xAB, count: 8),
                "the counter was not widened into the low half")
        #expect(SecureMessaging.zeroedCounter(for: .aes).count == 16)
        #expect(SecureMessaging.zeroedCounter(for: .des).count == 8)
    }
}
