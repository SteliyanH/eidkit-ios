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
//  and the document part company. Recorded, not fixed.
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

    /// IMPLEMENTATION DEFECT, RECORDED AND LEFT UNFIXED.
    ///
    /// `SecureMessaging` stores the counter in eight octets whatever the
    /// cipher, and widens it for AES by prefixing eight zeros at the moment of
    /// use. The stored value is therefore a 64-bit counter living in the low
    /// half of a field ICAO Doc 9303 Part 11 §9.8.7 defines as 128-bit, and
    /// `incSSC` wraps it with `&+`. At 2^64 exchanges the counter returns to
    /// zero instead of carrying into the upper half.
    ///
    /// The consequence is not a wrong byte, it is a REPEATED byte: the same
    /// counter yields the same initialisation vector and the same checksum
    /// input, so two different sessions of the same command produce identical
    /// ciphertext. That is the failure mode a counter exists to prevent.
    ///
    /// IT IS ALSO UNREACHABLE. 2^64 exchanges over a contactless link is not a
    /// number any card will see. This is recorded as a conformance divergence
    /// with a demonstrated consequence and a negligible exploit path — not as
    /// something to hurry. The reimplementation should carry the counter at the
    /// width its cipher specifies, at which point this test fails and should be
    /// replaced by one asserting the carry.
    @Test
    func theCounterWrapsAtTheEighthOctetInsteadOfCarrying() throws {
        // A session at the eight-octet maximum. Its first command advances the
        // counter past the end of the stored width.
        let wrapping = aesSession(startingAt: [UInt8](repeating: 0xFF, count: 8))
        _ = try wrapping.protect(apdu: sampleCommand())          // counter -> 0 or 2^64
        let afterWrap = try #require(try wrapping.protect(apdu: sampleCommand()).rawEncoding)

        // A fresh session, whose second value is unambiguously one.
        let fresh = aesSession(startingAt: [UInt8](repeating: 0, count: 8))
        let atOne = try #require(try fresh.protect(apdu: sampleCommand()).rawEncoding)

        // If the counter carried into the upper half, the wrapping session
        // would now be at 2^64 + 1 and these would differ. They do not: the
        // stored counter returned to zero and then to one, so a session that
        // has wrapped is byte-for-byte indistinguishable from a fresh one.
        let obsolete = "the counter carried past its eighth octet; this tripwire is obsolete "
            + "and should be replaced by an assertion that the carry is correct"
        #expect(bytesToHex(afterWrap) == bytesToHex(atOne), "\(obsolete)")
    }
}
