//
//  SpecSecureMessagingVectorTests.swift
//  EIDKitTests
//
//  SECURE MESSAGING against the published transcript.
//
//  This library's secure-messaging tests have until now asserted STRUCTURE —
//  that the class byte carries the secure-messaging indication, that a DO'87'
//  appears when there is a body, that the counter advances. Structure is what
//  you can test without a known answer, and it is not enough: a wrong padding
//  length, a wrong counter width, a checksum computed over the wrong span, all
//  produce output with exactly the right structure.
//
//  ICAO Doc 9303 Part 11 prints a complete worked transcript for 3DES secure
//  messaging: three protected commands, three protected responses, the send
//  sequence counter at every step, and the recovered plaintext. It exercises
//  the whole path — DO'87' construction, DO'97', DO'8E', the retail MAC, the
//  counter, the padding, and unwrapping in the other direction. That is what
//  this file replays, in one session, on one `SecureMessaging` instance,
//  because replaying the steps independently would not test the counter.
//
//  FOR AES THERE IS NO PUBLISHED TRANSCRIPT. The corpus therefore carries a
//  BouncyCastle-computed one built on the PACE worked example's published
//  session keys. That is honest provenance and it is weaker evidence, and the
//  difference is written into the fixture rather than glossed.
//
//  NO RECORDED TRANSCRIPT AND NO CARD. Every octet here is printed in ICAO Doc
//  9303 or derived from values that are.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("Secure messaging against the published transcript")
struct SpecSecureMessagingVectorTests {

    private let corpus: SpecCorpus

    init() throws { corpus = try SpecCorpus.load() }

    /// The counter the session starts from, which is one less than the value
    /// the first command is protected under: both `protect` and `unprotect`
    /// increment before they use it.
    private func counterBeforeFirstCommand(_ vector: SpecVector) -> [UInt8] {
        let atFirstCommand = vector.inputBytes("counterBeforeCommandHex")
        var previous = atFirstCommand
        var index = previous.count - 1
        while index >= 0 {
            if previous[index] == 0x00 {
                previous[index] = 0xFF
                index -= 1
            } else {
                previous[index] -= 1
                break
            }
        }
        return previous
    }

    /// ICAO Doc 9303 Part 11, Appendix D to Part 11 — the full 3DES session,
    /// replayed in order.
    ///
    /// One instance for all three exchanges. Running them separately would let
    /// a broken counter pass, because each step would be handed the right
    /// starting value instead of having to arrive at it.
    @Test
    func theThreeDESTranscriptReplaysExactly() throws {
        let steps = corpus.vectors(in: "secureMessaging3DES")
            .sorted { $0.vectorName < $1.vectorName }
        try #require(steps.count == 3, "the 3DES transcript should have three exchanges")

        // Ordered as the document runs them, not alphabetically.
        let order = ["sm-3des-select", "sm-3des-readFirst", "sm-3des-readNext"]
        let ordered = order.map { corpus.vector(named: $0) }

        let first = ordered[0]
        let session = SecureMessaging(algorithm: .des,
                                      ksenc: first.inputBytes("sessionEncHex"),
                                      ksmac: first.inputBytes("sessionMacHex"),
                                      ssc: counterBeforeFirstCommand(first))

        for vector in ordered {
            // --- protect
            let plain = try CommandAPDU(rawEncoding: vector.inputBytes("plainCommandHex"))
            let protected = try session.protect(apdu: plain)
            let produced = try #require(protected.rawEncoding, "\(vector.citation) — no encoding")
            #expect(bytesToHex(produced) == vector.expectedHex("protectedCommandHex"),
                    "\(vector.citation) — protected command")

            // --- unprotect
            let statusWord = vector.expectedBytes("responseStatusHex")
            let response = ResponseAPDU(data: vector.expectedBytes("protectedResponseHex"),
                                        sw1: statusWord[0], sw2: statusWord[1])
            let recovered = try session.unprotect(rapdu: response)
            #expect(bytesToHex(recovered.data) == vector.expectedHex("recoveredResponseDataHex"),
                    "\(vector.citation) — recovered data")
            #expect(recovered.sw1 == statusWord[0] && recovered.sw2 == statusWord[1],
                    "\(vector.citation) — status word")
        }
    }

    /// The transcript must not survive a counter that starts one step out. If
    /// it does, the counter is not in the checksum and the test above proves
    /// nothing about it.
    ///
    /// NEGATIVE CONTROL. Everything else in this file is an equality; this is
    /// the assertion that the equalities are load-bearing.
    @Test
    func theTranscriptFailsWhenTheCounterStartsWrong() throws {
        let vector = corpus.vector(named: "sm-3des-select")
        let session = SecureMessaging(algorithm: .des,
                                      ksenc: vector.inputBytes("sessionEncHex"),
                                      ksmac: vector.inputBytes("sessionMacHex"),
                                      ssc: vector.inputBytes("counterBeforeCommandHex"))
        let plain = try CommandAPDU(rawEncoding: vector.inputBytes("plainCommandHex"))
        let produced = try #require(try session.protect(apdu: plain).rawEncoding)
        #expect(bytesToHex(produced) != vector.expectedHex("protectedCommandHex"),
                "a counter one step out produced the document's bytes anyway")
    }

    /// The checksum must not survive a flipped bit in the response, either.
    /// The DO'8E' verification is the only thing standing between a card and a
    /// forged answer, and this library has already shipped a version of it that
    /// compared a value against itself.
    @Test
    func aTamperedResponseIsRejected() throws {
        let vector = corpus.vector(named: "sm-3des-readFirst")
        for index in 0..<vector.expectedBytes("protectedResponseHex").count {
            let session = SecureMessaging(algorithm: .des,
                                          ksenc: vector.inputBytes("sessionEncHex"),
                                          ksmac: vector.inputBytes("sessionMacHex"),
                                          ssc: counterBeforeFirstCommand(vector))
            // Advance the counter to where the response is verified.
            let plain = try CommandAPDU(rawEncoding: vector.inputBytes("plainCommandHex"))
            _ = try session.protect(apdu: plain)

            var body = vector.expectedBytes("protectedResponseHex")
            body[index] ^= 0x01
            let statusWord = vector.expectedBytes("responseStatusHex")
            let response = ResponseAPDU(data: body, sw1: statusWord[0], sw2: statusWord[1])
            #expect(throws: (any Error).self, "a flipped bit at octet \(index) was accepted") {
                _ = try session.unprotect(rapdu: response)
            }
        }
    }

    /// AES secure messaging, against the BouncyCastle-computed transcript.
    ///
    /// Weaker evidence than the 3DES case above, and labelled as such: the
    /// session keys are published but the protected octets are not, so this
    /// says the two implementations agree, not that a document says so.
    @Test
    func theAESTranscriptMatchesTheIndependentImplementation() throws {
        let vector = corpus.vector(named: "sm-aes-protect")
        let session = SecureMessaging(algorithm: .aes,
                                      ksenc: vector.inputBytes("sessionEncHex"),
                                      ksmac: vector.inputBytes("sessionMacHex"),
                                      ssc: [UInt8](repeating: 0, count: 8))
        let plain = try CommandAPDU(rawEncoding: vector.inputBytes("plainCommandHex"))
        let produced = try #require(try session.protect(apdu: plain).rawEncoding)
        #expect(bytesToHex(produced) == vector.expectedHex("protectedCommandHex"),
                "\(vector.citation)")

        let response = corpus.vector(named: "sm-aes-unprotect")
        let statusWord = response.expectedBytes("responseStatusHex")
        let recovered = try session.unprotect(
            rapdu: ResponseAPDU(data: response.expectedBytes("protectedResponseHex"),
                                sw1: statusWord[0], sw2: statusWord[1])
        )
        #expect(bytesToHex(recovered.data) == response.expectedHex("recoveredResponseDataHex"),
                "\(response.citation)")
    }

    /// The AES initialisation vector is the counter enciphered in ECB mode
    /// under the session encryption key. It is not a constant and it is not the
    /// counter itself, and getting it wrong produces ciphertext that decrypts
    /// to nothing on the card with no diagnostic at this end.
    @Test
    func theAESInitialisationVectorIsTheEncipheredCounter() {
        var ran = 0
        for vector in corpus.vectors(in: "secureMessagingAES")
        where vector.vectorName.hasPrefix("sm-aes-iv-") {
            let produced = aesECBEncrypt(key: vector.inputBytes("sessionEncHex"),
                                         message: vector.inputBytes("counterHex"))
            #expect(bytesToHex(produced) == vector.expectedHex("ivHex"), "\(vector.citation)")
            ran += 1
        }
        #expect(ran == 4, "expected four initialisation vectors, ran \(ran)")
    }
}
