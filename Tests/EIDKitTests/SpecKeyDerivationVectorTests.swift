//
//  SpecKeyDerivationVectorTests.swift
//  EIDKitTests
//
//  KEY DERIVATION against ICAO Doc 9303 Part 11 §9.7.1 and BSI TR-03110 Part 3
//  §A.2.3, using the worked examples both documents print.
//
//  The derivation is three lines of specification and it decides every session
//  key that follows it. Until now this library tested only its SHAPE — which
//  digest goes with which cipher, how long the answer is — because "the values
//  themselves are pinned by wave 2's known-answer vectors, not here". This is
//  that file.
//
//  ONE DIVERGENCE FROM THE DOCUMENT IS RECORDED HERE AND DELIBERATELY NOT
//  FIXED. See `threeDESKeysDivergeFromTheDocumentByExactlyTheirParityBits`.
//  The crypto core is to be reimplemented; correcting the current code now
//  would corrupt the baseline this corpus exists to establish, and the
//  replacement has to be measured against the document rather than against a
//  freshly patched predecessor.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("Key derivation against the published worked examples")
struct SpecKeyDerivationVectorTests {

    private let corpus: SpecCorpus
    private let derivation = SecureMessagingSessionKeyGenerator()

    init() throws { corpus = try SpecCorpus.load() }

    private static let counters: [Int: SecureMessagingSessionKeyGenerator.Mode] = [
        1: .encryption, 2: .mac, 3: .pace
    ]

    /// ISO/IEC 9797-1 and FIPS 46-3 set the low bit of each DES key octet for
    /// odd parity. DES itself discards those bits, so a key that skips the
    /// adjustment enciphers identically — which is exactly why the omission can
    /// live in shipping code unnoticed.
    private func oddParityAdjusted(_ key: [UInt8]) -> [UInt8] {
        key.map { octet in
            let stripped = octet & 0xFE
            return stripped.nonzeroBitCount % 2 == 0 ? stripped | 0x01 : stripped
        }
    }

    // MARK: - The seeds

    /// The seed is the leading 16 octets of SHA-1 over the document's own
    /// input string. If this is wrong nothing below it can be right.
    @Test
    func theSeedsMatchTheDocuments() {
        for name in ["bac-kseed", "pace-password-seed"] {
            let vector = corpus.vector(named: name)
            let source = Array(vector.inputText("mrzInformation").utf8)
            let digest = calcSHA1Hash(source)
            let expected = vector.expectedBytes("seedHex")
            #expect(bytesToHex(Array(digest.prefix(expected.count))) == vector.expectedHex("seedHex"),
                    "\(vector.citation)")
        }
    }

    // MARK: - AES, which passes

    /// BSI TR-03110 Part 3 §A.2.3, AES-128: the password-derived key, and the
    /// two session keys the PACE worked example ends on. These are the values
    /// the whole ceremony is judged by, and the implementation reproduces them.
    @Test
    func aes128DerivationsMatchThePACEWorkedExample() throws {
        for name in ["pace-password-key", "pace-agreement-brainpoolP256r1"] {
            let vector = corpus.vector(named: name)
            if vector.group == "keyDerivation" {
                let mode = try #require(Self.counters[vector.inputNumber("counter")])
                let produced = try derivation.deriveKey(keySeed: vector.inputBytes("seedHex"),
                                                        cipherAlgName: vector.inputText("cipher"),
                                                        keyLength: vector.inputNumber("keyBits"),
                                                        mode: mode)
                #expect(bytesToHex(produced) == vector.expectedHex("derivedHex"), "\(vector.citation)")
            } else {
                let secret = vector.expectedBytes("sharedSecretHex")
                let enc = try derivation.deriveKey(keySeed: secret, cipherAlgName: "AES",
                                                   keyLength: 128, mode: .encryption)
                let macKey = try derivation.deriveKey(keySeed: secret, cipherAlgName: "AES",
                                                      keyLength: 128, mode: .mac)
                #expect(bytesToHex(enc) == vector.expectedHex("sessionEncHex"), "\(vector.citation)")
                #expect(bytesToHex(macKey) == vector.expectedHex("sessionMacHex"), "\(vector.citation)")
            }
        }
    }

    /// AES-192 and AES-256 switch the derivation to SHA-256 and truncate to the
    /// key length. No worked example is published at either length, so these
    /// come from BouncyCastle over the same clause.
    @Test
    func aes192And256DerivationsMatchTheIndependentImplementation() throws {
        var ran = 0
        for vector in corpus.vectors(in: "keyDerivation")
        where vector.vectorName.hasPrefix("kdf-aes") {
            let mode = try #require(Self.counters[vector.inputNumber("counter")])
            let produced = try derivation.deriveKey(keySeed: vector.inputBytes("seedHex"),
                                                    cipherAlgName: vector.inputText("cipher"),
                                                    keyLength: vector.inputNumber("keyBits"),
                                                    mode: mode)
            #expect(bytesToHex(produced) == vector.expectedHex("derivedHex"), "\(vector.citation)")
            #expect(produced.count == vector.inputNumber("keyBits") / 8, "\(vector.citation) — length")
            ran += 1
        }
        #expect(ran == 4, "expected four AES-192/256 derivations, ran \(ran)")
    }

    // MARK: - 3DES, which does not

    /// IMPLEMENTATION DEFECT, RECORDED AND LEFT UNFIXED.
    ///
    /// ICAO Doc 9303 Part 11 §9.7.1.1 finishes the 3DES derivation by adjusting
    /// the parity bits of both halves, and the worked example prints the
    /// adjusted values. `SecureMessagingSessionKeyGenerator.deriveKey` returns
    /// the digest prefix and stops. The keys it produces therefore do NOT equal
    /// the ones the document prints.
    ///
    /// WHAT IT COSTS TODAY: nothing observable. DES discards the parity bits
    /// during key scheduling, so the two keys encipher identically, and
    /// CommonCrypto — like OpenSSL and like BouncyCastle — never checks them.
    ///
    /// WHAT IT COULD COST: anything that VALIDATES parity rejects the key
    /// outright rather than mis-enciphering with it. A hardware security module
    /// and Java's own `DESedeKeySpec.isParityAdjusted` both do. The failure
    /// would be a flat refusal at key import, on some platforms and not others.
    ///
    /// This test is written as a TRIPWIRE, not as an endorsement. It pins what
    /// the code does today, asserts that it differs from the document, and
    /// proves the difference is exactly the parity bits and nothing else. When
    /// the reimplementation adds the adjustment, this test fails and must be
    /// rewritten into a plain equality — which is the point.
    @Test
    func threeDESKeysDivergeFromTheDocumentByExactlyTheirParityBits() throws {
        for name in ["bac-kenc", "bac-kmac"] {
            let vector = corpus.vector(named: name)
            let mode = try #require(Self.counters[vector.inputNumber("counter")])
            let produced = try derivation.deriveKey(keySeed: vector.inputBytes("seedHex"),
                                                    cipherAlgName: "DESede",
                                                    keyLength: 128,
                                                    mode: mode)
            // TR-SAC 1.01 §4.2.1: the 24-octet key is E ‖ D ‖ E over a 16-octet
            // prefix, so the two-key form the document prints is the first 16.
            #expect(produced.count == 24, "\(vector.citation) — 3DES keys are E ‖ D ‖ E")
            let twoKeyForm = [UInt8](produced.prefix(16))
            #expect(bytesToHex([UInt8](produced.suffix(8))) == bytesToHex([UInt8](twoKeyForm.prefix(8))),
                    "\(vector.citation) — the third block must repeat the first")

            // 1. What the implementation produces today.
            #expect(bytesToHex(twoKeyForm) == vector.expectedHex("beforeParityAdjustmentHex"),
                    "\(vector.citation) — the digest prefix moved")
            // 2. It is NOT what the document prints. If this assertion ever
            //    fails, the defect has been fixed and this test is obsolete.
            let fixed = "\(vector.citation) — the parity adjustment appears to have been "
                + "added; replace this tripwire with a plain equality against the published value"
            #expect(bytesToHex(twoKeyForm) != vector.expectedHex("publishedHex"), "\(fixed)")
            // 3. And the only difference is the parity bits.
            #expect(bytesToHex(oddParityAdjusted(twoKeyForm)) == vector.expectedHex("publishedHex"),
                    "\(vector.citation) — the divergence is not confined to the parity bits")
        }
    }

    /// The parity helper above must actually change something, or assertion 3
    /// would pass for the wrong reason. A helper that returned its input would
    /// make the whole tripwire vacuous.
    @Test
    func theParityHelperIsNotTheIdentityFunction() {
        let vector = corpus.vector(named: "bac-kenc")
        let raw = vector.expectedBytes("beforeParityAdjustmentHex")
        #expect(oddParityAdjusted(raw) != raw, "the parity helper changed nothing")
        #expect(oddParityAdjusted(oddParityAdjusted(raw)) == oddParityAdjusted(raw),
                "the parity helper is not idempotent")
    }

    // MARK: - The vestigial parameter

    /// `deriveKey` takes a PACE password reference and never reads it.
    ///
    /// This is NOT a defect against the standard: TR-03110 Part 3 §A.2.3 makes
    /// the password key `KDF(π, 3)`, with no reference in the hash input, and
    /// the published worked example — which this suite reproduces exactly
    /// above — confirms it. The parameter is dead weight that reads like a
    /// contract, and the point of pinning it is that the reimplementation
    /// should drop it rather than reproduce it.
    @Test
    func thePasswordReferenceParameterHasNoEffect() throws {
        let vector = corpus.vector(named: "pace-password-key")
        let seed = vector.inputBytes("seedHex")
        var results: Set<String> = []
        for reference in [UInt8](arrayLiteral: 0, 1, 2, 255) {
            let produced = try derivation.deriveKey(keySeed: seed,
                                                    cipherAlgName: "AES",
                                                    keyLength: 128,
                                                    nonce: nil,
                                                    mode: .pace,
                                                    paceKeyReference: reference)
            results.insert(bytesToHex(produced))
        }
        #expect(results.count == 1, "the vestigial argument changed the derived key")
        #expect(results.first == vector.expectedHex("derivedHex"), "\(vector.citation)")
    }
}
