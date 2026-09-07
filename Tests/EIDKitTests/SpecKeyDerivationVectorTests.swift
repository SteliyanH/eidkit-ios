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
//  ONE DIVERGENCE FROM THE DOCUMENT WAS RECORDED HERE AND HAS SINCE BEEN
//  FIXED. The 3DES derivation stopped at the digest prefix and skipped the
//  parity adjustment §9.7.1.1 ends on, so its keys were not the published ones.
//  The test that pinned that divergence is now
//  `threeDESKeysMatchTheDocumentIncludingTheirParityBits` — a plain equality
//  against the published value, which is what a published-vector test should
//  have been all along. It fails against the unadjusted implementation, which
//  is how the fix was proved.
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

    // MARK: - 3DES, which now does too

    /// ICAO Doc 9303 Part 11 §9.7.1.1, Appendix D worked example: the derived
    /// 3DES keys are the ones the document prints, PARITY INCLUDED.
    ///
    /// THIS TEST USED TO ASSERT THE DEFECT. The derivation stopped at the
    /// digest prefix and never performed the parity adjustment the clause ends
    /// on, so the keys it produced were not the published ones, and this file
    /// pinned that divergence rather than fixing it. The fix landed; the
    /// tripwire that pinned the defect is now the equality that pins its
    /// absence, and it fails against the unadjusted derivation at assertion 1.
    ///
    /// WHY THE OMISSION SURVIVED AT ALL: nothing observable. DES discards the
    /// parity bits during key scheduling, so the adjusted and unadjusted keys
    /// encipher identically, and CommonCrypto — like OpenSSL and like
    /// BouncyCastle — never looks at them. What was wrong was the KEY
    /// MATERIAL, and anything that VALIDATES parity refuses it at import rather
    /// than mis-enciphering with it: Java's `DESedeKeySpec.isParityAdjusted`,
    /// hardware security modules, some middleware.
    @Test
    func threeDESKeysMatchTheDocumentIncludingTheirParityBits() throws {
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

            // 1. THE PUBLISHED VALUE, exactly. This is the assertion the
            //    unadjusted derivation fails.
            #expect(bytesToHex(twoKeyForm) == vector.expectedHex("publishedHex"),
                    "\(vector.citation) — the derived key is not the published one")
            // 2. It is NOT the bare digest prefix. Stated separately so that a
            //    derivation which quietly dropped the adjustment again could
            //    not pass by luck: assertion 1 could in principle be satisfied
            //    by a seed whose digest is already parity-adjusted, this cannot.
            #expect(bytesToHex(twoKeyForm) != vector.expectedHex("beforeParityAdjustmentHex"),
                    "\(vector.citation) — the derivation stopped at the digest prefix")
            // 3. The adjustment changed the parity bits and NOTHING else: strip
            //    the low bit of every octet and the digest prefix reappears.
            let stripped = twoKeyForm.map { $0 & 0xFE }
            #expect(bytesToHex(stripped)
                    == bytesToHex(vector.expectedBytes("beforeParityAdjustmentHex").map { $0 & 0xFE }),
                    "\(vector.citation) — the derivation changed more than the parity bits")
            // 4. Every octet of the full 24, not just the two-key form, now
            //    carries odd parity. This is the predicate
            //    `DESedeKeySpec.isParityAdjusted` applies at key import.
            #expect(produced.allSatisfy { $0.nonzeroBitCount % 2 == 1 },
                    "\(vector.citation) — an octet of the key is not odd-parity")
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
