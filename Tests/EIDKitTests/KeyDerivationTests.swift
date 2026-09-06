//
//  KeyDerivationTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// Key derivation was transplanted verbatim. These tests fix its SHAPE — which
/// digest is implied by which cipher, and how long the resulting key is — which
/// is what the transplant could plausibly have got wrong. The values themselves
/// are pinned by wave 2's known-answer vectors, not here.
@Suite
struct KeyDerivationTests {

    private let generator = SecureMessagingSessionKeyGenerator()

    @Test
    func digestIsImpliedByCipherAndKeyLength() throws {
        // TR-SAC 1.01: the digest is never chosen independently.
        #expect(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "DESede", keyLength: 128) == "SHA1")
        #expect(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 128) == "SHA1")
        #expect(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 192) == "SHA256")
        #expect(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 256) == "SHA256")
    }

    @Test
    func unsupportedCombinationsThrowTypedErrors() {
        let error = #expect(throws: CardError.self) {
            try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
                cipherAlg: "AES", keyLength: 64)
        }
        #expect(error == .unsupportedKeyLength(cipher: "AES", keyLength: 64))
        #expect(throws: (any Error).self) {
            try generator.deriveKey(
                keySeed: [0x01], cipherAlgName: "Blowfish", keyLength: 128, mode: .encryption)
        }
    }

    @Test
    func derivedKeyLengths() throws {
        let seed: [UInt8] = Array(repeating: 0x3C, count: 32)
        #expect(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 128, mode: .encryption).count == 16)
        #expect(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 192, mode: .encryption).count == 24)
        #expect(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 256, mode: .encryption).count == 32)
        // TR-SAC 1.01 §4.2.1: 3DES keys are E ‖ D ‖ E, so 24 bytes from a
        // 16-byte digest prefix.
        #expect(try generator.deriveKey(keySeed: seed, cipherAlgName: "DESede",
                                               keyLength: 128, mode: .encryption).count == 24)
    }

    @Test
    func encryptionAndMacKeysDifferForTheSameSeed() throws {
        let seed: [UInt8] = Array(repeating: 0x7F, count: 32)
        let enc = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                          keyLength: 128, mode: .encryption)
        let mac = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                          keyLength: 128, mode: .mac)
        let pace = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                           keyLength: 128, mode: .pace)
        // The mode counter is the only difference in the hash input; if it were
        // dropped these would collide.
        #expect(enc != mac)
        #expect(enc != pace)
        #expect(mac != pace)
    }

    @Test
    func threeDESKeyIsEDE() throws {
        let seed: [UInt8] = Array(repeating: 0x01, count: 16)
        let key = try generator.deriveKey(keySeed: seed, cipherAlgName: "DESede",
                                          keyLength: 128, mode: .encryption)
        #expect(Array(key[0..<8]) == Array(key[16..<24]))
    }

    @Test
    func retailMACRejectsAShortKeyRatherThanIndexingPastIt() {
        #expect(desMAC(key: [0x01, 0x02], msg: [UInt8](repeating: 0, count: 8)).isEmpty)
    }

    @Test
    func aesCMACLength() {
        let mac = aesMAC(key: [UInt8](repeating: 0x11, count: 16),
                         msg: [UInt8](repeating: 0x22, count: 32))
        #expect(mac.count == 16)
    }

    @Test
    func hashAlgorithmAcceptsBothSpecSpellings() {
        #expect(HashAlgorithm(specName: "SHA-256") == .sha256)
        #expect(HashAlgorithm(specName: "SHA256") == .sha256)
        #expect(HashAlgorithm(specName: "sha1") == .sha1)
        #expect(HashAlgorithm(specName: "MD5") == nil)
    }
}
