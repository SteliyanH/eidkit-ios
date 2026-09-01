//
//  KeyDerivationTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Key derivation was transplanted verbatim. These tests fix its SHAPE — which
/// digest is implied by which cipher, and how long the resulting key is — which
/// is what the transplant could plausibly have got wrong. The values themselves
/// are pinned by wave 2's known-answer vectors, not here.
final class KeyDerivationTests: XCTestCase {

    private let generator = SecureMessagingSessionKeyGenerator()

    func testDigestIsImpliedByCipherAndKeyLength() throws {
        // TR-SAC 1.01: the digest is never chosen independently.
        XCTAssertEqual(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "DESede", keyLength: 128), "SHA1")
        XCTAssertEqual(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 128), "SHA1")
        XCTAssertEqual(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 192), "SHA256")
        XCTAssertEqual(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 256), "SHA256")
    }

    func testUnsupportedCombinationsThrowTypedErrors() {
        XCTAssertThrowsError(try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: "AES", keyLength: 64)) { error in
            XCTAssertEqual(error as? CardError, .unsupportedKeyLength(cipher: "AES", keyLength: 64))
        }
        XCTAssertThrowsError(try generator.deriveKey(
            keySeed: [0x01], cipherAlgName: "Blowfish", keyLength: 128, mode: .encryption))
    }

    func testDerivedKeyLengths() throws {
        let seed: [UInt8] = Array(repeating: 0x3C, count: 32)
        XCTAssertEqual(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 128, mode: .encryption).count, 16)
        XCTAssertEqual(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 192, mode: .encryption).count, 24)
        XCTAssertEqual(try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 256, mode: .encryption).count, 32)
        // TR-SAC 1.01 §4.2.1: 3DES keys are E ‖ D ‖ E, so 24 bytes from a
        // 16-byte digest prefix.
        XCTAssertEqual(try generator.deriveKey(keySeed: seed, cipherAlgName: "DESede",
                                               keyLength: 128, mode: .encryption).count, 24)
    }

    func testEncryptionAndMacKeysDifferForTheSameSeed() throws {
        let seed: [UInt8] = Array(repeating: 0x7F, count: 32)
        let enc = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                          keyLength: 128, mode: .encryption)
        let mac = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                          keyLength: 128, mode: .mac)
        let pace = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                           keyLength: 128, mode: .pace)
        // The mode counter is the only difference in the hash input; if it were
        // dropped these would collide.
        XCTAssertNotEqual(enc, mac)
        XCTAssertNotEqual(enc, pace)
        XCTAssertNotEqual(mac, pace)
    }

    func testThreeDESKeyIsEDE() throws {
        let seed: [UInt8] = Array(repeating: 0x01, count: 16)
        let key = try generator.deriveKey(keySeed: seed, cipherAlgName: "DESede",
                                          keyLength: 128, mode: .encryption)
        XCTAssertEqual(Array(key[0..<8]), Array(key[16..<24]))
    }

    func testRetailMACRejectsAShortKeyRatherThanIndexingPastIt() {
        XCTAssertTrue(desMAC(key: [0x01, 0x02], msg: [UInt8](repeating: 0, count: 8)).isEmpty)
    }

    func testAESCMACLength() {
        let mac = aesMAC(key: [UInt8](repeating: 0x11, count: 16),
                         msg: [UInt8](repeating: 0x22, count: 32))
        XCTAssertEqual(mac.count, 16)
    }

    func testHashAlgorithmAcceptsBothSpecSpellings() {
        XCTAssertEqual(HashAlgorithm(specName: "SHA-256"), .sha256)
        XCTAssertEqual(HashAlgorithm(specName: "SHA256"), .sha256)
        XCTAssertEqual(HashAlgorithm(specName: "sha1"), .sha1)
        XCTAssertNil(HashAlgorithm(specName: "MD5"))
    }
}
