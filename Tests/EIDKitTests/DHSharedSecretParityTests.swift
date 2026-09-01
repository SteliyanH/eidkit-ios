//
//  DHSharedSecretParityTests.swift
//  EIDKitTests
//
//  THE ZERO-STRIPPING HAZARD, MEASURED.
//
//  `DH_compute_key` returns the shared secret as a bignum rendered with no
//  leading zero bytes, and returns its LENGTH. The wave 1 implementation sized
//  its buffer at `DH_size`, called `DH_compute_key`, and then ignored the
//  returned length — handing back the whole buffer. When the secret is short
//  the result is the stripped secret LEFT-ALIGNED with trailing zeros: not the
//  secret, not a zero-padded secret, and not what the card computed. It happens
//  about once in 256 runs, so PACE over Diffie-Hellman works on most cards and
//  fails on some, with no diagnostic that points here.
//
//  The correct value is the fixed-length, left-zero-padded big-endian integer:
//  that is what BSI TR-03110 means by Z, what BouncyCastle hands Android, and
//  what the ECDH branch of this same function has always produced.
//
//  These tests assert the DIVERGENCE rather than hiding it. The short-secret
//  vector in the fixture was not chosen — `ParityVectorCapture` searched 134
//  candidates to find it.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

final class DHSharedSecretParityTests: XCTestCase {

    /// Loaded once. An implicitly unwrapped property would be shorter and
    /// would also turn "the fixture is missing" into a crash inside every test
    /// rather than one clear failure.
    private static let loaded = try? ParityFixture.load()

    private func requireFixture() throws -> ParityFixture {
        try XCTUnwrap(Self.loaded, "the parity fixture did not load from the test bundle")
    }

    /// The fixture must actually contain a short-secret case. Without one this
    /// whole file is theatre — which is exactly how this hazard ships.
    func testTheFixtureContainsAShortSharedSecretVector() throws {
        let fixture = try requireFixture()
        let short = try XCTUnwrap(fixture.dhSharedSecret.first { $0.name.contains("SHORT-SECRET") })
        XCTAssertNotEqual(short.baselineSecretHex, short.trueSecretHex,
                          "the short-secret vector no longer diverges; it is no longer a hazard vector")
        XCTAssertTrue(short.trueSecretHex.hasPrefix("00"),
                      "the true secret must have a leading zero byte or it is not a short secret")
    }

    /// Ground truth, independent of any OpenSSL derivation routine: the secret
    /// is `peerPublic^ourPrivate mod p`, left-zero-padded to the modulus width.
    private func trueSecret(_ vector: ParityFixture.DHSharedSecretVector) -> [UInt8]? {
        ParityVectorCapture.trueDHSecret(groupIndex: vector.groupIndex,
                                         ourPrivateHex: vector.ourPrivateHex,
                                         peerPublic: hexToBytes(vector.peerPublicHex))
    }

    /// The fixture's own arithmetic must be right before it can judge anything.
    func testTheFixturesTrueSecretsAreReproducible() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhSharedSecret {
            XCTAssertEqual(bytesToHex(trueSecret(vector) ?? []), vector.trueSecretHex,
                           "ground truth is not reproducible for \(vector.name)")
        }
    }

    /// THE SUBSTITUTION TEST. After the migration, `computeSharedSecret` must
    /// return the fixed-length zero-padded secret for EVERY vector — including
    /// the short one, where that is a DELIBERATE divergence from the wave 1
    /// baseline and the whole point of the exercise.
    func testComputeSharedSecretReturnsTheFixedLengthSecret() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhSharedSecret {
            guard let ours = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                       privateHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                         privateHex: vector.peerPrivateHex) else {
                XCTFail("could not build the keys for \(vector.name)")
                continue
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            XCTAssertEqual(bytesToHex(OpenSSLUtils.getPublicKeyData(from: theirs) ?? []),
                           vector.peerPublicHex, "peer public value diverged for \(vector.name)")
            let produced = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            XCTAssertEqual(bytesToHex(produced), vector.trueSecretHex,
                           "shared secret is not the fixed-length value for \(vector.name)")
        }
    }

    /// Parity, stated exactly: for every vector whose secret is NOT short the
    /// migrated function must reproduce the wave 1 bytes unchanged. Only the
    /// short case may move.
    func testUnaffectedVectorsStillReproduceTheWaveOneBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhSharedSecret where vector.baselineSecretHex == vector.trueSecretHex {
            guard let ours = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                       privateHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                         privateHex: vector.peerPrivateHex) else {
                XCTFail("could not build the keys for \(vector.name)")
                continue
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            XCTAssertEqual(bytesToHex(OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)),
                           vector.baselineSecretHex, "byte parity lost for \(vector.name)")
        }
    }

    /// Both parties must agree. A padding change applied to one side only would
    /// pass every test above and fail against a card.
    func testBothPartiesDeriveTheSameSecret() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhSharedSecret {
            guard let ours = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                       privateHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                         privateHex: vector.peerPrivateHex) else {
                XCTFail("could not build the keys for \(vector.name)")
                continue
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            let ourView = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            let theirView = OpenSSLUtils.computeSharedSecret(privateKeyPair: theirs, publicKey: ours)
            XCTAssertEqual(bytesToHex(ourView), bytesToHex(theirView),
                           "the two parties disagree for \(vector.name)")
        }
    }

    /// The consequence, made visible. A one-byte shift in the shared secret is
    /// a completely different pair of session keys, which is why the failure
    /// mode is "PACE fails on some cards" and not "data is slightly wrong".
    func testAOneByteShiftInTheSecretChangesEveryDerivedSessionKey() throws {
        let fixture = try requireFixture()
        let short = try XCTUnwrap(fixture.dhSharedSecret.first { $0.name.contains("SHORT-SECRET") })
        let generator = SecureMessagingSessionKeyGenerator()
        let fromBaseline = try generator.deriveKey(keySeed: hexToBytes(short.baselineSecretHex),
                                                   cipherAlgName: "AES", keyLength: 128, mode: .encryption)
        let fromTruth = try generator.deriveKey(keySeed: hexToBytes(short.trueSecretHex),
                                                cipherAlgName: "AES", keyLength: 128, mode: .encryption)
        XCTAssertNotEqual(fromBaseline, fromTruth)
        XCTAssertEqual(fromBaseline.count, 16)
        XCTAssertEqual(fromTruth.count, 16)
    }
}
