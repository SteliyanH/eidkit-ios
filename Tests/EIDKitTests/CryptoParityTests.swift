//
//  CryptoParityTests.swift
//  EIDKitTests
//
//  RUNG 1 OF THE PROOF LADDER — the assertions.
//
//  Every vector here was captured from the pre-migration implementation at
//  b05558f and committed to Fixtures/crypto-parity-vectors.json. A migrated
//  function that does not reproduce these bytes exactly has changed behaviour,
//  and a changed behaviour in this layer is a card that stops working in the
//  field with no diagnostic.
//
//  Two divergences are INTENDED and are asserted deliberately elsewhere:
//    - the DO'8E' verification, in SecureMessagingIntegrityTests
//    - the Diffie-Hellman short shared secret, in DHSharedSecretParityTests
//  Nothing else may move.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

/// The committed golden file, decoded.
struct ParityFixture: Decodable {
    struct CMACVector: Decodable {
        let name: String
        let keyHex: String
        let messageHex: String
        let expectedHex: String
    }

    struct ECPublicKeyVector: Decodable {
        let name: String
        let nid: Int32
        let privateScalarHex: String
        let expectedPublicPointHex: String
    }

    struct ECSharedSecretVector: Decodable {
        let name: String
        let nid: Int32
        let ourPrivateHex: String
        let peerPrivateHex: String
        let peerPublicPointHex: String
        let expectedSecretHex: String
    }

    struct DHGroupVector: Decodable {
        let index: Int
        let name: String
        let pHex: String
        let qHex: String
        let gHex: String
    }

    struct DHSharedSecretVector: Decodable {
        let name: String
        let groupIndex: Int
        let ourPrivateHex: String
        let peerPrivateHex: String
        let peerPublicHex: String
        let baselineSecretHex: String
        let trueSecretHex: String
    }

    /// The Generic Mapping baseline: `g' = g^s . H mod p` as
    /// `doDHMappingAgreement` produced it before the finite-field mapping moved
    /// onto OSSL_PARAM. `p` and `q` are pinned beside `g'` because the mapping
    /// must move the generator and NOTHING else.
    struct DHMappedGeneratorVector: Decodable {
        let name: String
        let groupIndex: Int
        let ourPrivateHex: String
        let peerPrivateHex: String
        let nonceHex: String
        let expectedPHex: String
        let expectedQHex: String
        let expectedMappedGHex: String
    }

    struct OIDVector: Decodable {
        let oid: String
        let expectedHex: String
    }

    let capturedFromCommit: String
    let aesCmac: [CMACVector]
    let ecPublicKeyEncoding: [ECPublicKeyVector]
    let ecSharedSecret: [ECSharedSecretVector]
    let dhGroups: [DHGroupVector]
    let dhSharedSecret: [DHSharedSecretVector]
    let dhMappedGenerator: [DHMappedGeneratorVector]
    let oidEncoding: [OIDVector]

    static func load() throws -> ParityFixture {
        guard let url = Bundle.module.url(forResource: "crypto-parity-vectors",
                                          withExtension: "json",
                                          subdirectory: "Fixtures")
                ?? Bundle.module.url(forResource: "crypto-parity-vectors", withExtension: "json") else {
            throw XCTSkip("the parity fixture is not in the test bundle")
        }
        return try JSONDecoder().decode(ParityFixture.self, from: Data(contentsOf: url))
    }
}

final class CryptoParityTests: XCTestCase {

    /// Loaded once. An implicitly unwrapped property would be shorter and
    /// would also turn "the fixture is missing" into a crash inside every test
    /// rather than one clear failure.
    private static let loaded = try? ParityFixture.load()

    private func requireFixture() throws -> ParityFixture {
        try XCTUnwrap(Self.loaded, "the parity fixture did not load from the test bundle")
    }

    /// If this fires the fixture never loaded and every assertion below is
    /// vacuously passing over an empty array — the classic way a golden-file
    /// suite becomes decorative.
    func testTheFixtureIsPresentAndNotEmpty() throws {
        let fixture = try requireFixture()
        XCTAssertEqual(fixture.capturedFromCommit, "b05558f")
        XCTAssertFalse(fixture.aesCmac.isEmpty)
        XCTAssertFalse(fixture.ecPublicKeyEncoding.isEmpty)
        XCTAssertFalse(fixture.ecSharedSecret.isEmpty)
        XCTAssertEqual(fixture.dhGroups.count, 3)
        XCTAssertFalse(fixture.dhSharedSecret.isEmpty)
        // Six mapped-generator vectors: four carried over from the shared-secret
        // inputs, plus a searched-for SHORT-SECRET exponent in each of the two
        // 2048-bit groups. If this ever reads three, a group lost its hazard
        // vector and the assertion that needs it is passing vacuously.
        XCTAssertEqual(fixture.dhMappedGenerator.count, 6)
        XCTAssertEqual(fixture.dhMappedGenerator.filter { $0.name.contains("SHORT-SECRET") }.count, 3)
        XCTAssertFalse(fixture.oidEncoding.isEmpty)
    }

    // MARK: - CMAC

    func testAESCMACReproducesTheBaselineBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.aesCmac {
            let produced = OpenSSLUtils.generateAESCMAC(key: hexToBytes(vector.keyHex),
                                                        message: hexToBytes(vector.messageHex))
            XCTAssertEqual(bytesToHex(produced), vector.expectedHex, "CMAC diverged at \(vector.name)")
        }
    }

    /// The MAC the rest of the library actually calls, rather than the OpenSSL
    /// helper underneath it. A substitution that fixed `generateAESCMAC` but
    /// broke the routing through `mac(algorithm:key:msg:)` would pass the test
    /// above and fail every APDU on a card.
    func testTheSecureMessagingMACRoutesToTheSameBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.aesCmac {
            let key = hexToBytes(vector.keyHex)
            let produced = mac(algorithm: .aes, key: key, msg: hexToBytes(vector.messageHex))
            XCTAssertEqual(bytesToHex(produced), vector.expectedHex, "aesMAC diverged at \(vector.name)")
        }
    }

    // MARK: - Public key encoding

    func testECPublicKeyEncodingReproducesTheBaselineBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.ecPublicKeyEncoding {
            guard let key = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                      privateScalarHex: vector.privateScalarHex) else {
                XCTFail("could not build the key for \(vector.name)")
                continue
            }
            defer { EVP_PKEY_free(key) }
            let encoded = OpenSSLUtils.getPublicKeyData(from: key)
            XCTAssertEqual(bytesToHex(encoded ?? []), vector.expectedPublicPointHex,
                           "public key encoding diverged at \(vector.name)")
        }
    }

    /// Encode, decode, encode again. `decodePublicKeyFromBytes` has no golden
    /// output of its own — it returns an opaque handle — so its parity is
    /// stated as the round trip, which is the property PACE step 3 depends on.
    func testDecodingAPublicKeyRoundTripsToTheSameOctets() throws {
        let fixture = try requireFixture()
        for vector in fixture.ecPublicKeyEncoding {
            guard let params = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                         privateScalarHex: vector.privateScalarHex) else {
                XCTFail("could not build the key for \(vector.name)")
                continue
            }
            defer { EVP_PKEY_free(params) }
            let octets = hexToBytes(vector.expectedPublicPointHex)
            guard let decoded = OpenSSLUtils.decodePublicKeyFromBytes(pubKeyData: octets, params: params) else {
                XCTFail("could not decode the public key for \(vector.name)")
                continue
            }
            defer { EVP_PKEY_free(decoded) }
            XCTAssertEqual(bytesToHex(OpenSSLUtils.getPublicKeyData(from: decoded) ?? []),
                           vector.expectedPublicPointHex,
                           "public key round trip diverged at \(vector.name)")
        }
    }

    // MARK: - Key agreement

    func testECSharedSecretReproducesTheBaselineBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.ecSharedSecret {
            guard let ours = OpenSSLTestKeys.ecKeyPair(nid: vector.nid, privateScalarHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                         privateScalarHex: vector.peerPrivateHex) else {
                XCTFail("could not build the keys for \(vector.name)")
                continue
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            XCTAssertEqual(bytesToHex(OpenSSLUtils.getPublicKeyData(from: theirs) ?? []),
                           vector.peerPublicPointHex, "peer key diverged at \(vector.name)")
            let secret = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            XCTAssertEqual(bytesToHex(secret), vector.expectedSecretHex,
                           "EC shared secret diverged at \(vector.name)")
        }
    }

    /// The peer public key as it arrives in PACE step 3 — as OCTETS off the
    /// card, decoded against the ephemeral parameters — rather than as a key
    /// object the test happened to keep. This is the code path the card
    /// exercises.
    func testECSharedSecretAgreesWhenThePeerArrivesAsOctets() throws {
        let fixture = try requireFixture()
        for vector in fixture.ecSharedSecret {
            guard let ours = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                       privateScalarHex: vector.ourPrivateHex) else {
                XCTFail("could not build our key for \(vector.name)")
                continue
            }
            defer { EVP_PKEY_free(ours) }
            guard let peer = OpenSSLUtils.decodePublicKeyFromBytes(
                pubKeyData: hexToBytes(vector.peerPublicPointHex), params: ours) else {
                XCTFail("could not decode the peer key for \(vector.name)")
                continue
            }
            defer { EVP_PKEY_free(peer) }
            XCTAssertEqual(bytesToHex(OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: peer)),
                           vector.expectedSecretHex, "EC shared secret diverged at \(vector.name)")
        }
    }

    // MARK: - Diffie-Hellman groups

    /// The RFC 5114 groups, pinned. This is what proves the named-group
    /// migration: `dh_1024_160` must BE the group `DH_get_1024_160()` returned.
    /// A wrong group name would still produce a working key exchange between
    /// two copies of this library and fail against every card in the world.
    func testTheDHGroupParametersAreTheOnesTheBaselineUsed() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhGroups {
            guard let parameters = OpenSSLTestKeys.dhGroupParameters(index: vector.index) else {
                XCTFail("could not read group \(vector.name)")
                continue
            }
            XCTAssertEqual(bytesToHex(parameters.p), vector.pHex, "p diverged for \(vector.name)")
            XCTAssertEqual(bytesToHex(parameters.q), vector.qHex, "q diverged for \(vector.name)")
            XCTAssertEqual(bytesToHex(parameters.g), vector.gHex, "g diverged for \(vector.name)")
        }
    }

    // MARK: - Object identifiers

    func testObjectIdentifierEncodingReproducesTheBaselineBytes() throws {
        let fixture = try requireFixture()
        for vector in fixture.oidEncoding {
            XCTAssertEqual(bytesToHex(OpenSSLUtils.asn1EncodeOID(oid: vector.oid)),
                           vector.expectedHex, "OID encoding diverged for \(vector.oid)")
        }
    }

    /// The context-tag variant TR-03110 uses inside an authentication template.
    func testObjectIdentifierWithTheContextTagReplacesOnlyTheFirstByte() throws {
        let fixture = try requireFixture()
        for vector in fixture.oidEncoding {
            let universal = hexToBytes(vector.expectedHex)
            let contextual = oidToBytes(oid: vector.oid, replaceTag: true)
            XCTAssertEqual(contextual.first, 0x80)
            XCTAssertEqual([UInt8](contextual.dropFirst()), [UInt8](universal.dropFirst()))
        }
    }
}
