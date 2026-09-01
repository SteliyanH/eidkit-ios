//
//  GenericMappingTests.swift
//  EIDKitTests
//
//  PACE GENERIC MAPPING — the step that has no golden vector and the one the
//  OpenSSL 3 migration is most likely to break silently.
//
//  Step 2 replaces the curve's generator: G' = s.G + H, where s is the nonce
//  the card encrypted and H the shared point from the mapping key exchange.
//  Everything after it — the ephemeral key pair, the shared secret, the session
//  keys — lives in a group whose generator is NOT the curve's standard one.
//
//  A migration that let the standard generator back in would produce a key that
//  is well formed, on the right curve, of the right length, and useless. No
//  byte-parity vector can catch it, because both keys are random. These tests
//  can: they recompute G' independently, from the specification, and check that
//  it is the generator the ephemeral key was actually generated over.
//
//  Every input is synthesised. There is no card in this file.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

final class GenericMappingTests: XCTestCase {

    /// Brainpool and NIST both, since TR-03110 defaults to Brainpool and the
    /// two take different code paths through OpenSSL's curve tables.
    private static let curves: [(name: String, parameterId: Int, nid: Int32)] = [
        ("brainpoolP256r1", PACEInfo.paramIDECPBrainpoolP256R1, NID_brainpoolP256r1),
        ("brainpoolP384r1", PACEInfo.paramIDECPBrainpoolP384R1, NID_brainpoolP384r1),
        ("prime256v1", PACEInfo.paramIDECPNISTP256R1, NID_X9_62_prime256v1)
    ]

    private func handler(parameterId: Int) throws -> PACEHandler {
        let cardAccess = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                                 parameterId: parameterId)
        return try PACEHandler(cardAccess: cardAccess, channel: SilentPACEChannel())
    }

    /// One complete mapping, performed the way step 2 performs it: our mapping
    /// key, the card's mapping public key, and a nonce.
    private struct Mapping {
        let ephemeralParams: OpaquePointer
        let expectedGenerator: [UInt8]
        let standardGenerator: [UInt8]
    }

    private func performMapping(curve: (name: String, parameterId: Int, nid: Int32),
                                nonceHex: String) throws -> Mapping {
        let handler = try handler(parameterId: curve.parameterId)

        let ourMappingKey = try handler.paceInfo.createMappingKey()
        defer { EVP_PKEY_free(ourMappingKey) }
        // The card's side, played by a second freshly generated mapping key.
        let cardMappingKey = try handler.paceInfo.createMappingKey()
        defer { EVP_PKEY_free(cardMappingKey) }
        let cardPublicKeyData = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: cardMappingKey))

        let nonce = try XCTUnwrap(OpenSSLTestKeys.bignum(fromHex: nonceHex))
        defer { BN_free(nonce) }

        // H, the shared secret point. Computed by the implementation because
        // it is an EC_POINT and not an octet string; its correctness is
        // established by the agreement assertion below.
        let sharedPoint = try XCTUnwrap(handler.computeECDHMappingKeyPoint(privateKey: ourMappingKey,
                                                                          inputKey: cardPublicKeyData),
                                        "no shared mapping point for \(curve.name)")
        defer { EC_POINT_free(sharedPoint) }

        let group = try XCTUnwrap(EC_GROUP_new_by_curve_name(curve.nid))
        defer { EC_GROUP_free(group) }
        let sharedPointOctets = try XCTUnwrap(OpenSSLTestKeys.pointOctets(group: group, point: sharedPoint))

        let ephemeralParams = try handler.doECDHMappingAgreement(mappingKey: ourMappingKey,
                                                                 cardPublicKeyData: cardPublicKeyData,
                                                                 nonce: nonce)
        let expected = try XCTUnwrap(
            OpenSSLTestKeys.expectedMappedGenerator(nid: curve.nid,
                                                    nonce: OpenSSLTestKeys.bignumToBytes(nonce),
                                                    sharedPoint: sharedPointOctets),
            "could not recompute the mapped generator for \(curve.name)")
        let standard = try XCTUnwrap(OpenSSLTestKeys.standardGeneratorOctets(nid: curve.nid))
        return Mapping(ephemeralParams: ephemeralParams,
                       expectedGenerator: expected,
                       standardGenerator: standard)
    }

    /// Both parties must arrive at the same mapping point H. If they do not,
    /// every assertion below is measuring the wrong thing.
    func testBothPartiesComputeTheSameMappingPoint() throws {
        for curve in Self.curves {
            let handler = try handler(parameterId: curve.parameterId)
            let ours = try handler.paceInfo.createMappingKey()
            defer { EVP_PKEY_free(ours) }
            let theirs = try handler.paceInfo.createMappingKey()
            defer { EVP_PKEY_free(theirs) }
            let ourPublic = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: ours))
            let theirPublic = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: theirs))

            let group = try XCTUnwrap(EC_GROUP_new_by_curve_name(curve.nid))
            defer { EC_GROUP_free(group) }
            let ourView = try XCTUnwrap(handler.computeECDHMappingKeyPoint(privateKey: ours,
                                                                          inputKey: theirPublic))
            defer { EC_POINT_free(ourView) }
            let theirView = try XCTUnwrap(handler.computeECDHMappingKeyPoint(privateKey: theirs,
                                                                            inputKey: ourPublic))
            defer { EC_POINT_free(theirView) }
            XCTAssertEqual(OpenSSLTestKeys.pointOctets(group: group, point: ourView),
                           OpenSSLTestKeys.pointOctets(group: group, point: theirView),
                           "the parties disagree on the mapping point for \(curve.name)")
        }
    }

    /// THE SPECIFICATION CHECK. The generator installed in the ephemeral
    /// parameters must be s.G + H, recomputed here from TR-03110 §3.4.1 rather
    /// than taken from the implementation.
    func testTheEphemeralParametersCarryTheMappedGenerator() throws {
        for curve in Self.curves {
            let mapping = try performMapping(curve: curve, nonceHex: "A1B2C3D4E5F60718293A4B5C6D7E8F90")
            defer { EVP_PKEY_free(mapping.ephemeralParams) }
            let installed = try XCTUnwrap(OpenSSLTestKeys.generatorOctets(ofKey: mapping.ephemeralParams),
                                          "no generator on the ephemeral parameters for \(curve.name)")
            XCTAssertEqual(installed, mapping.expectedGenerator,
                           "the mapped generator is wrong for \(curve.name)")
            XCTAssertNotEqual(installed, mapping.standardGenerator,
                              "the mapping did not change the generator for \(curve.name)")
        }
    }

    /// THE MIGRATION GUARD. The ephemeral key pair must be generated over the
    /// MAPPED generator. This is the assertion that stands between the library
    /// and a key generation routine that quietly falls back to the named
    /// curve's standard parameters.
    func testTheEphemeralKeyIsGeneratedOverTheMappedGenerator() throws {
        for curve in Self.curves {
            let mapping = try performMapping(curve: curve, nonceHex: "0F1E2D3C4B5A69788796A5B4C3D2E1F0")
            defer { EVP_PKEY_free(mapping.ephemeralParams) }
            let handler = try handler(parameterId: curve.parameterId)
            let ephemeral = try handler.generateEphemeralKeyPair(over: mapping.ephemeralParams)
            defer { EVP_PKEY_free(ephemeral) }

            let installed = try XCTUnwrap(OpenSSLTestKeys.generatorOctets(ofKey: ephemeral),
                                          "no generator on the ephemeral key for \(curve.name)")
            XCTAssertEqual(installed, mapping.expectedGenerator,
                           "the ephemeral key was generated over the wrong generator for \(curve.name)")
            XCTAssertNotEqual(installed, mapping.standardGenerator,
                              "the ephemeral key fell back to the standard generator for \(curve.name)")

            let point = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: ephemeral))
            XCTAssertEqual(point.first, 0x04, "the ephemeral public key is not an uncompressed point")
        }
    }

    /// Two ephemeral keys over the same mapped parameters must agree on a
    /// shared secret. This is what PACE step 4 does, and it fails if the two
    /// sides ended up in different groups.
    func testTwoEphemeralKeysOverTheMappedGroupAgree() throws {
        for curve in Self.curves {
            let mapping = try performMapping(curve: curve, nonceHex: "11223344556677889900AABBCCDDEEFF")
            defer { EVP_PKEY_free(mapping.ephemeralParams) }
            let handler = try handler(parameterId: curve.parameterId)
            let ours = try handler.generateEphemeralKeyPair(over: mapping.ephemeralParams)
            defer { EVP_PKEY_free(ours) }
            let theirs = try handler.generateEphemeralKeyPair(over: mapping.ephemeralParams)
            defer { EVP_PKEY_free(theirs) }

            let ourView = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            let theirView = OpenSSLUtils.computeSharedSecret(privateKeyPair: theirs, publicKey: ours)
            XCTAssertFalse(ourView.isEmpty, "no shared secret over the mapped group for \(curve.name)")
            XCTAssertEqual(ourView, theirView, "the parties disagree over the mapped group for \(curve.name)")
        }
    }

    /// The card's ephemeral public key arrives as octets and is decoded against
    /// the MAPPED parameters. It must survive the round trip and still agree.
    func testTheCardEphemeralKeyDecodesAgainstTheMappedParameters() throws {
        for curve in Self.curves {
            let mapping = try performMapping(curve: curve, nonceHex: "FEDCBA98765432100123456789ABCDEF")
            defer { EVP_PKEY_free(mapping.ephemeralParams) }
            let handler = try handler(parameterId: curve.parameterId)
            let ours = try handler.generateEphemeralKeyPair(over: mapping.ephemeralParams)
            defer { EVP_PKEY_free(ours) }
            let cardKey = try handler.generateEphemeralKeyPair(over: mapping.ephemeralParams)
            defer { EVP_PKEY_free(cardKey) }
            let cardOctets = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: cardKey))

            let decoded = try XCTUnwrap(OpenSSLUtils.decodePublicKeyFromBytes(pubKeyData: cardOctets,
                                                                             params: ours),
                                        "could not decode the card key for \(curve.name)")
            defer { EVP_PKEY_free(decoded) }
            XCTAssertEqual(OpenSSLUtils.getPublicKeyData(from: decoded), cardOctets)
            XCTAssertEqual(OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: decoded),
                           OpenSSLUtils.computeSharedSecret(privateKeyPair: cardKey, publicKey: ours),
                           "decoding the card key changed the shared secret for \(curve.name)")
        }
    }
}
