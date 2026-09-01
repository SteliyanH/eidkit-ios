//
//  MappingKeyParityTests.swift
//  EIDKitTests
//
//  PARITY FOR A RANDOMISED FUNCTION.
//
//  `PACEInfo.createMappingKey()` generates a fresh key on every call, so there
//  are no output bytes to pin. What CAN be pinned — and what actually matters —
//  is the DOMAIN it generates into. A migration that swapped
//  `DH_get_2048_256()` for a differently named group would still produce a
//  working key exchange between two copies of this library and would fail
//  against every card in the world, because the card is on the group BSI
//  TR-03110 Table 6 names.
//
//  So: the group parameters are compared against the same golden fixture the
//  rest of the harness uses, and the key material is checked for the properties
//  the PACE ceremony depends on.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

final class MappingKeyParityTests: XCTestCase {

    private static let loaded = try? ParityFixture.load()

    private func requireFixture() throws -> ParityFixture {
        try XCTUnwrap(Self.loaded, "the parity fixture did not load from the test bundle")
    }

    /// TR-03110 Table 6 maps parameter identifiers 0, 1 and 2 to the three
    /// RFC 5114 groups, and everything from 8 upward to a named curve.
    private func paceInfo(oid: String, parameterId: Int) -> PACEInfo {
        PACEInfo(oid: oid, version: 2, parameterId: parameterId)
    }

    // MARK: - Diffie-Hellman

    /// THE TEST THAT GUARDS THE NAMED-GROUP MIGRATION. The generated key must
    /// live in the same p, q, g the deprecated `DH_get_*` calls returned.
    func testTheDHMappingKeyIsGeneratedInTheRFC5114Group() throws {
        let fixture = try requireFixture()
        for group in fixture.dhGroups {
            let info = paceInfo(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128, parameterId: group.index)
            let key = try info.createMappingKey()
            defer { EVP_PKEY_free(key) }

            let parameters = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: key),
                                           "no finite-field parameters on the key for \(group.name)")
            XCTAssertEqual(bytesToHex(parameters.p), group.pHex, "p diverged for \(group.name)")
            XCTAssertEqual(bytesToHex(parameters.q), group.qHex, "q diverged for \(group.name)")
            XCTAssertEqual(bytesToHex(parameters.g), group.gHex, "g diverged for \(group.name)")
        }
    }

    /// The key must actually carry a private component, or the mapping
    /// agreement has nothing to compute with.
    func testTheDHMappingKeyIsAKeyPairAndNotJustParameters() throws {
        for index in 0...2 {
            let info = paceInfo(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128, parameterId: index)
            let key = try info.createMappingKey()
            defer { EVP_PKEY_free(key) }

            let publicValue = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: key))
            XCTAssertFalse(publicValue.isEmpty, "no public value in group \(index)")

            var privateValue: OpaquePointer?
            XCTAssertEqual(EVP_PKEY_get_bn_param(key, "priv", &privateValue), 1,
                           "no private value in group \(index)")
            if let privateValue {
                XCTAssertGreaterThan(BN_num_bits(privateValue), 0)
                BN_free(privateValue)
            }
        }
    }

    /// Two calls must not return the same key. A named-group migration that
    /// generated parameters but forgot the key would produce a constant, and
    /// every test above would still pass.
    func testEveryDHMappingKeyIsFresh() throws {
        let info = paceInfo(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128, parameterId: 0)
        let first = try info.createMappingKey()
        defer { EVP_PKEY_free(first) }
        let second = try info.createMappingKey()
        defer { EVP_PKEY_free(second) }
        XCTAssertNotEqual(OpenSSLUtils.getPublicKeyData(from: first),
                          OpenSSLUtils.getPublicKeyData(from: second))
    }

    // MARK: - Elliptic curve

    /// Every curve TR-03110 Table 6 names, including the Brainpool ones that
    /// are the reason this library carries OpenSSL at all.
    private static let curves: [(parameterId: Int, nid: Int32)] = [
        (PACEInfo.paramIDECPNISTP192R1, NID_X9_62_prime192v1),
        (PACEInfo.paramIDECPBrainpoolP192R1, NID_brainpoolP192r1),
        (PACEInfo.paramIDECPNISTP224R1, NID_secp224r1),
        (PACEInfo.paramIDECPBrainpoolP224R1, NID_brainpoolP224r1),
        (PACEInfo.paramIDECPNISTP256R1, NID_X9_62_prime256v1),
        (PACEInfo.paramIDECPBrainpoolP256R1, NID_brainpoolP256r1),
        (PACEInfo.paramIDECPBrainpoolP320R1, NID_brainpoolP320r1),
        (PACEInfo.paramIDECPNISTP384R1, NID_secp384r1),
        (PACEInfo.paramIDECPBrainpoolP384R1, NID_brainpoolP384r1),
        (PACEInfo.paramIDECPBrainpoolP512R1, NID_brainpoolP512r1),
        (PACEInfo.paramIDECPNISTP521R1, NID_secp521r1)
    ]

    func testTheECMappingKeyIsGeneratedOnTheCurveTheParameterIdentifierNames() throws {
        for curve in Self.curves {
            let info = paceInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, parameterId: curve.parameterId)
            let key = try info.createMappingKey()
            defer { EVP_PKEY_free(key) }
            let name = try XCTUnwrap(OpenSSLUtils.groupName(of: key),
                                     "no group name for parameter \(curve.parameterId)")
            XCTAssertEqual(OBJ_txt2nid(name), curve.nid,
                           "parameter \(curve.parameterId) generated onto \(name)")
        }
    }

    /// The public point must be UNCOMPRESSED and the right length for the
    /// curve. TR-03110 carries it that way in the 0x81 data object, and a card
    /// handed a compressed point rejects the ceremony.
    func testTheECMappingPublicKeyIsAnUncompressedPointOfTheRightLength() throws {
        for curve in Self.curves {
            let info = paceInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, parameterId: curve.parameterId)
            let key = try info.createMappingKey()
            defer { EVP_PKEY_free(key) }
            let point = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: key))
            XCTAssertEqual(point.first, 0x04, "parameter \(curve.parameterId) is not uncompressed")
            XCTAssertEqual(point.count % 2, 1, "parameter \(curve.parameterId) has an odd coordinate pair")
            XCTAssertGreaterThan(point.count, 1)
        }
    }

    /// Round trip: the point this key advertises must decode back against the
    /// key's own parameters to the same octets. This is exactly what PACE
    /// step 3 does with the card's key.
    func testTheECMappingPublicKeyRoundTripsThroughTheDecoder() throws {
        for curve in Self.curves {
            let info = paceInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, parameterId: curve.parameterId)
            let key = try info.createMappingKey()
            defer { EVP_PKEY_free(key) }
            let point = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: key))
            let decoded = try XCTUnwrap(OpenSSLUtils.decodePublicKeyFromBytes(pubKeyData: point, params: key),
                                        "could not decode parameter \(curve.parameterId)")
            defer { EVP_PKEY_free(decoded) }
            XCTAssertEqual(OpenSSLUtils.getPublicKeyData(from: decoded), point)
        }
    }

    /// Two independently generated mapping keys must agree on a shared secret
    /// in both directions. This is the property PACE step 4 rests on, and no
    /// golden vector can state it because both keys are random.
    func testTwoFreshMappingKeysAgreeOnASharedSecret() throws {
        for curve in Self.curves {
            let info = paceInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, parameterId: curve.parameterId)
            let ours = try info.createMappingKey()
            defer { EVP_PKEY_free(ours) }
            let theirs = try info.createMappingKey()
            defer { EVP_PKEY_free(theirs) }
            let ourView = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            let theirView = OpenSSLUtils.computeSharedSecret(privateKeyPair: theirs, publicKey: ours)
            XCTAssertFalse(ourView.isEmpty, "no shared secret for parameter \(curve.parameterId)")
            XCTAssertEqual(ourView, theirView, "the parties disagree on parameter \(curve.parameterId)")
        }
    }

    func testTwoFreshDHMappingKeysAgreeOnASharedSecret() throws {
        for index in 0...2 {
            let info = paceInfo(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128, parameterId: index)
            let ours = try info.createMappingKey()
            defer { EVP_PKEY_free(ours) }
            let theirs = try info.createMappingKey()
            defer { EVP_PKEY_free(theirs) }
            let ourView = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            let theirView = OpenSSLUtils.computeSharedSecret(privateKeyPair: theirs, publicKey: ours)
            XCTAssertFalse(ourView.isEmpty, "no shared secret in group \(index)")
            XCTAssertEqual(ourView, theirView, "the parties disagree in group \(index)")
        }
    }

    /// A parameter identifier TR-03110 does not define must throw rather than
    /// return a key generated onto whatever curve NID 0 happens to be.
    func testAnUnknownParameterIdentifierThrows() {
        for parameterId in [3, 4, 5, 6, 7, 19, 99] {
            let info = paceInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, parameterId: parameterId)
            XCTAssertThrowsError(try info.createMappingKey(), "parameter \(parameterId) was accepted")
        }
    }
}
