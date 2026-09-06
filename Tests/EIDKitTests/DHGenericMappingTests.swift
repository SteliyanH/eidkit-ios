//
//  DHGenericMappingTests.swift
//  EIDKitTests
//
//  GENERIC MAPPING OVER FINITE FIELDS: g' = g^s . H mod p.
//
//  The Diffie-Hellman twin of GenericMappingTests, and the home of the SECOND
//  instance of the zero-stripping hazard. `doDHMappingAgreement` calls
//  `DH_compute_key` into a DH_size buffer and the source ignored the length it
//  returned, so a short H was read with its trailing zeros as significant —
//  H multiplied by a power of 256, about one run in 256, and a mapped generator
//  neither party agrees on.
//
//  The short case is not left to chance: the fixture's searched-for
//  short-secret private exponent is used as the mapping key deliberately.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

final class DHGenericMappingTests: XCTestCase {

    private static let loaded = try? ParityFixture.load()

    private func requireFixture() throws -> ParityFixture {
        try XCTUnwrap(Self.loaded, "the parity fixture did not load from the test bundle")
    }

    private func handler(parameterId: Int) throws -> PACEHandler {
        let cardAccess = try syntheticCardAccess(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128,
                                                 parameterId: parameterId)
        return try PACEHandler(cardAccess: cardAccess, channel: SilentPACEChannel())
    }

    /// `g^s . H mod p`, computed from BSI TR-03110 §3.4.1 with plain bignum
    /// arithmetic, independently of the function under test.
    private func expectedMappedGenerator(groupIndex: Int,
                                         ourPrivateHex: String,
                                         peerPublic: [UInt8],
                                         nonce: [UInt8]) -> [UInt8]? {
        guard let dh = OpenSSLTestKeys.dhGroup(index: groupIndex) else { return nil }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        guard let ourPrivate = OpenSSLTestKeys.bignum(fromHex: ourPrivateHex),
              let peer = BN_bin2bn(peerPublic, Int32(peerPublic.count), nil),
              let sharedH = BN_new(), let powered = BN_new(), let mapped = BN_new(),
              let scalar = BN_bin2bn(nonce, Int32(nonce.count), nil),
              let ctx = BN_CTX_new() else {
            return nil
        }
        defer {
            BN_free(ourPrivate)
            BN_free(peer)
            BN_free(sharedH)
            BN_free(powered)
            BN_free(mapped)
            BN_free(scalar)
            BN_CTX_free(ctx)
        }
        guard BN_mod_exp(sharedH, peer, ourPrivate, p, ctx) == 1,
              BN_mod_exp(powered, g, scalar, p, ctx) == 1,
              BN_mod_mul(mapped, powered, sharedH, p, ctx) == 1 else {
            return nil
        }
        return OpenSSLTestKeys.bignumToBytes(mapped)
    }

    /// THE SHORT-H TEST. Uses the private exponent the capture harness searched
    /// for, whose shared secret is one byte short of the modulus. Against the
    /// pre-fix code the installed generator is H multiplied by 256 and this
    /// assertion fails.
    func testTheMappedGeneratorIsCorrectWhenTheMappingSecretIsShort() throws {
        let fixture = try requireFixture()
        let short = try XCTUnwrap(fixture.dhSharedSecret.first { $0.name.contains("SHORT-SECRET") })
        try assertMappedGenerator(vector: short, nonceHex: "0102030405060708090A0B0C0D0E0F10")
    }

    /// Every Diffie-Hellman vector in the fixture, short and full length alike.
    func testTheMappedGeneratorIsCorrectForEveryFixtureVector() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhSharedSecret {
            try assertMappedGenerator(vector: vector, nonceHex: "FEDCBA98765432100123456789ABCDEF")
        }
    }

    private func assertMappedGenerator(vector: ParityFixture.DHSharedSecretVector,
                                       nonceHex: String) throws {
        let handler = try handler(parameterId: vector.groupIndex)
        let mappingKey = try XCTUnwrap(OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                                 privateHex: vector.ourPrivateHex),
                                       "could not build the mapping key for \(vector.name)")
        defer { EVP_PKEY_free(mappingKey) }
        let peerPublic = hexToBytes(vector.peerPublicHex)
        let nonce = try XCTUnwrap(OpenSSLTestKeys.bignum(fromHex: nonceHex))
        defer { BN_free(nonce) }

        let ephemeralParams = try handler.doDHMappingAgreement(mappingKey: mappingKey,
                                                               cardPublicKeyData: peerPublic,
                                                               nonce: nonce)
        defer { EVP_PKEY_free(ephemeralParams) }

        let installed = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: ephemeralParams),
                                      "no finite-field parameters after mapping \(vector.name)")
        let expected = try XCTUnwrap(expectedMappedGenerator(groupIndex: vector.groupIndex,
                                                             ourPrivateHex: vector.ourPrivateHex,
                                                             peerPublic: peerPublic,
                                                             nonce: OpenSSLTestKeys.bignumToBytes(nonce)),
                                     "could not recompute the mapped generator for \(vector.name)")
        XCTAssertEqual(bytesToHex(installed.g), bytesToHex(expected),
                       "the mapped generator is wrong for \(vector.name)")

        // The prime and the subgroup order must NOT move; only g does.
        let original = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(index: vector.groupIndex))
        XCTAssertEqual(bytesToHex(installed.p), bytesToHex(original.p), "p moved for \(vector.name)")
        XCTAssertEqual(bytesToHex(installed.q), bytesToHex(original.q), "q moved for \(vector.name)")
        XCTAssertNotEqual(bytesToHex(installed.g), bytesToHex(original.g),
                          "the mapping did not change g for \(vector.name)")
    }

    // MARK: - Byte parity against the captured baseline

    /// THE MIGRATION PROOF. `doDHMappingAgreement` was moved off the `DH*`
    /// handle family onto `EVP_PKEY_todata` / `EVP_PKEY_derive` /
    /// `EVP_PKEY_fromdata`. Every one of those substitutions must reproduce the
    /// bytes the deprecated code produced, and this is where that is decided.
    ///
    /// The baseline was captured at bf52a8f, BEFORE the substitution, by
    /// `ParityVectorCapture.captureDHMappedGenerators`. A divergence here is
    /// not reconciled: it halts the migration.
    ///
    /// `p` and `q` are asserted beside `g'` deliberately. A substitution that
    /// re-derived the group from its NAME instead of carrying the caller's
    /// parameters would produce a perfectly valid key with the standard
    /// generator restored — the exact failure the elliptic-curve half of this
    /// migration was measured to have — and only comparing all three catches a
    /// group that silently reverted.
    func testTheMappedGeneratorReproducesTheCapturedBaselineExactly() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhMappedGenerator {
            let installed = try mapAndReadParameters(vector)
            XCTAssertEqual(bytesToHex(installed.g), vector.expectedMappedGHex,
                           "the mapped generator diverged from the baseline for \(vector.name)")
            XCTAssertEqual(bytesToHex(installed.p), vector.expectedPHex,
                           "p diverged from the baseline for \(vector.name)")
            XCTAssertEqual(bytesToHex(installed.q), vector.expectedQHex,
                           "q diverged from the baseline for \(vector.name)")
        }
    }

    /// THE SHORT-SECRET VECTORS, IN ALL THREE GROUPS, against the
    /// specification rather than against a captured baseline.
    ///
    /// Byte parity alone would be satisfied by a migration that reproduced a
    /// WRONG baseline. This recomputes `g^s . H mod p` from TR-03110 §3.4.1
    /// with plain bignum arithmetic, for the three exponents whose mapping
    /// secret `H` is one byte shorter than the modulus.
    ///
    /// This path has produced a wrong answer twice: once as a secret with its
    /// leading zero stripped, once left-aligned with a trailing zero matching
    /// neither form. Both are visible here and nowhere else.
    func testTheMappedGeneratorIsCorrectInEveryGroupWhenTheSecretIsShort() throws {
        let fixture = try requireFixture()
        let short = fixture.dhMappedGenerator.filter { $0.name.contains("SHORT-SECRET") }
        XCTAssertEqual(short.count, 3, "a group lost its short-secret vector")
        for vector in short {
            let peerPublic = try peerPublicValue(vector)
            let installed = try mapAndReadParameters(vector)
            let expected = try XCTUnwrap(expectedMappedGenerator(groupIndex: vector.groupIndex,
                                                                 ourPrivateHex: vector.ourPrivateHex,
                                                                 peerPublic: peerPublic,
                                                                 nonce: hexToBytes(vector.nonceHex)),
                                         "could not recompute the mapped generator for \(vector.name)")
            XCTAssertEqual(bytesToHex(installed.g), bytesToHex(expected),
                           "short-secret mapping is wrong for \(vector.name)")
        }
    }

    /// The mapping secret really is short for every vector that claims to be.
    ///
    /// Without this the two tests above could both pass on vectors that are not
    /// short at all, and the hazard would be untested while looking covered.
    func testTheShortSecretVectorsAreActuallyShort() throws {
        let fixture = try requireFixture()
        for vector in fixture.dhMappedGenerator where vector.name.contains("SHORT-SECRET") {
            let modulusBytes = hexToBytes(vector.expectedPHex).count
            let peerPublic = try peerPublicValue(vector)
            let secret = try XCTUnwrap(rawMappingSecret(groupIndex: vector.groupIndex,
                                                        ourPrivateHex: vector.ourPrivateHex,
                                                        peerPublic: peerPublic))
            XCTAssertLessThan(secret.count, modulusBytes,
                              "\(vector.name) is not a short-secret vector at all")
        }
    }

    private func peerPublicValue(_ vector: ParityFixture.DHMappedGeneratorVector) throws -> [UInt8] {
        let peer = try XCTUnwrap(OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                           privateHex: vector.peerPrivateHex))
        defer { EVP_PKEY_free(peer) }
        return try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: peer))
    }

    /// Runs `doDHMappingAgreement` for a fixture vector and reads back the
    /// finite-field parameters it installed.
    private func mapAndReadParameters(_ vector: ParityFixture.DHMappedGeneratorVector)
        throws -> (p: [UInt8], q: [UInt8], g: [UInt8]) {
        let handler = try handler(parameterId: vector.groupIndex)
        let mappingKey = try XCTUnwrap(OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                                 privateHex: vector.ourPrivateHex),
                                       "could not build the mapping key for \(vector.name)")
        defer { EVP_PKEY_free(mappingKey) }
        let nonce = try XCTUnwrap(OpenSSLTestKeys.bignum(fromHex: vector.nonceHex))
        defer { BN_free(nonce) }
        let ephemeralParams = try handler.doDHMappingAgreement(mappingKey: mappingKey,
                                                               cardPublicKeyData: peerPublicValue(vector),
                                                               nonce: nonce)
        defer { EVP_PKEY_free(ephemeralParams) }
        return try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: ephemeralParams),
                             "no finite-field parameters after mapping \(vector.name)")
    }

    /// `peerPublic^ourPrivate mod p` with no padding and no stripping decided
    /// for us — raw modular exponentiation, so the length is the TRUE length.
    private func rawMappingSecret(groupIndex: Int,
                                  ourPrivateHex: String,
                                  peerPublic: [UInt8]) -> [UInt8]? {
        guard let dh = OpenSSLTestKeys.dhGroup(index: groupIndex) else { return nil }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        guard let ourPrivate = OpenSSLTestKeys.bignum(fromHex: ourPrivateHex),
              let peer = BN_bin2bn(peerPublic, Int32(peerPublic.count), nil),
              let secret = BN_new(), let ctx = BN_CTX_new() else {
            return nil
        }
        defer {
            BN_free(ourPrivate)
            BN_free(peer)
            BN_free(secret)
            BN_CTX_free(ctx)
        }
        guard BN_mod_exp(secret, peer, ourPrivate, p, ctx) == 1 else { return nil }
        return OpenSSLTestKeys.bignumToBytes(secret)
    }

    /// Both parties must map to the SAME generator, which is the property the
    /// whole step exists to establish.
    func testBothPartiesMapToTheSameGenerator() throws {
        let fixture = try requireFixture()
        let nonceHex = "1122334455667788990011223344556677"
        for vector in fixture.dhSharedSecret {
            let handler = try handler(parameterId: vector.groupIndex)
            let ours = try XCTUnwrap(OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                               privateHex: vector.ourPrivateHex))
            defer { EVP_PKEY_free(ours) }
            let theirs = try XCTUnwrap(OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                                 privateHex: vector.peerPrivateHex))
            defer { EVP_PKEY_free(theirs) }
            let ourPublic = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: ours))
            let theirPublic = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: theirs))
            let nonce = try XCTUnwrap(OpenSSLTestKeys.bignum(fromHex: nonceHex))
            defer { BN_free(nonce) }

            let ourParams = try handler.doDHMappingAgreement(mappingKey: ours,
                                                             cardPublicKeyData: theirPublic,
                                                             nonce: nonce)
            defer { EVP_PKEY_free(ourParams) }
            let theirParams = try handler.doDHMappingAgreement(mappingKey: theirs,
                                                               cardPublicKeyData: ourPublic,
                                                               nonce: nonce)
            defer { EVP_PKEY_free(theirParams) }

            let ourG = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: ourParams)).g
            let theirG = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: theirParams)).g
            XCTAssertEqual(bytesToHex(ourG), bytesToHex(theirG),
                           "the parties mapped to different generators for \(vector.name)")
        }
    }

    /// The mapping must also work on a key straight out of `createMappingKey()`,
    /// which after the migration is a provider-native DHX key rather than one
    /// built from a raw `DH*`. This is the production shape.
    func testTheMappingAcceptsAFreshlyGeneratedMappingKey() throws {
        for groupIndex in 0...2 {
            let handler = try handler(parameterId: groupIndex)
            let ours = try handler.paceInfo.createMappingKey()
            defer { EVP_PKEY_free(ours) }
            let theirs = try handler.paceInfo.createMappingKey()
            defer { EVP_PKEY_free(theirs) }
            let theirPublic = try XCTUnwrap(OpenSSLUtils.getPublicKeyData(from: theirs))
            let nonce = try XCTUnwrap(OpenSSLTestKeys.bignum(fromHex: "AABBCCDDEEFF00112233445566778899"))
            defer { BN_free(nonce) }

            let params = try handler.doDHMappingAgreement(mappingKey: ours,
                                                          cardPublicKeyData: theirPublic,
                                                          nonce: nonce)
            defer { EVP_PKEY_free(params) }
            let installed = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(ofKey: params),
                                          "no parameters after mapping in group \(groupIndex)")
            let original = try XCTUnwrap(OpenSSLTestKeys.dhGroupParameters(index: groupIndex))
            XCTAssertEqual(bytesToHex(installed.p), bytesToHex(original.p))
            XCTAssertNotEqual(bytesToHex(installed.g), bytesToHex(original.g))
        }
    }
}
