//
//  ParityVectorCapture.swift
//  EIDKitTests
//
//  RUNG 1 OF THE PROOF LADDER — the generator behind
//  Fixtures/crypto-parity-vectors.json.
//
//  The fixture holds outputs captured from the PRE-MIGRATION implementation.
//  Once a function is migrated its old behaviour is gone, so the capture had to
//  happen first and the generator had to be committed with it — a golden file
//  whose provenance is "someone pasted it in" proves nothing.
//
//  This test always runs and always prints. It asserts almost nothing; its
//  output is a document. When a vector diverges, re-running this is how you see
//  what the migrated code now produces, side by side with what the fixture
//  says it should.
//
//  INPUTS ARE INVENTED. The scalars are repeating byte patterns and counting
//  sequences chosen to be obviously synthetic. The RFC 5114 group parameters
//  and the object identifiers are published standards.
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import OpenSSL
@testable import EIDKit

final class ParityVectorCapture: XCTestCase {

    func testPrintBaselineVectors() throws {
        let document = [
            "{",
            "  \"aesCmac\": [", captureCMAC(), "  ],",
            "  \"ecPublicKeyEncoding\": [", captureECPublicKeys(), "  ],",
            "  \"ecSharedSecret\": [", captureECSharedSecrets(), "  ],",
            "  \"dhGroups\": [", captureDHGroups(), "  ],",
            "  \"dhSharedSecret\": [", captureDHSharedSecrets(), "  ],",
            "  \"dhMappedGenerator\": [", captureDHMappedGenerators(), "  ],",
            "  \"oidEncoding\": [", captureOIDs(), "  ]",
            "}"
        ].joined(separator: "\n")
        print("---BEGIN-PARITY-CAPTURE---")
        print(document)
        print("---END-PARITY-CAPTURE---")
    }

    private func captureCMAC() -> String {
        ParityVectors.cmacInputs.map { vector in
            let output = OpenSSLUtils.generateAESCMAC(key: hexToBytes(vector.keyHex),
                                                      message: hexToBytes(vector.messageHex))
            return """
                    { "name": "\(vector.name)", "keyHex": "\(vector.keyHex)", \
                "messageHex": "\(vector.messageHex)", "expectedHex": "\(bytesToHex(output))" }
                """
        }.joined(separator: ",\n")
    }

    private func captureECPublicKeys() -> String {
        ParityVectors.ecKeys.compactMap { vector -> String? in
            guard let key = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                      privateScalarHex: vector.privateScalarHex) else {
                XCTFail("could not build \(vector.name)")
                return nil
            }
            defer { EVP_PKEY_free(key) }
            let encoded = OpenSSLUtils.getPublicKeyData(from: key) ?? []
            return """
                    { "name": "\(vector.name)", "nid": \(vector.nid), \
                "privateScalarHex": "\(vector.privateScalarHex)", \
                "expectedPublicPointHex": "\(bytesToHex(encoded))" }
                """
        }.joined(separator: ",\n")
    }

    private func captureECSharedSecrets() -> String {
        ParityVectors.ecAgreements.compactMap { vector -> String? in
            guard let ours = OpenSSLTestKeys.ecKeyPair(nid: vector.nid, privateScalarHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.ecKeyPair(nid: vector.nid,
                                                         privateScalarHex: vector.peerPrivateHex) else {
                XCTFail("could not build \(vector.name)")
                return nil
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            let peerPoint = OpenSSLUtils.getPublicKeyData(from: theirs) ?? []
            let secret = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            return """
                    { "name": "\(vector.name)", "nid": \(vector.nid), \
                "ourPrivateHex": "\(vector.ourPrivateHex)", "peerPrivateHex": "\(vector.peerPrivateHex)", \
                "peerPublicPointHex": "\(bytesToHex(peerPoint))", \
                "expectedSecretHex": "\(bytesToHex(secret))" }
                """
        }.joined(separator: ",\n")
    }

    private func captureDHGroups() -> String {
        (0...2).compactMap { index -> String? in
            guard let parameters = OpenSSLTestKeys.dhGroupParameters(index: index) else {
                XCTFail("could not read DH group \(index)")
                return nil
            }
            return """
                    { "index": \(index), "name": "\(ParityVectors.dhGroupNames[index])", \
                "pHex": "\(bytesToHex(parameters.p))", "qHex": "\(bytesToHex(parameters.q))", \
                "gHex": "\(bytesToHex(parameters.g))" }
                """
        }.joined(separator: ",\n")
    }

    private func captureDHSharedSecrets() -> String {
        ParityVectors.dhAgreements.compactMap { vector -> String? in
            guard let ours = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                       privateHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                         privateHex: vector.peerPrivateHex) else {
                XCTFail("could not build \(vector.name)")
                return nil
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            let peerPublic = OpenSSLUtils.getPublicKeyData(from: theirs) ?? []
            let baseline = OpenSSLUtils.computeSharedSecret(privateKeyPair: ours, publicKey: theirs)
            let truth = Self.trueDHSecret(groupIndex: vector.groupIndex,
                                          ourPrivateHex: vector.ourPrivateHex,
                                          peerPublic: peerPublic) ?? []
            return """
                    { "name": "\(vector.name)", "groupIndex": \(vector.groupIndex), \
                "ourPrivateHex": "\(vector.ourPrivateHex)", "peerPrivateHex": "\(vector.peerPrivateHex)", \
                "peerPublicHex": "\(bytesToHex(peerPublic))", \
                "baselineSecretHex": "\(bytesToHex(baseline))", \
                "trueSecretHex": "\(bytesToHex(truth))" }
                """
        }.joined(separator: ",\n")
    }

    /// THE GENERIC MAPPING BASELINE, `g' = g^s . H mod p`.
    ///
    /// Captured from `doDHMappingAgreement` as it stood BEFORE the OSSL_PARAM
    /// migration of the finite-field mapping — the last moment at which the
    /// pre-migration bytes exist at all. Every vector in `dhAgreements` is
    /// mapped, including the three searched-for SHORT-SECRET exponents, one per
    /// group. `p` and `q` are captured alongside `g'` because the mapping must
    /// move the generator and nothing else; a substitution that quietly
    /// re-derived the group would show up here and nowhere else.
    private func captureDHMappedGenerators() -> String {
        ParityVectors.dhMappingAgreements.compactMap { vector -> String? in
            guard let ours = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                       privateHex: vector.ourPrivateHex),
                  let theirs = OpenSSLTestKeys.dhKeyPair(index: vector.groupIndex,
                                                         privateHex: vector.peerPrivateHex) else {
                XCTFail("could not build \(vector.name)")
                return nil
            }
            defer {
                EVP_PKEY_free(ours)
                EVP_PKEY_free(theirs)
            }
            let peerPublic = OpenSSLUtils.getPublicKeyData(from: theirs) ?? []
            guard let nonce = OpenSSLTestKeys.bignum(fromHex: ParityVectors.mappedGeneratorNonceHex) else {
                XCTFail("could not build the nonce")
                return nil
            }
            defer { BN_free(nonce) }
            guard let cardAccess = try? syntheticCardAccess(oid: SecurityInfo.idPACEDHGMAESCBCCMAC128,
                                                            parameterId: vector.groupIndex),
                  let handler = try? PACEHandler(cardAccess: cardAccess, channel: SilentPACEChannel()),
                  let mapped = try? handler.doDHMappingAgreement(mappingKey: ours,
                                                                 cardPublicKeyData: peerPublic,
                                                                 nonce: nonce) else {
                XCTFail("could not map \(vector.name)")
                return nil
            }
            defer { EVP_PKEY_free(mapped) }
            guard let installed = OpenSSLTestKeys.dhGroupParameters(ofKey: mapped) else {
                XCTFail("no parameters after mapping \(vector.name)")
                return nil
            }
            return """
                    { "name": "\(vector.name)", "groupIndex": \(vector.groupIndex), \
                "ourPrivateHex": "\(vector.ourPrivateHex)", "peerPrivateHex": "\(vector.peerPrivateHex)", \
                "nonceHex": "\(ParityVectors.mappedGeneratorNonceHex)", \
                "expectedPHex": "\(bytesToHex(installed.p))", \
                "expectedQHex": "\(bytesToHex(installed.q))", \
                "expectedMappedGHex": "\(bytesToHex(installed.g))" }
                """
        }.joined(separator: ",\n")
    }

    private func captureOIDs() -> String {
        ParityVectors.oids.map { oid in
            "    { \"oid\": \"\(oid)\", \"expectedHex\": \"\(bytesToHex(OpenSSLUtils.asn1EncodeOID(oid: oid)))\" }"
        }.joined(separator: ",\n")
    }

    /// The shared secret as raw modular exponentiation, left-zero-padded to the
    /// modulus length. This is GROUND TRUTH: it is what TR-03110 means by Z,
    /// what BouncyCastle hands Android, and what neither `DH_compute_key` nor a
    /// default `EVP_PKEY_derive` returns when the secret happens to be short.
    static func trueDHSecret(groupIndex: Int, ourPrivateHex: String, peerPublic: [UInt8]) -> [UInt8]? {
        guard let dh = OpenSSLTestKeys.dhGroup(index: groupIndex) else { return nil }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        guard let ourPrivate = OpenSSLTestKeys.bignum(fromHex: ourPrivateHex),
              let peer = BN_bin2bn(peerPublic, Int32(peerPublic.count), nil),
              let secret = BN_new(),
              let ctx = BN_CTX_new() else { return nil }
        defer {
            BN_free(ourPrivate)
            BN_free(peer)
            BN_free(secret)
            BN_CTX_free(ctx)
        }
        guard BN_mod_exp(secret, peer, ourPrivate, p, ctx) == 1 else { return nil }
        let width = Int(DH_size(dh))
        let raw = OpenSSLTestKeys.bignumToBytes(secret)
        guard raw.count <= width else { return nil }
        return [UInt8](repeating: 0, count: width - raw.count) + raw
    }

    /// Hunts for a Diffie-Hellman private exponent whose shared secret with
    /// the fixed peer begins with a zero byte.
    ///
    /// This is the ONLY way to get a short-shared-secret vector: it cannot be
    /// chosen, only searched for, and it happens about once in 256. The value
    /// it finds is written into the fixture so the hazard test is
    /// deterministic.
    ///
    /// The secret is computed here as raw modular exponentiation —
    /// `peerPublic^ourPrivate mod p` — deliberately. Neither `DH_compute_key`
    /// nor `EVP_PKEY_derive` may be used to establish ground truth, because
    /// what the hazard test measures is precisely how those two disagree with
    /// it.
    func testFindAShortSharedSecret() throws {
        for groupIndex in 0...2 {
            try findShortSharedSecret(groupIndex: groupIndex)
        }
    }

    /// Searches ONE group. Split out of the loop so the search is per-group and
    /// the hazard is pinned in every group the specification allows, not only
    /// the smallest one.
    private func findShortSharedSecret(groupIndex: Int) throws {
        guard let dh = OpenSSLTestKeys.dhGroup(index: groupIndex) else {
            return XCTFail("could not read the DH group")
        }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        let modulusBytes = Int(DH_size(dh))

        guard let peer = OpenSSLTestKeys.dhKeyPair(index: groupIndex,
                                                   privateHex: ParityVectors.shortSecretPeerPrivateHex) else {
            return XCTFail("could not build the peer key")
        }
        defer { EVP_PKEY_free(peer) }
        let peerPublicBytes = OpenSSLUtils.getPublicKeyData(from: peer) ?? []
        guard let peerPublic = BN_bin2bn(peerPublicBytes, Int32(peerPublicBytes.count), nil),
              let secret = BN_new(),
              let ctx = BN_CTX_new() else {
            return XCTFail("could not allocate")
        }
        defer {
            BN_free(peerPublic)
            BN_free(secret)
            BN_CTX_free(ctx)
        }

        var searched = 0
        for candidate in 1...8192 {
            let hex = String(format: "%040X", UInt64(candidate) &* 7_919)
            guard let ourPrivate = OpenSSLTestKeys.bignum(fromHex: hex) else { continue }
            defer { BN_free(ourPrivate) }
            guard BN_mod_exp(secret, peerPublic, ourPrivate, p, ctx) == 1 else { continue }
            searched += 1
            let trueLength = Int((BN_num_bits(secret) + 7) / 8)
            if trueLength < modulusBytes {
                print("---SHORT-SECRET-FOUND---")
                print("groupIndex=\(groupIndex) modulusBytes=\(modulusBytes) trueLength=\(trueLength)")
                print("ourPrivateHex=\(hex)")
                print("candidatesSearched=\(searched)")
                return
            }
        }
        XCTFail("no short shared secret in 8192 candidates for group \(groupIndex), " +
                "which is statistically impossible")
    }
}

/// The inputs, written down once so the capture and the assertions cannot
/// disagree about what was measured.
enum ParityVectors {

    struct CMACInput {
        let name: String
        let keyHex: String
        let messageHex: String
    }

    struct ECKeyInput {
        let name: String
        let nid: Int32
        let privateScalarHex: String
    }

    struct ECAgreementInput {
        let name: String
        let nid: Int32
        let ourPrivateHex: String
        let peerPrivateHex: String
    }

    struct DHAgreementInput {
        let name: String
        let groupIndex: Int
        let ourPrivateHex: String
        let peerPrivateHex: String
    }

    static let dhGroupNames = ["dh_1024_160", "dh_2048_224", "dh_2048_256"]

    static let cmacInputs: [CMACInput] = [
        .init(name: "aes128-empty", keyHex: String(repeating: "2B", count: 16), messageHex: ""),
        .init(name: "aes128-one-byte", keyHex: String(repeating: "2B", count: 16), messageHex: "00"),
        .init(name: "aes128-15-bytes",
              keyHex: String(repeating: "2B", count: 16),
              messageHex: (0..<15).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes128-one-block",
              keyHex: String(repeating: "2B", count: 16),
              messageHex: (0..<16).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes128-block-plus-one",
              keyHex: String(repeating: "2B", count: 16),
              messageHex: (0..<17).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes128-four-blocks",
              keyHex: String(repeating: "2B", count: 16),
              messageHex: (0..<64).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes192-one-block",
              keyHex: String(repeating: "3C", count: 24),
              messageHex: (0..<16).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes192-block-plus-one",
              keyHex: String(repeating: "3C", count: 24),
              messageHex: (0..<17).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes256-one-block",
              keyHex: String(repeating: "4D", count: 32),
              messageHex: (0..<16).map { String(format: "%02X", $0) }.joined()),
        .init(name: "aes256-four-blocks",
              keyHex: String(repeating: "4D", count: 32),
              messageHex: (0..<64).map { String(format: "%02X", $0) }.joined()),
        // The shape secure messaging actually produces: a padded send sequence
        // counter followed by a command header and data objects.
        .init(name: "aes128-secure-messaging-shape",
              keyHex: String(repeating: "22", count: 16),
              messageHex: "0000000000000000000000000000000199029000800000000000000000000000")
    ]

    /// Brainpool AND NIST, because TR-03110 makes Brainpool the default and
    /// CryptoKit has never had it — the reason this library keeps OpenSSL at all.
    static let ecKeys: [ECKeyInput] = [
        .init(name: "brainpoolP256r1", nid: NID_brainpoolP256r1,
              privateScalarHex: "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"),
        .init(name: "brainpoolP384r1", nid: NID_brainpoolP384r1,
              privateScalarHex:
                "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F30"),
        .init(name: "brainpoolP512r1", nid: NID_brainpoolP512r1,
              privateScalarHex:
                "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"
                + "2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40"),
        .init(name: "prime256v1", nid: NID_X9_62_prime256v1,
              privateScalarHex: "2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40"),
        .init(name: "secp384r1", nid: NID_secp384r1,
              privateScalarHex:
                "3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F60")
    ]

    static let ecAgreements: [ECAgreementInput] = [
        .init(name: "brainpoolP256r1-agreement", nid: NID_brainpoolP256r1,
              ourPrivateHex: "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
              peerPrivateHex: "2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40"),
        .init(name: "prime256v1-agreement", nid: NID_X9_62_prime256v1,
              ourPrivateHex: "4142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F60",
              peerPrivateHex: "6162636465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F80"),
        .init(name: "brainpoolP384r1-agreement", nid: NID_brainpoolP384r1,
              ourPrivateHex:
                "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F30",
              peerPrivateHex:
                "3132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F60")
    ]

    static let shortSecretPeerPrivateHex =
        "0000000000000000000000000000000000000000"
        + "0000000000000000000000000000000000000101"

    static let dhAgreements: [DHAgreementInput] = [
        // THE HAZARD VECTOR. `testFindAShortSharedSecret` searched for this
        // private exponent: with this peer, in this group, the shared secret is
        // 127 bytes where the modulus is 128. Roughly one PACE run in 256 over
        // Diffie-Hellman lands here, and it is the case every implementation
        // of this migration gets wrong.
        .init(name: "dh_1024_160-SHORT-SECRET", groupIndex: 0,
              ourPrivateHex: "000000000000000000000000000000000010311A",
              peerPrivateHex: shortSecretPeerPrivateHex),
        .init(name: "dh_1024_160-agreement", groupIndex: 0,
              ourPrivateHex: "0102030405060708090A0B0C0D0E0F1011121314",
              peerPrivateHex: "2122232425262728292A2B2C2D2E2F3031323334"),
        .init(name: "dh_2048_224-agreement", groupIndex: 1,
              ourPrivateHex: "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C",
              peerPrivateHex: "2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C"),
        .init(name: "dh_2048_256-agreement", groupIndex: 2,
              ourPrivateHex: "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
              peerPrivateHex: "2122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40")
    ]

    /// The nonce every mapped-generator vector is captured with. INVENTED: a
    /// counting sequence, sixteen bytes, the length of a PACE nonce under AES.
    static let mappedGeneratorNonceHex = "0102030405060708090A0B0C0D0E0F10"

    /// The inputs for the GENERIC MAPPING capture, kept separate from
    /// `dhAgreements` on purpose.
    ///
    /// `dhAgreements` drives the `dhSharedSecret` section, whose
    /// `baselineSecretHex` records WAVE 1 behaviour — including the corrupt
    /// `935D…ADB8 00` that wave 2 deliberately diverged from. Re-running the
    /// capture must never be able to overwrite that record with a later
    /// implementation's output, so that list is frozen and this one is added
    /// beside it.
    ///
    /// It carries a searched-for SHORT-SECRET exponent in EVERY group. A vector
    /// that is short in `dh_1024_160` says nothing about `dh_2048_224`, and
    /// TR-03110 Table 6 allows all three.
    static let dhMappingAgreements: [DHAgreementInput] = dhAgreements + [
        .init(name: "dh_2048_224-SHORT-SECRET", groupIndex: 1,
              ourPrivateHex: "0000000000000000000000000000000000163BC8",
              peerPrivateHex: shortSecretPeerPrivateHex),
        .init(name: "dh_2048_256-SHORT-SECRET", groupIndex: 2,
              ourPrivateHex: "00000000000000000000000000000000000BD77E",
              peerPrivateHex: shortSecretPeerPrivateHex)
    ]

    static let oids: [String] = [
        SecurityInfo.idPACEDHGM3DESCBCCBC,
        SecurityInfo.idPACEDHGMAESCBCCMAC128,
        SecurityInfo.idPACEDHGMAESCBCCMAC192,
        SecurityInfo.idPACEDHGMAESCBCCMAC256,
        SecurityInfo.idPACEECDHGM3DESCBCCBC,
        SecurityInfo.idPACEECDHGMAESCBCCMAC128,
        SecurityInfo.idPACEECDHGMAESCBCCMAC192,
        SecurityInfo.idPACEECDHGMAESCBCCMAC256,
        SecurityInfo.idPACEECDHCAMAESCBCCMAC128
    ]
}
