//
//  SpecPACEVectorTests.swift
//  EIDKitTests
//
//  PACE GENERIC MAPPING against the published worked example.
//
//  WHAT CHANGED WITH THIS FILE. `GenericMappingTests` already recomputes
//  G' = s.G + H and checks the implementation agrees — but it does so with a
//  RANDOMLY GENERATED mapping key, so it proves the implementation is
//  self-consistent, not that it is right. Two implementations of the same
//  misreading agree perfectly under that test. Here every scalar is fixed and
//  every answer is one a document prints, so the chain is checked against the
//  standard rather than against itself:
//
//      password -> K_pi -> encrypted nonce -> s
//      s, mapping keys -> H -> G' = s.G + H
//      G', ephemeral scalars -> shared secret -> session keys
//      session keys, public keys -> both authentication tokens
//
//  Every value in that chain is checked. The tokens at the end are the strongest
//  evidence in this repository: an eight-octet MAC over a structure built from
//  everything upstream of it. Reaching the document's token by accident, with
//  any step wrong, is a one-in-2^64 event.
//
//  THE CEREMONY'S MESSAGE PLUMBING IS NOT COVERED HERE, and that gap is real.
//  `doPACE` generates a random ephemeral key, so the published transcript
//  cannot be replayed through it end to end without a chip simulator. What is
//  covered is every arithmetic and encoding step the ceremony performs; what is
//  not is the order the data objects are sent in. See the architecture note.
//
//  NIST P-256 has no published PACE worked example. The corpus re-runs the same
//  procedure over it with BouncyCastle, so the curve-independence of the
//  implementation is checked even though the answers are not published.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
import Testing
@testable import EIDKit

@Suite("PACE Generic Mapping against the published worked example")
struct SpecPACEVectorTests {

    private let corpus: SpecCorpus

    init() throws { corpus = try SpecCorpus.load() }

    private static let curveIdentifiers: [String: Int32] = [
        "brainpoolP256r1": NID_brainpoolP256r1,
        "prime256v1": NID_X9_62_prime256v1
    ]

    private func handler(for vector: SpecVector) throws -> PACEHandler {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: vector.inputNumber("domainParameterIdentifier"))
        return try PACEHandler(cardAccess: access, channel: SilentPACEChannel())
    }

    // MARK: - Step 1, the encrypted nonce

    /// The chip sends the nonce enciphered under the password-derived key with
    /// a zero initialisation vector; the terminal recovers it by deciphering.
    /// Both directions, because the library only ever performs one of them and
    /// a one-directional bug would hide behind a round trip.
    @Test
    func theNonceDeciphersToTheDocumentsValue() {
        let vector = corpus.vector(named: "pace-encrypted-nonce")
        let key = vector.inputBytes("passwordKeyHex")
        let iv = vector.inputBytes("ivHex")
        let recovered = aesDecrypt(key: key,
                                   message: vector.expectedBytes("encryptedNonceHex"),
                                   iv: iv)
        #expect(bytesToHex(recovered) == vector.inputText("nonceHex"), "\(vector.citation)")
        let enciphered = aesEncrypt(key: key, message: vector.inputBytes("nonceHex"), iv: iv)
        #expect(bytesToHex(enciphered) == vector.expectedHex("encryptedNonceHex"),
                "\(vector.citation) — encipher")
    }

    // MARK: - Step 2, the mapping

    /// The whole of Generic Mapping, on both curves, from fixed scalars.
    @Test
    func theMappedGeneratorMatchesTheCorpus() throws {
        var ran = 0
        for vector in corpus.vectors(in: "paceGenericMapping") {
            let curve = vector.inputText("curve")
            let nid = try #require(Self.curveIdentifiers[curve], "unknown curve \(curve)")
            let handler = try handler(for: vector)

            let mappingKey = try #require(
                OpenSSLTestKeys.ecKeyPair(nid: nid,
                                          privateScalarHex: vector.inputText("terminalMappingScalarHex")),
                "\(vector.citation) — could not build the mapping key")
            defer { EVP_PKEY_free(mappingKey) }

            // The terminal's own mapping public key, which the chip receives.
            let ourPublic = try #require(OpenSSLUtils.getPublicKeyData(from: mappingKey))
            #expect(bytesToHex(ourPublic) == vector.expectedHex("terminalMappingPublicPointHex"),
                    "\(vector.citation) — terminal mapping public point")

            // H, the shared mapping point. Not an octet string: the x-coordinate
            // alone is useless here, because the mapping needs the point to add.
            let chipPublic = vector.inputBytes("chipMappingPublicPointHex")
            let sharedPoint = try #require(
                handler.computeECDHMappingKeyPoint(privateKey: mappingKey, inputKey: chipPublic),
                "\(vector.citation) — no shared mapping point")
            defer { EC_POINT_free(sharedPoint) }
            let group = try #require(EC_GROUP_new_by_curve_name(nid))
            defer { EC_GROUP_free(group) }
            let sharedOctets = try #require(OpenSSLTestKeys.pointOctets(group: group, point: sharedPoint))
            #expect(bytesToHex(sharedOctets) == vector.expectedHex("sharedMappingPointHex"),
                    "\(vector.citation) — shared mapping point H")

            // G' = s.G + H
            let nonce = try #require(OpenSSLTestKeys.bignum(fromHex: vector.inputText("nonceHex")))
            defer { BN_free(nonce) }
            let mapped = try handler.doECDHMappingAgreement(mappingKey: mappingKey,
                                                            cardPublicKeyData: chipPublic,
                                                            nonce: nonce)
            defer { EVP_PKEY_free(mapped) }
            let installed = try #require(OpenSSLTestKeys.generatorOctets(ofKey: mapped))
            #expect(bytesToHex(installed) == vector.expectedHex("mappedGeneratorHex"),
                    "\(vector.citation) — mapped generator")
            #expect(bytesToHex(installed) != vector.expectedHex("standardGeneratorHex"),
                    "\(vector.citation) — the curve's standard generator survived the mapping")
            ran += 1
        }
        #expect(ran == 2, "expected two mapping vectors, ran \(ran)")
    }

    // MARK: - Steps 3 and 4, agreement and tokens

    /// The rest of the chain: an ephemeral key over the MAPPED generator, the
    /// shared secret, the session keys and both authentication tokens.
    ///
    /// The ephemeral public key is checked against the document BEFORE anything
    /// is derived from it. That single equality is what proves the mapped
    /// generator is not merely installed as metadata but actually used — an
    /// implementation that kept the standard generator would produce a key that
    /// is on the right curve, of the right length, and wrong.
    @Test
    func theAgreementAndBothTokensMatchTheCorpus() throws {
        var ran = 0
        for vector in corpus.vectors(in: "paceKeyAgreement") {
            let curve = vector.inputText("curve")
            let nid = try #require(Self.curveIdentifiers[curve], "unknown curve \(curve)")
            let mapping = corpus.vector(named: "pace-mapping-\(curve)")
            let handler = try handler(for: mapping)

            let mapped = try mappedParameters(for: mapping, nid: nid, handler: handler)
            defer { EVP_PKEY_free(mapped) }

            // Terminal and chip ephemeral keys, both over G'.
            let terminal = try #require(Self.keyOverMappedGroup(
                mappedParams: mapped, scalarHex: vector.inputText("terminalScalarHex")),
                "\(vector.citation) — could not build the terminal ephemeral key")
            defer { EVP_PKEY_free(terminal) }
            let chip = try #require(Self.keyOverMappedGroup(
                mappedParams: mapped, scalarHex: vector.inputText("chipScalarHex")),
                "\(vector.citation) — could not build the chip ephemeral key")
            defer { EVP_PKEY_free(chip) }

            let terminalPublic = try #require(OpenSSLUtils.getPublicKeyData(from: terminal))
            let chipPublic = try #require(OpenSSLUtils.getPublicKeyData(from: chip))
            #expect(bytesToHex(terminalPublic) == vector.expectedHex("terminalPublicPointHex"),
                    "\(vector.citation) — terminal ephemeral public point")
            #expect(bytesToHex(chipPublic) == vector.expectedHex("chipPublicPointHex"),
                    "\(vector.citation) — chip ephemeral public point")

            // The shared secret is the x-coordinate of the agreed point only.
            let secret = OpenSSLUtils.computeSharedSecret(privateKeyPair: terminal, publicKey: chip)
            #expect(bytesToHex(secret) == vector.expectedHex("sharedSecretHex"),
                    "\(vector.citation) — shared secret")
            // And it must agree from the other side, or one of the two is wrong
            // in a way a single-sided check cannot see.
            let reverse = OpenSSLUtils.computeSharedSecret(privateKeyPair: chip, publicKey: terminal)
            #expect(bytesToHex(reverse) == vector.expectedHex("sharedSecretHex"),
                    "\(vector.citation) — the two sides disagree")

            let derivation = SecureMessagingSessionKeyGenerator()
            let macKey = try derivation.deriveKey(keySeed: secret, cipherAlgName: "AES",
                                                  keyLength: 128, mode: .mac)
            #expect(bytesToHex(macKey) == vector.expectedHex("sessionMacHex"),
                    "\(vector.citation) — session checksum key")

            // Both tokens, in both directions. Each party MACs the OTHER's key.
            try checkToken(named: "pace-token-T_PCD-\(curve)", handler: handler,
                           key: chip, macKey: macKey)
            try checkToken(named: "pace-token-T_PICC-\(curve)", handler: handler,
                           key: terminal, macKey: macKey)
            ran += 1
        }
        #expect(ran == 2, "expected two agreement vectors, ran \(ran)")
    }

    /// The token is a truncated CMAC over the peer's public key wrapped with the
    /// protocol object identifier. Both the wrapping and the MAC are checked:
    /// a wrong encoding and a wrong MAC are indistinguishable from the token
    /// alone, and only one of them is a protocol violation.
    private func checkToken(named name: String,
                            handler: PACEHandler,
                            key: OpaquePointer,
                            macKey: [UInt8]) throws {
        let vector = corpus.vector(named: name)
        let encoded = try handler.encodePublicKey(oid: vector.inputText("objectIdentifier"), key: key)
        #expect(bytesToHex(encoded) == vector.expectedHex("tokenInputHex"),
                "\(vector.citation) — public key encoding")
        let checksum = mac(algorithm: .aes, key: macKey, msg: encoded)
        #expect(checksum.count >= 8, "\(vector.citation) — no checksum")
        #expect(bytesToHex([UInt8](checksum.prefix(8))) == vector.expectedHex("tokenHex"),
                "\(vector.citation) — token")
    }

    // MARK: - Support

    private func mappedParameters(for vector: SpecVector,
                                  nid: Int32,
                                  handler: PACEHandler) throws -> OpaquePointer {
        let mappingKey = try #require(
            OpenSSLTestKeys.ecKeyPair(nid: nid,
                                      privateScalarHex: vector.inputText("terminalMappingScalarHex")))
        defer { EVP_PKEY_free(mappingKey) }
        let nonce = try #require(OpenSSLTestKeys.bignum(fromHex: vector.inputText("nonceHex")))
        defer { BN_free(nonce) }
        return try handler.doECDHMappingAgreement(
            mappingKey: mappingKey,
            cardPublicKeyData: vector.inputBytes("chipMappingPublicPointHex"),
            nonce: nonce)
    }

    /// An EC key over the group carried by `mappedParams`, with a FIXED private
    /// scalar and its public point computed over that group's generator.
    ///
    /// This is what `PACEHandler.generateEphemeralKeyPair` does, with the random
    /// scalar replaced by the document's. It deliberately multiplies by the
    /// group's own generator — passing `nil` as the point to `EC_POINT_mul` —
    /// so that if the mapped generator were not installed the resulting public
    /// point would differ from the published one and the caller's assertion
    /// would say so.
    private static func keyOverMappedGroup(mappedParams: OpaquePointer,
                                           scalarHex: String) -> OpaquePointer? {
        guard let mappedEC = EVP_PKEY_get1_EC_KEY(mappedParams) else { return nil }
        defer { EC_KEY_free(mappedEC) }
        guard let group = EC_KEY_get0_group(mappedEC) else { return nil }

        var scalar: OpaquePointer?
        guard BN_hex2bn(&scalar, scalarHex) > 0, let scalar else { return nil }
        defer { BN_free(scalar) }

        guard let point = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(point) }
        guard EC_POINT_mul(group, point, scalar, nil, nil, nil) == 1 else { return nil }

        guard let ecKey = EC_KEY_new() else { return nil }
        defer { EC_KEY_free(ecKey) }
        guard EC_KEY_set_group(ecKey, group) == 1,
              EC_KEY_set_private_key(ecKey, scalar) == 1,
              EC_KEY_set_public_key(ecKey, point) == 1 else { return nil }

        guard let pkey = EVP_PKEY_new() else { return nil }
        guard EVP_PKEY_set1_EC_KEY(pkey, ecKey) == 1 else {
            EVP_PKEY_free(pkey)
            return nil
        }
        return pkey
    }
}
