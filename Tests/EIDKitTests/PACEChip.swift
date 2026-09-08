//
//  PACEChip.swift
//  EIDKitTests
//
//  PART OF THE SIMULATED CARD. See SimulatedCard.swift for the whole argument:
//  what this thing is, what it proves, what it deliberately does not prove, and
//  why it carries no card value.
//
//  ONE DIVERGENCE FROM THE TWIN'S FILE LAYOUT, and it is layout only. The
//  Android original holds `SimulatedCard`, `PACEChip` and `ChipSecureMessaging`
//  in one file; Swift's own convention here is one type per file and
//  `.swiftlint.yml` enforces a 600-line ceiling that the ported comments
//  exceed. THE TYPE NAMES ARE IDENTICAL, which is what docs/API-NAMES.md binds.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
@testable import EIDKit

// MARK: - The chip's half of PACE

/// THE CHIP'S HALF OF THE PACE CEREMONY, RUN FOR REAL.
///
/// spec-cite BSI TR-03110 part 3 3.2 — the four steps, from the chip's side: it
/// sends an enciphered nonce, maps it with the terminal, agrees ephemeral keys
/// over the mapped parameters, and exchanges authentication tokens.
///
/// IT REFUSES A TERMINAL WHOSE TOKEN DOES NOT VERIFY, which is what makes the
/// ceremony test evidence rather than a rehearsal: a terminal that MACed the
/// wrong point, derived a session key from the wrong secret, or sent its data
/// objects under the wrong tags cannot get past step four.
///
/// The two ephemeral scalars are DRAWN AT RANDOM on both sides, so the terminal
/// takes its production code path rather than the replayable seam.
///
/// WHICH PARTS ARE THE LIBRARY'S AND WHICH ARE THE CLAUSE'S, stated so the
/// symmetric-agreement question can be answered rather than assumed:
///
///   the library's — `SecureMessagingSessionKeyGenerator.deriveKey`,
///                   `aesEncrypt`, `PACEHandler.generateAuthenticationToken`,
///                   `PACEInfo.createMappingKey`,
///                   `PACEHandler.computeECDHMappingKeyPoint`,
///                   `PACEHandler.generateEphemeralKeyPair`,
///                   `OpenSSLUtils.computeSharedSecret`, `wrapDO`/`unwrapDO`
///   the clause's  — G' = s·G + H, written out here from §3.4.1 over OpenSSL's
///                   point primitives, which is the ONE step the terminal also
///                   computes. If either side has it wrong the ceremony fails,
///                   which is the cross-check.
///
/// The twin makes exactly the same division, over BouncyCastle's primitives
/// instead of OpenSSL's.
final class PACEChip {

    private let passwords: [UInt8: [UInt8]]
    private let info: PACEInfo
    private let oid: String
    private let cipherAlgorithm: String
    private let keyLength: Int
    private let nonce: [UInt8]
    private let generator = SecureMessagingSessionKeyGenerator()

    /// A handler held ONLY to reach the library's own arithmetic, which takes
    /// every input as an argument. Its channel is never used.
    private let engine: PACEHandler

    private var reference: UInt8 = 0
    private var round = 0

    /// The chip's mapping key pair, over the STANDARD domain parameters.
    private var mappingKey: OpaquePointer?
    /// The chip's ephemeral key pair, over the MAPPED domain parameters.
    private var ephemeralKey: OpaquePointer?
    /// The mapped domain parameters themselves.
    private var mappedParameters: OpaquePointer?
    /// The terminal's ephemeral public key, as a key object.
    private var terminalEphemeralKey: OpaquePointer?

    private var encryptionKey: [UInt8]?
    private var checksumKey: [UInt8]?

    /// The session keys, once the ceremony has just completed. Read once.
    private(set) var establishedKeys: (encryption: [UInt8], checksum: [UInt8])?

    init(cardAccess: CardAccess, nonce: [UInt8], passwords: [UInt8: [UInt8]]) throws {
        guard let info = cardAccess.paceInfo else {
            throw SimulatedCardFault.chipArithmeticFailed("the synthesised EF.CardAccess offers no PACE")
        }
        self.info = info
        self.oid = info.getObjectIdentifier()
        self.cipherAlgorithm = try info.getCipherAlgorithm()
        self.keyLength = try info.getKeyLength()
        self.nonce = nonce
        self.passwords = passwords
        self.engine = try PACEHandler(cardAccess: cardAccess, channel: RefusingPACEChannel())
    }

    deinit {
        releaseCeremonyKeys()
    }

    func clearEstablishedKeys() {
        establishedKeys = nil
    }

    /// MSE:Set AT arrived: a new ceremony begins, with this password reference.
    func beginCeremony(passwordReference: UInt8) throws {
        guard passwords[passwordReference] != nil else {
            throw SimulatedCardFault.unknownCredentialAnnounced
        }
        reference = passwordReference
        round = 0
        releaseCeremonyKeys()
        establishedKeys = nil
    }

    /// Answers one GENERAL AUTHENTICATE, given the dynamic authentication data.
    func answer(_ sent: [UInt8]) throws -> [UInt8] {
        round += 1
        switch round {
        case 1: return try encryptedNonce()
        case 2: return try mapNonce(sent)
        case 3: return try agreeKeys(sent)
        case 4: return try mutuallyAuthenticate(sent)
        default: throw SimulatedCardFault.aFifthRoundTrip
        }
    }

    // MARK: Step 1

    /// spec-cite BSI TR-03110 part 3 3.2.1 — the chip enciphers its nonce under
    /// K_pi with a ZERO initialisation vector.
    /// spec-cite BSI TR-03110 part 3 A.2.3 — K_pi is the key derivation function
    /// at counter three over the password.
    private func encryptedNonce() throws -> [UInt8] {
        guard let password = passwords[reference] else {
            throw SimulatedCardFault.unknownCredentialAnnounced
        }
        let paceKey = try generator.deriveKey(keySeed: password,
                                              cipherAlgName: cipherAlgorithm,
                                              keyLength: keyLength,
                                              mode: .pace)
        mappingKey = try info.createMappingKey()
        // spec-cite ICAO Doc 9303 part 11 9.8.6.1 — AES in CBC mode; the zero
        // initialisation vector is §3.2.1's.
        let enciphered = aesEncrypt(key: paceKey,
                                    message: nonce,
                                    iv: [UInt8](repeating: 0, count: ChipSecureMessaging.blockSize))
        // spec-cite BSI TR-03110 part 3 B.11 — DO'80' carries the encrypted nonce.
        return wrapDO(b: 0x80, arr: enciphered)
    }

    // MARK: Step 2

    /// spec-cite BSI TR-03110 part 3 3.2.2 and 3.4.1 — Generic Mapping: both
    /// sides anonymously agree H, and the mapped generator is G' = s·G + H.
    private func mapNonce(_ sent: [UInt8]) throws -> [UInt8] {
        guard let mappingKey else {
            throw SimulatedCardFault.chipArithmeticFailed("no mapping key")
        }
        let terminalPoint = try unwrapDO(tag: 0x81, wrappedData: sent)

        // H = d · P, the library's own function, exactly as the terminal
        // computes its mirror image of it.
        guard let sharedPoint = engine.computeECDHMappingKeyPoint(privateKey: mappingKey,
                                                                  inputKey: terminalPoint) else {
            throw SimulatedCardFault.chipArithmeticFailed("the mapping point could not be computed")
        }
        defer { EC_POINT_free(sharedPoint) }

        mappedParameters = try Self.mappedDomainParameters(curve: try info.getParameterSpec(),
                                                           nonce: nonce,
                                                           mappingPoint: sharedPoint)
        guard let mappedParameters else {
            throw SimulatedCardFault.chipArithmeticFailed("the mapped parameters could not be built")
        }
        // The chip's ephemeral key over the MAPPED parameters, drawn at random
        // by the library's own generator.
        ephemeralKey = try engine.generateEphemeralKeyPair(over: mappedParameters)

        guard let encodedMappingPoint = OpenSSLUtils.getPublicKeyData(from: mappingKey) else {
            throw SimulatedCardFault.chipArithmeticFailed("the mapping public key could not be read")
        }
        // spec-cite BSI TR-03110 part 3 B.11 — DO'82' carries the chip's mapping data.
        return wrapDO(b: 0x82, arr: encodedMappingPoint)
    }

    /// G' = s·G + H, and the domain parameters that carry it.
    ///
    /// spec-cite BSI TR-03110 part 3 3.4.1 — Generic Mapping replaces the base
    /// point and NOTHING ELSE: the field, the coefficients, the order and the
    /// cofactor are carried over unchanged.
    ///
    /// WRITTEN OUT HERE RATHER THAN CALLED. `doECDHMappingAgreement` computes
    /// the same value for the terminal, and calling it for the chip as well
    /// would be two copies of one function agreeing with itself. This is the
    /// clause, over `EC_POINT_mul`'s generator-plus-point form, which is the
    /// shape of the equation.
    private static func mappedDomainParameters(curve nid: Int32,
                                               nonce: [UInt8],
                                               mappingPoint: OpaquePointer) throws -> OpaquePointer {
        guard let group = EC_GROUP_new_by_curve_name(nid) else {
            throw SimulatedCardFault.chipArithmeticFailed("unknown curve")
        }
        defer { EC_GROUP_free(group) }
        guard let scalar = BN_bin2bn(nonce, Int32(nonce.count), nil) else {
            throw SimulatedCardFault.chipArithmeticFailed("the nonce is not a bignum")
        }
        defer { BN_clear_free(scalar) }
        guard let order = BN_new(), let cofactor = BN_new(), let mapped = EC_POINT_new(group) else {
            throw SimulatedCardFault.chipArithmeticFailed("allocation")
        }
        defer {
            BN_free(order)
            BN_free(cofactor)
            EC_POINT_free(mapped)
        }
        guard EC_GROUP_get_order(group, order, nil) == 1,
              EC_GROUP_get_cofactor(group, cofactor, nil) == 1 else {
            throw SimulatedCardFault.chipArithmeticFailed("the curve yields no order or cofactor")
        }
        // mapped = s·G + 1·H
        guard EC_POINT_mul(group, mapped, scalar, mappingPoint, BN_value_one(), nil) == 1,
              EC_GROUP_set_generator(group, mapped, order, cofactor) == 1,
              EC_GROUP_check(group, nil) == 1 else {
            throw SimulatedCardFault.chipArithmeticFailed("the mapped group is not a valid curve")
        }
        guard let carrier = EC_KEY_new() else {
            throw SimulatedCardFault.chipArithmeticFailed("allocation")
        }
        defer { EC_KEY_free(carrier) }
        guard EC_KEY_set_group(carrier, group) == 1, let parameters = EVP_PKEY_new() else {
            throw SimulatedCardFault.chipArithmeticFailed("allocation")
        }
        guard EVP_PKEY_set1_EC_KEY(parameters, carrier) == 1 else {
            EVP_PKEY_free(parameters)
            throw SimulatedCardFault.chipArithmeticFailed("the mapped parameters could not be carried")
        }
        return parameters
    }

    // MARK: Step 3

    /// spec-cite BSI TR-03110 part 3 3.2.3 — ephemeral keys over the MAPPED
    /// parameters, and the shared secret is the agreed point's x-coordinate.
    /// spec-cite BSI TR-03110 part 3 A.2.3 — the session keys are the derivation
    /// at counters one and two over that secret.
    private func agreeKeys(_ sent: [UInt8]) throws -> [UInt8] {
        guard let ephemeralKey else {
            throw SimulatedCardFault.chipArithmeticFailed("no ephemeral key")
        }
        let terminalPoint = try unwrapDO(tag: 0x83, wrappedData: sent)
        guard let terminalKey = OpenSSLUtils.decodePublicKeyFromBytes(pubKeyData: terminalPoint,
                                                                      params: ephemeralKey) else {
            throw SimulatedCardFault.chipArithmeticFailed("the terminal's ephemeral key would not decode")
        }
        terminalEphemeralKey = terminalKey

        let shared = OpenSSLUtils.computeSharedSecret(privateKeyPair: ephemeralKey, publicKey: terminalKey)
        guard !shared.isEmpty else {
            throw SimulatedCardFault.chipArithmeticFailed("no shared secret")
        }
        encryptionKey = try generator.deriveKey(keySeed: shared,
                                                cipherAlgName: cipherAlgorithm,
                                                keyLength: keyLength,
                                                mode: .encryption)
        checksumKey = try generator.deriveKey(keySeed: shared,
                                              cipherAlgName: cipherAlgorithm,
                                              keyLength: keyLength,
                                              mode: .mac)
        guard let encodedEphemeralPoint = OpenSSLUtils.getPublicKeyData(from: ephemeralKey) else {
            throw SimulatedCardFault.chipArithmeticFailed("the ephemeral public key could not be read")
        }
        // spec-cite BSI TR-03110 part 3 B.11 — DO'84' carries the chip's key.
        return wrapDO(b: 0x84, arr: encodedEphemeralPoint)
    }

    // MARK: Step 4

    /// spec-cite BSI TR-03110 part 3 3.2.4 and 3.4.3 — each party MACs the key
    /// it RECEIVED.
    ///
    /// THE TERMINAL'S TOKEN IS CHECKED, so a terminal that authenticated the
    /// wrong point, or derived the session keys from the wrong secret, is
    /// refused here rather than quietly agreed with.
    private func mutuallyAuthenticate(_ sent: [UInt8]) throws -> [UInt8] {
        guard let macKey = checksumKey, let encKey = encryptionKey,
              let mine = ephemeralKey, let theirs = terminalEphemeralKey else {
            throw SimulatedCardFault.chipArithmeticFailed("the ceremony reached step four unprepared")
        }
        let received = try unwrapDO(tag: 0x85, wrappedData: sent)
        let expected = try engine.generateAuthenticationToken(oid: oid,
                                                              cipherAlgorithm: cipherAlgorithm,
                                                              publicKey: mine,
                                                              macKey: macKey)
        guard constantTimeEquals(received, expected) else {
            throw SimulatedCardFault.terminalTokenDoesNotVerify
        }
        establishedKeys = (encryption: encKey, checksum: macKey)
        // spec-cite BSI TR-03110 part 3 B.11 — DO'86' carries T_PICC.
        return wrapDO(b: 0x86,
                      arr: try engine.generateAuthenticationToken(oid: oid,
                                                                  cipherAlgorithm: cipherAlgorithm,
                                                                  publicKey: theirs,
                                                                  macKey: macKey))
    }

    // MARK: Lifetime

    /// Every OpenSSL handle this chip owns, released on every path that starts a
    /// new ceremony and again when the chip dies. A second PACE run inside the
    /// first one's channel is the ordinary case here, so "leaks only once per
    /// ceremony" would be a leak per credential.
    private func releaseCeremonyKeys() {
        for handle in [mappingKey, ephemeralKey, mappedParameters, terminalEphemeralKey] {
            if let handle { EVP_PKEY_free(handle) }
        }
        mappingKey = nil
        ephemeralKey = nil
        mappedParameters = nil
        terminalEphemeralKey = nil
        encryptionKey = nil
        checksumKey = nil
    }
}

/// The chip's token helper must never reach a channel.
private final class RefusingPACEChannel: PACEChannel {
    func setAuthenticationTemplate(oid: String, keyReference: UInt8, domainId: UInt8) async throws -> ResponseAPDU {
        throw SimulatedCardFault.chipArithmeticFailed("the chip's helper must never reach a channel")
    }

    func generalAuthenticate(data: [UInt8], expectedLength: Int, isLast: Bool) async throws -> ResponseAPDU {
        throw SimulatedCardFault.chipArithmeticFailed("the chip's helper must never reach a channel")
    }

    func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {}
}
