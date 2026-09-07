//
//  PACEHandler.swift
//  EIDKit
//
//  BSI TR-03110 Password Authenticated Connection Establishment.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/PACEHandler.swift. See NOTICE.
//
//  TRANSPLANTED, NOT REWRITTEN. The four steps below — encrypted nonce, nonce
//  mapping, ephemeral key exchange, key agreement and mutual authentication —
//  are the source's, in the source's order, with the source's data-object tags
// spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic authentication data object tags.
//  (0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86) and the source's OpenSSL calls
//  including the deprecated ones. Nothing about the ceremony was improved.
//
//  What changed, none of it in the byte flow:
//    - The PACE password reference is now a PARAMETER, resolved from the card
//      profile, instead of four constants compiled into this file. Which byte
//      identifies "the PIN" is card knowledge and does not belong in a
//      card-agnostic library.
//    - `isAlreadySecured` is gone. It was declared and never read: chaining a
//      second PACE run over an established channel works because the secure
//      messaging wrapper is already in the transport chain, not because of a flag.
//    - Two force-tries on key derivation, two force-unwraps on the card's
//      ephemeral public key and one on the card's authentication token are now
//      typed throws. All three sat directly on bytes from the card.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import OpenSSL
import CryptoTokenKit

/// What PACE needs from the card session: the two commands of the ceremony, and
/// somewhere to hand the session keys when it succeeds.
///
/// Narrow on purpose. PACE must be exercisable against a test double, and it
/// must not be able to reach the rest of the session.
public protocol PACEChannel: AnyObject {
    /// MSE:Set AT — announce the protocol, password reference and domain.
    func setAuthenticationTemplate(oid: String,
                                   keyReference: UInt8,
                                   domainId: UInt8) async throws -> ResponseAPDU
    /// GENERAL AUTHENTICATE, with the dynamic authentication data unwrapped
    /// from its 0x7C container.
    func generalAuthenticate(data: [UInt8],
                             expectedLength: Int,
                             isLast: Bool) async throws -> ResponseAPDU
    /// Install the derived session keys. Called once, on success.
    func installSecureMessaging(_ secureMessaging: SecureMessaging)
}

/// Runs the PACE ceremony and, on success, establishes secure messaging.
public final class PACEHandler {
    private let channel: PACEChannel
    public let paceInfo: PACEInfo

    // The parameters read out of EF.CardAccess at the start of the ceremony.
    // `private(set)` rather than `private`: the Generic Mapping extension lives
    // in PACEMapping.swift and reads them, and only `doPACE` writes them.
    private var paceKey: [UInt8] = []
    private(set) var paceKeyReference: UInt8 = 0
    private(set) var paceOID: String = ""
    private(set) var parameterSpec: Int32 = -1
    private(set) var domainId: UInt8 = 0
    private(set) var mappingType: PACEMappingType = .gm
    private(set) var agreementAlg: String = ""
    private(set) var cipherAlg: String = ""
    private(set) var digestAlg: String = ""
    private(set) var keyLength: Int = -1

    /// - Throws: `CardError.paceNotSupported` when EF.CardAccess advertised no
    ///   PACE security info.
    public init(cardAccess: CardAccess, channel: PACEChannel) throws(CardError) {
        guard let paceInfo = cardAccess.paceInfo else {
            throw CardError.paceNotSupported
        }
        self.paceInfo = paceInfo
        self.channel = channel
    }

    // MARK: - The ceremony

    /// Runs PACE with `password` against the card's `keyReference`.
    ///
    /// Running this a second time over an already-established channel is how
    /// card-access-number-then-PIN chaining works: the second run's commands
    /// travel inside the first run's secure messaging, and its keys replace
    /// them on success.
    ///
    /// - Parameters:
    ///   - password: the credential value, taken as UTF-8 octets.
    ///   - keyReference: the card's password reference, from the card profile.
    public func doPACE(password: String, keyReference: UInt8) async throws {
        Logger.pace.info("Performing PACE with \(self.paceInfo.getProtocolOIDString())")
        paceOID = paceInfo.getObjectIdentifier()
        parameterSpec = try paceInfo.getParameterSpec()
        domainId = try paceInfo.getDomainId()
        mappingType = try paceInfo.getMappingType()          // GM, IM or CAM
        agreementAlg = try paceInfo.getKeyAgreementAlgorithm() // DH or ECDH
        cipherAlg = try paceInfo.getCipherAlgorithm()         // DESede or AES
        digestAlg = try paceInfo.getDigestAlgorithm()         // SHA-1 or SHA-256
        keyLength = try paceInfo.getKeyLength()               // 128, 192 or 256
        paceKeyReference = keyReference
        paceKey = try createPaceKey(fromKey: password)

        // Never log paceKey, the password, or any value derived from them.
        Logger.pace.debug("""
            PACE parameters: mapping \(self.mappingType.description), \
            agreement \(self.agreementAlg), cipher \(self.cipherAlg), \
            digest \(self.digestAlg), key length \(self.keyLength), \
            domain \(self.domainId)
            """)

        _ = try await channel.setAuthenticationTemplate(oid: paceOID,
                                                        keyReference: paceKeyReference,
                                                        domainId: domainId)

        let decryptedNonce = try await doStep1()
        let ephemeralParams = try await doStep2(cardNonce: decryptedNonce)
        defer { EVP_PKEY_free(ephemeralParams) }
        let (ephemeralKeyPair, cardPublicKey) = try await doStep3KeyExchange(ephemeralParams: ephemeralParams)
        defer {
            EVP_PKEY_free(ephemeralKeyPair)
            EVP_PKEY_free(cardPublicKey)
        }
        let (encKey, macKey) = try await doStep4KeyAgreement(pcdKeyPair: ephemeralKeyPair,
                                                             cardPublicKey: cardPublicKey)
        try paceCompleted(ksEnc: encKey, ksMac: macKey)
        Logger.pace.debug("PACE succeeded")
    }

    /// Step 1 — receive the card's encrypted nonce and decrypt it with the
    /// password-derived key.
    func doStep1() async throws -> [UInt8] {
        Logger.pace.debug("=== PACE step 1 ===")
        let response = try await channel.generalAuthenticate(data: [], expectedLength: 256, isLast: false)
        let encryptedNonce = try unwrapDO(tag: 0x80, wrappedData: response.data)

        let decryptedNonce: [UInt8]
        if cipherAlg == "DESede" {
            let iv = [UInt8](repeating: 0, count: 8)
            decryptedNonce = tripleDESDecrypt(key: paceKey, message: encryptedNonce, iv: iv)
        } else if cipherAlg == "AES" {
            let iv = [UInt8](repeating: 0, count: 16)
            decryptedNonce = aesDecrypt(key: paceKey, message: encryptedNonce, iv: iv)
        } else {
            throw CardError.unsupportedCipherAlgorithm(cipherAlg)
        }
        return decryptedNonce
    }

    /// Step 2 — map the nonce to fresh domain parameters.
    func doStep2(cardNonce: [UInt8]) async throws -> OpaquePointer {
        Logger.pace.debug("=== PACE step 2 ===")
        switch mappingType {
        case .cam, .gm:
            Logger.pace.debug("Using Generic Mapping")
            return try await doPACEStep2GM(cardNonce: cardNonce)
        case .im:
            // Integrated Mapping is not implemented upstream either.
            throw CardError.unsupportedMappingType(mappingType.description)
        }
    }

    /// Step 2, Generic Mapping.
    func doPACEStep2GM(cardNonce: [UInt8]) async throws -> OpaquePointer {
        // THE MAPPING KEY IS OURS FOR THE WHOLE FUNCTION, SO ITS CLEANUP GOES
        // ONE LINE AFTER IT IS MADE. It used to be freed by hand on each exit,
        // and the two exits that matter most were missed: a card that does not
        // answer step 2, or answers without the 0x82 object, throws out of
        // `generalAuthenticate` or `unwrapDO` below — both paths the CARD
        // controls — and leaked the key. One `defer` covers every exit,
        // including the ones not written yet. The lifetime is unchanged: the
        // hand-written free stood immediately before the return.
        let mappingKey = try paceInfo.createMappingKey()
        defer { EVP_PKEY_free(mappingKey) }

        guard let pcdMappingEncodedPublicKey = OpenSSLUtils.getPublicKeyData(from: mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the mapping public key")
        }
        let step2Data = wrapDO(b: 0x81, arr: pcdMappingEncodedPublicKey)
        let response = try await channel.generalAuthenticate(data: step2Data, expectedLength: 256, isLast: false)
        // spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic authentication data object tags.
        let piccMappingEncodedPublicKey = try unwrapDO(tag: 0x82, wrappedData: response.data)

        // Convert the nonce to a BIGNUM for the mapping arithmetic.
        guard let bnNonce = BN_bin2bn(cardNonce, Int32(cardNonce.count), nil) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to convert the card nonce to a bignum")
        }
        defer { BN_free(bnNonce) }

        // The ephemeral params are the CALLER'S and are freed by the caller of
        // doPACE. The mapping key and the nonce die with this scope, on every
        // path, which is why the do/catch that used to wrap this — and free the
        // mapping key by hand — is gone rather than extended.
        let ephemeralParams: OpaquePointer
        if agreementAlg == "DH" {
            Logger.pace.debug("DH mapping agreement")
            ephemeralParams = try doDHMappingAgreement(mappingKey: mappingKey,
                                                       cardPublicKeyData: piccMappingEncodedPublicKey,
                                                       nonce: bnNonce)
        } else if agreementAlg == "ECDH" {
            Logger.pace.debug("ECDH mapping agreement")
            ephemeralParams = try doECDHMappingAgreement(mappingKey: mappingKey,
                                                         cardPublicKeyData: piccMappingEncodedPublicKey,
                                                         nonce: bnNonce)
        } else {
            throw CardError.unsupportedKeyAgreementAlgorithm(agreementAlg)
        }
        return ephemeralParams
    }

    /// Generates the ephemeral key pair over the MAPPED domain parameters.
    ///
    /// Extracted from `doStep3KeyExchange` so that it can be tested without a
    /// card in the loop. That matters more here than anywhere else in the
    /// ceremony: `ephemeralParams` carries a group whose GENERATOR was replaced
    /// in step 2, and a key generated against the curve's standard generator
    /// instead would look perfectly well formed and fail on every card.
    /// `GenericMappingTests` asserts exactly that the mapped generator
    /// survives.
    ///
    /// - Returns: a key pair the caller owns and must free.
    func generateEphemeralKeyPair(over ephemeralParams: OpaquePointer) throws(CardError) -> OpaquePointer {
        // RETAINED DEPRECATION. EVP_PKEY_keygen over `ephemeralParams` was tried
        // and MEASURED WRONG: it re-materialises the group from its curve NAME
        // and silently restores the curve's STANDARD generator, discarding the
        // mapped one this whole step exists to use. The resulting key is on the
        // right curve, the right length and completely useless — PACE would
        // fail on every card, with no diagnostic. EVP_PKEY_fromdata with
        // explicit curve parameters was considered and rejected for the same
        // reason it is rejected in doECDHMappingAgreement: it works only for
        // GFp groups built with EC_GROUP_new_curve_GFp and drops the
        // named-curve encoding TR-03110 requires for Brainpool.
        //
        // EC_KEY_set_group copies the EC_GROUP structure, custom generator and
        // all, which is exactly what is needed and what no EVP-level API
        // offers. GenericMappingTests.testTheEphemeralKeyIsGeneratedOverThe-
        // MappedGenerator is the assertion that caught this and now guards it.
        // ECDH ONLY, AND THAT IS A DECLARED SCOPE BOUNDARY, not an
        // unfinished branch. Finite-field PACE is documented as out of scope in
        // README.md and docs/POSITIONING.md; it is not on a roadmap here.
        //
        // The ceremony genuinely does get this far: step 2 will happily map a
        // Diffie-Hellman nonce, and only then does this function find it has no
        // path for the resulting parameters. The source reported that as
        // "failed to generate EC key", which sent whoever hit it looking for a
        // key generation fault that did not exist. The message below names the
        // actual reason — the key exchange is implemented for elliptic curves
        // only — so that a card offering finite-field PACE is diagnosed in one
        // reading rather than debugged.
        guard agreementAlg != "DH" else {
            throw CardError.paceFailed(
                step: .keyExchange,
                reason: "PACE key exchange is implemented for elliptic curves only; " +
                        "this card offers finite-field Diffie-Hellman, which is out of scope"
            )
        }
        guard let ephEcKey = EC_KEY_new() else {
            throw CardError.paceFailed(step: .keyExchange, reason: "failed to create EC key")
        }
        defer { EC_KEY_free(ephEcKey) }

        guard let ecParams = EVP_PKEY_get0_EC_KEY(ephemeralParams),
              let group = EC_KEY_get0_group(ecParams),
              EC_KEY_set_group(ephEcKey, group) == 1,
              EC_KEY_generate_key(ephEcKey) == 1 else {
            throw CardError.paceFailed(step: .keyExchange, reason: "failed to generate EC key")
        }

        guard let ephemeralKeyPair = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .keyExchange, reason: "unable to create the ephemeral key pair")
        }
        guard EVP_PKEY_set1_EC_KEY(ephemeralKeyPair, ephEcKey) == 1 else {
            EVP_PKEY_free(ephemeralKeyPair)
            throw CardError.paceFailed(step: .keyExchange, reason: "failed to set the ephemeral private key")
        }
        return ephemeralKeyPair
    }

    /// Step 3 — generate an ephemeral key pair over the mapped parameters and
    /// exchange public keys with the card.
    func doStep3KeyExchange(ephemeralParams: OpaquePointer) async throws -> (OpaquePointer, OpaquePointer) {
        Logger.pace.debug("=== PACE step 3 — key exchange ===")
        let ephemeralKeyPair = try generateEphemeralKeyPair(over: ephemeralParams)

        guard let publicKey = OpenSSLUtils.getPublicKeyData(from: ephemeralKeyPair) else {
            EVP_PKEY_free(ephemeralKeyPair)
            throw CardError.paceFailed(step: .keyExchange, reason: "unable to read the ephemeral public key")
        }

        let step3Data = wrapDO(b: 0x83, arr: publicKey)
        let response: ResponseAPDU
        do {
            response = try await channel.generalAuthenticate(data: step3Data, expectedLength: 256, isLast: false)
        } catch {
            EVP_PKEY_free(ephemeralKeyPair)
            throw error
        }

        let cardEncodedPublicKey: [UInt8]
        do {
            cardEncodedPublicKey = try unwrapDO(tag: 0x84, wrappedData: response.data)
        } catch {
            EVP_PKEY_free(ephemeralKeyPair)
            throw error
        }
        guard let cardPublicKey = OpenSSLUtils.decodePublicKeyFromBytes(pubKeyData: cardEncodedPublicKey,
                                                                        params: ephemeralKeyPair) else {
            EVP_PKEY_free(ephemeralKeyPair)
            throw CardError.paceFailed(step: .keyExchange, reason: "unable to decode the card's ephemeral key")
        }
        return (ephemeralKeyPair, cardPublicKey)
    }

    /// Step 4 — agree the shared secret, derive the session keys, and exchange
    /// authentication tokens.
    func doStep4KeyAgreement(pcdKeyPair: OpaquePointer,
                             cardPublicKey: OpaquePointer) async throws -> ([UInt8], [UInt8]) {
        Logger.pace.debug("=== PACE step 4 — key agreement ===")
        let sharedSecret = OpenSSLUtils.computeSharedSecret(privateKeyPair: pcdKeyPair, publicKey: cardPublicKey)
        let generator = SecureMessagingSessionKeyGenerator()
        let encKey = try generator.deriveKey(keySeed: sharedSecret,
                                             cipherAlgName: cipherAlg,
                                             keyLength: keyLength,
                                             mode: .encryption)
        let macKey = try generator.deriveKey(keySeed: sharedSecret,
                                             cipherAlgName: cipherAlg,
                                             keyLength: keyLength,
                                             mode: .mac)

        let pcdAuthToken = try generateAuthenticationToken(publicKey: cardPublicKey, macKey: macKey)
        let step4Data = wrapDO(b: 0x85, arr: pcdAuthToken)
        let response = try await channel.generalAuthenticate(data: step4Data, expectedLength: 256, isLast: true)

        guard let tlvResponse = TKBERTLVRecord.sequenceOfRecords(from: Data(response.data)),
              let first = tlvResponse.first else {
            throw CardError.paceFailed(step: .keyAgreement,
                                       reason: "the card's response is not a BER-TLV sequence")
        }
        if first.tag != 0x86 {
            Logger.pace.warning("Expected tag 0x86, found \(String(first.tag, radix: 16))")
        }

        let expectedPICCToken = try generateAuthenticationToken(publicKey: pcdKeyPair, macKey: macKey)
        let piccToken = [UInt8](first.value)
        // Constant time. This is the same shape of check as the DO'8E'
        // verification: an eight-byte MAC, computed over data the card
        // supplied, compared against a value chosen by whoever controls the
        // link. An early-exit comparison leaks the expected token a byte at a
        // time and reduces forging the card's half of the PACE mutual
        // authentication from 2^64 to about 8 x 256 attempts.
        guard constantTimeEquals(piccToken, expectedPICCToken) else {
            Logger.pace.error("Card authentication token mismatch")
            throw CardError.paceFailed(step: .keyAgreement, reason: "card authentication token mismatch")
        }

        // Chip Authentication Mapping would read the encrypted chip
        // authentication data from tlvResponse[1] (tag 0x8A) here. Not
        // implemented: no card this library targets has advertised CAM.
        return (encKey, macKey)
    }

    /// Establishes secure messaging with the derived keys and a zeroed send
    /// sequence counter.
    ///
    /// The counter's WIDTH belongs to the cipher, not to this call:
    /// spec-cite ICAO Doc 9303 part 11 9.8.7 — eight octets for 3DES, sixteen
    /// for AES. This used to hand both ciphers a `UInt64` zero and let the AES
    /// path widen it at each point of use; `SecureMessaging` owns the width
    /// now and is asked for the starting value.
    func paceCompleted(ksEnc: [UInt8], ksMac: [UInt8]) throws(CardError) {
        if cipherAlg.hasPrefix("DESede") {
            Logger.pace.info("Restarting secure messaging with 3DES")
            channel.installSecureMessaging(
                SecureMessaging(algorithm: .des, ksenc: ksEnc, ksmac: ksMac,
                                ssc: SecureMessaging.zeroedCounter(for: .des))
            )
        } else if cipherAlg.hasPrefix("AES") {
            Logger.pace.info("Restarting secure messaging with AES")
            channel.installSecureMessaging(
                SecureMessaging(algorithm: .aes, ksenc: ksEnc, ksmac: ksMac,
                                ssc: SecureMessaging.zeroedCounter(for: .aes))
            )
        } else {
            throw CardError.unsupportedCipherAlgorithm(cipherAlg)
        }
    }

    // MARK: - Challenge hashing

    /// Hashes a challenge with the digest the negotiated PACE cipher implies.
    ///
    /// Architecture §2.4 item 4: the two platform implementations derived this
    /// digest in two different places from the same rule. This is the single
    /// home for it on iOS.
    public func hashChallenge(_ challenge: String) throws(CardError) -> [UInt8] {
        guard let data = challenge.data(using: .utf8) else {
            throw CardError.malformedResponse(reason: "challenge is not valid UTF-8")
        }
        let generator = SecureMessagingSessionKeyGenerator()
        let cipherAlgorithm = try paceInfo.getCipherAlgorithm()
        let length = try paceInfo.getKeyLength()
        let algo = try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: cipherAlgorithm,
            keyLength: length
        )
        return try generator.getHash(algo: algo, dataElements: [data])
    }
}
