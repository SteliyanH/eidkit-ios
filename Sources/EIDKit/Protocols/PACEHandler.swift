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

    private var paceKey: [UInt8] = []
    private var paceKeyReference: UInt8 = 0
    private var paceOID: String = ""
    private var parameterSpec: Int32 = -1
    private var domainId: UInt8 = 0
    private var mappingType: PACEMappingType = .gm
    private var agreementAlg: String = ""
    private var cipherAlg: String = ""
    private var digestAlg: String = ""
    private var keyLength: Int = -1

    /// - Throws: `CardError.paceNotSupported` when EF.CardAccess advertised no
    ///   PACE security info.
    public init(cardAccess: CardAccess, channel: PACEChannel) throws {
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
        let mappingKey = try paceInfo.createMappingKey()
        guard let pcdMappingEncodedPublicKey = OpenSSLUtils.getPublicKeyData(from: mappingKey) else {
            EVP_PKEY_free(mappingKey)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the mapping public key")
        }
        let step2Data = wrapDO(b: 0x81, arr: pcdMappingEncodedPublicKey)
        let response = try await channel.generalAuthenticate(data: step2Data, expectedLength: 256, isLast: false)
        let piccMappingEncodedPublicKey = try unwrapDO(tag: 0x82, wrappedData: response.data)

        // Convert the nonce to a BIGNUM for the mapping arithmetic.
        guard let bnNonce = BN_bin2bn(cardNonce, Int32(cardNonce.count), nil) else {
            EVP_PKEY_free(mappingKey)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to convert the card nonce to a bignum")
        }
        defer { BN_free(bnNonce) }

        // The ephemeral params are freed by the caller of doPACE.
        let ephemeralParams: OpaquePointer
        do {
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
        } catch {
            EVP_PKEY_free(mappingKey)
            throw error
        }
        EVP_PKEY_free(mappingKey)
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
    func generateEphemeralKeyPair(over ephemeralParams: OpaquePointer) throws -> OpaquePointer {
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
        guard piccToken == expectedPICCToken else {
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
    func paceCompleted(ksEnc: [UInt8], ksMac: [UInt8]) throws {
        let ssc = withUnsafeBytes(of: UInt64(0).bigEndian, Array.init)
        if cipherAlg.hasPrefix("DESede") {
            Logger.pace.info("Restarting secure messaging with 3DES")
            channel.installSecureMessaging(
                SecureMessaging(algorithm: .des, ksenc: ksEnc, ksmac: ksMac, ssc: ssc)
            )
        } else if cipherAlg.hasPrefix("AES") {
            Logger.pace.info("Restarting secure messaging with AES")
            channel.installSecureMessaging(
                SecureMessaging(algorithm: .aes, ksenc: ksEnc, ksmac: ksMac, ssc: ssc)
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
    public func hashChallenge(_ challenge: String) throws -> [UInt8] {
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

// MARK: - Mapping agreements

extension PACEHandler {

    /// Diffie-Hellman Generic Mapping: G' = G^s · H.
    ///
    /// Uses DH_compute_key, which OpenSSL 3.x deprecates. See the note in
    /// OpenSSLUtils.computeSharedSecret: the substitution is not
    /// behaviour-preserving and is wave 2's, behind known-answer vectors.
    func doDHMappingAgreement(mappingKey: OpaquePointer,
                              cardPublicKeyData: [UInt8],
                              nonce: OpaquePointer) throws -> OpaquePointer {
        guard let dhMappingKey = EVP_PKEY_get1_DH(mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the DH mapping key")
        }

        let bn = BN_bin2bn(cardPublicKeyData, Int32(cardPublicKeyData.count), nil)
        defer { BN_free(bn) }

        var secret = [UInt8](repeating: 0, count: Int(DH_size(dhMappingKey)))
        DH_compute_key(&secret, bn, dhMappingKey)

        let bnH = BN_bin2bn(secret, Int32(secret.count), nil)
        defer { BN_clear_free(bnH) }

        guard let ephemeralKey = DHparams_dup(dhMappingKey) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to initialise ephemeral parameters from the DH mapping key")
        }
        defer { DH_free(ephemeralKey) }

        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dhMappingKey, &p, &q, &g)

        guard let bnG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(bnG) }
        guard let newG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(newG) }

        // bnG  = g^nonce mod p
        // newG = bnG · h mod p
        let bnCtx = BN_CTX_new()
        defer { BN_CTX_free(bnCtx) }
        guard BN_mod_exp(bnG, g, nonce, p, bnCtx) == 1,
              BN_mod_mul(newG, bnG, bnH, p, bnCtx) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to generate the mapped parameters")
        }
        guard DH_set0_pqg(ephemeralKey, BN_dup(p), BN_dup(q), BN_dup(newG)) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to set the DH p, q and g parameters")
        }

        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        guard EVP_PKEY_set1_DH(ephemeralParams, ephemeralKey) == 1 else {
            EVP_PKEY_free(ephemeralParams)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to set the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// Elliptic-curve Generic Mapping: G' = s·G + H.
    ///
    /// EC_POINT_* and EC_GROUP_* are NOT deprecated in OpenSSL 3.x and there is
    /// no EVP-level equivalent for this point arithmetic. They stay.
    func doECDHMappingAgreement(mappingKey: OpaquePointer,
                                cardPublicKeyData: [UInt8],
                                nonce: OpaquePointer) throws -> OpaquePointer {
        let ecMappingKey = EVP_PKEY_get1_EC_KEY(mappingKey)
        defer { EC_KEY_free(ecMappingKey) }
        guard let group = EC_GROUP_dup(EC_KEY_get0_group(ecMappingKey)) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the EC group")
        }
        defer { EC_GROUP_free(group) }

        guard let order = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate the order bignum")
        }
        defer { BN_free(order) }
        guard let cofactor = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate the cofactor bignum")
        }
        defer { BN_free(cofactor) }

        guard EC_GROUP_get_order(group, order, nil) == 1 ||
              EC_GROUP_get_cofactor(group, cofactor, nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to read the order or cofactor from the group")
        }

        // The shared secret is needed as an EC_POINT, not as the truncated
        // octet string EVP_PKEY_derive returns for this curve.
        guard let sharedSecretMappingPoint = computeECDHMappingKeyPoint(privateKey: mappingKey,
                                                                        inputKey: cardPublicKeyData) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "failed to compute the shared secret mapping point")
        }
        defer { EC_POINT_free(sharedSecretMappingPoint) }

        guard let newGenerator = EC_POINT_new(group) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the mapped generator point")
        }
        defer { EC_POINT_free(newGenerator) }

        // G' = (G · nonce) + (H · 1)
        guard EC_POINT_mul(group, newGenerator, nonce, sharedSecretMappingPoint, BN_value_one(), nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to map the nonce to a new generator")
        }

        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        let ephemeralKey = EC_KEY_dup(ecMappingKey)
        defer { EC_KEY_free(ephemeralKey) }

        guard EVP_PKEY_set1_EC_KEY(ephemeralParams, ephemeralKey) == 1,
              EC_GROUP_set_generator(group, newGenerator, order, cofactor) == 1,
              EC_GROUP_check(group, nil) == 1,
              EC_KEY_set_group(ephemeralKey, group) == 1 else {
            EVP_PKEY_free(ephemeralParams)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to configure the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// Generates an eight-byte authentication token over an encoded public key.
    func generateAuthenticationToken(publicKey: OpaquePointer, macKey: [UInt8]) throws -> [UInt8] {
        var encodedPublicKeyData = try encodePublicKey(oid: paceOID, key: publicKey)
        if cipherAlg == "DESede" {
            encodedPublicKeyData = pad(encodedPublicKeyData, blockSize: 8)
        }
        let maccedPublicKeyDataObject = mac(algorithm: cipherAlg == "DESede" ? .des : .aes,
                                            key: macKey,
                                            msg: encodedPublicKeyData)
        guard maccedPublicKeyDataObject.count >= 8 else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "authentication token is shorter than 8 bytes")
        }
        return [UInt8](maccedPublicKeyDataObject[0..<8])
    }

    /// Encodes a public key as the TLV structure TR-SAC 1.01 §4.5.1–4.5.2 defines.
    func encodePublicKey(oid: String, key: OpaquePointer) throws -> [UInt8] {
        let encodedOid = oidToBytes(oid: oid, replaceTag: false)
        guard let pubKeyData = OpenSSLUtils.getPublicKeyData(from: key) else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "unable to read the public key data")
        }
        let keyType = EVP_PKEY_get_base_id(key)
        let tag: TKTLVTag = (keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX) ? 0x84 : 0x86
        guard let encOid = TKBERTLVRecord(from: Data(encodedOid)) else {
            throw CardError.invalidASN1Value(expectedTag: nil)
        }
        let encPub = TKBERTLVRecord(tag: tag, value: Data(pubKeyData))
        let record = TKBERTLVRecord(tag: 0x7F49, records: [encOid, encPub])
        return [UInt8](record.data)
    }

    /// Derives the PACE password key from the credential octets.
    func createPaceKey(fromKey key: String) throws -> [UInt8] {
        let keyBytes: [UInt8] = Array(key.utf8)
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: keyBytes,
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       mode: .pace)
    }

    /// Derives the PACE password key from an MRZ key, which is hashed first.
    ///
    /// Retained for completeness of the TR-03110 password set; the eID
    /// operations in this library use `createPaceKey(fromKey:)`.
    func createPaceKey(fromMRZ mrzKey: String) throws -> [UInt8] {
        let hash = calcSHA1Hash(Array(mrzKey.utf8))
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: hash,
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       nonce: nil,
                                       mode: .pace,
                                       paceKeyReference: paceKeyReference)
    }

    /// Multiplies a private key by a peer public key to obtain a new EC point.
    func computeECDHMappingKeyPoint(privateKey: OpaquePointer, inputKey: [UInt8]) -> OpaquePointer? {
        let ecdh = EVP_PKEY_get1_EC_KEY(privateKey)
        defer { EC_KEY_free(ecdh) }
        let privateECKey = EC_KEY_get0_private_key(ecdh)
        guard let group = EC_KEY_get0_group(ecdh) else { return nil }
        guard let ecp = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(ecp) }
        guard EC_POINT_oct2point(group, ecp, inputKey, inputKey.count, nil) != 0 else { return nil }
        let output = EC_POINT_new(group)
        EC_POINT_mul(group, output, nil, ecp, privateECKey, nil)
        return output
    }
}
