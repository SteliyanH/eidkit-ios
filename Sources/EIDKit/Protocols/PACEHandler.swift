//
//  PACEHandler.swift
//  EIDKit
//
//  Password Authenticated Connection Establishment.
//
//  spec-cite BSI TR-03110 part 3 3.2 — the PACE ceremony, in four steps, each
//  one a GENERAL AUTHENTICATE round trip after an MSE:Set AT that announces the
//  protocol, the password reference and the domain parameters:
//
//     3.2.1  Encrypted Nonce      chip sends z; terminal recovers s = D(K_pi, z)
//     3.2.2  Map Nonce            both sides derive fresh domain parameters
//     3.2.3  Key Agreement        ephemeral keys over those parameters
//     3.2.4  Mutual Authentication  each side MACs the other's public key
//
//  spec-cite BSI TR-03110 part 3 B.11 — the dynamic authentication data object
//  tags each step carries: 0x80 encrypted nonce, 0x81/0x82 mapping data,
//  0x83/0x84 ephemeral public keys, 0x85/0x86 authentication tokens.
//
//  REIMPLEMENTED FROM THE SPECIFICATION, 2026-09-07. The step decomposition now
//  follows §3.2's own numbering and each step names its clause. Two things
//  changed beyond the prose; both are at the code that makes them.
//
//  THE EPHEMERAL KEYS ARE NOW INJECTABLE, FOR TESTS ONLY. `doPACE` drew two
//  random private keys, which meant the published worked example could not be
//  driven through it and the ORDER of the exchange was pinned by nothing. It is
//  now, by a scripted chip in SpecReimplementationTests that replays the
//  document's own ceremony. The seam is internal, defaults to the CSPRNG, and
//  logs loudly when used — see PACEPrivateKeySource.swift for the full
//  argument, and for why the password key is deliberately NOT part of it.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE, conservatively: this file's history contains derived
//  code, and reimplementing it does not retroactively clear the record.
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
    ///
    /// KEY MATERIAL, NOT A `SecureMessaging`. The object is built by whoever owns
    /// the channel and is never shared; see `SecureMessagingWrapper.install` for
    /// the race that shape closes.
    func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                ksenc: [UInt8],
                                ksmac: [UInt8],
                                ssc: [UInt8])
}

/// Runs the PACE ceremony and, on success, establishes secure messaging.
public final class PACEHandler {
    private let channel: PACEChannel
    public let paceInfo: PACEInfo

    // The parameters read out of EF.CardAccess at the start of the ceremony.
    // `private(set)` rather than `private`: the Generic Mapping extension lives
    // in PACEMapping.swift and reads them, and only `doPACE` writes them.
    /// K_pi, the password key, for the length of ONE ceremony and no longer.
    ///
    /// `private(set)` rather than `private` so that its lifetime is observable
    /// to a test in this module. Nothing outside the module can read it, and
    /// nothing inside it writes it but `doPACE`.
    private(set) var paceKey: [UInt8] = []
    private(set) var paceKeyReference: UInt8 = 0
    private(set) var paceOID: String = ""
    private(set) var parameterSpec: Int32 = -1
    private(set) var domainId: UInt8 = 0
    private(set) var mappingType: PACEMappingType = .gm
    private(set) var agreementAlg: String = ""
    private(set) var cipherAlg: String = ""
    private(set) var digestAlg: String = ""
    private(set) var keyLength: Int = -1

    /// Where the two ephemeral private keys come from.
    ///
    /// INTERNAL, AND THE DEFAULT IS THE ONLY VALUE PRODUCTION EVER SEES. See
    /// PACEPrivateKeySource.swift: this exists so that the published worked
    /// example can be replayed through the real ceremony, which is the one part
    /// of PACE no known-answer vector could reach.
    var privateKeySource: PACEPrivateKeySource = .random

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
    /// spec-cite BSI TR-03110 part 3 3.2 — the four steps, in order, after
    /// MSE:Set AT.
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
        // spec-cite BSI TR-03110 part 3 A.1.1 — every parameter of the ceremony
        // is implied by the protocol object identifier the chip advertises in
        // EF.CardAccess. None of it is card configuration and none is chosen
        // here; it is read.
        paceOID = paceInfo.getObjectIdentifier()
        parameterSpec = try paceInfo.getParameterSpec()
        domainId = try paceInfo.getDomainId()
        mappingType = try paceInfo.getMappingType()           // GM, IM or CAM
        agreementAlg = try paceInfo.getKeyAgreementAlgorithm() // DH or ECDH
        cipherAlg = try paceInfo.getCipherAlgorithm()          // DESede or AES
        digestAlg = try paceInfo.getDigestAlgorithm()          // SHA-1 or SHA-256
        keyLength = try paceInfo.getKeyLength()                // 128, 192 or 256
        paceKeyReference = keyReference

        // NEITHER INTEGRATED NOR CHIP AUTHENTICATION MAPPING IS IMPLEMENTED, AND
        // BOTH ARE REFUSED BEFORE A SINGLE COMMAND IS SENT.
        //
        // spec-cite BSI TR-03110 part 3 3.4.2 — Integrated Mapping is a distinct
        // mapping and has never been implemented here. It used to be detected in
        // step 2, which is one MSE:Set AT and one GENERAL AUTHENTICATE too late;
        // the Android twin has always refused it here, and this is the mirror.
        //
        // spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.4 — Chip Authentication
        // Mapping performs Generic Mapping in step 2 and differs in step 4,
        // where the chip returns encrypted chip-authentication data in DO'8A'
        // ALONGSIDE its authentication token. That object is what CAM exists
        // for: it is the evidence that the chip holds a genuine static key pair,
        // and verifying it is the whole of the difference between CAM and GM.
        //
        // This library does not verify it — `doStep4KeyAgreement` reads DO'86'
        // and ignores DO'8A' entirely. So a CAM card was silently run through
        // the GENERIC MAPPING ceremony, secure messaging was installed, and PACE
        // reported SUCCESS, while the one property the card advertised CAM in
        // order to prove had not been checked at all. A protocol that is not
        // implemented must FAIL, not quietly become the weaker one next to it.
        guard mappingType == .gm else {
            throw CardError.unsupportedMappingType(mappingType.description)
        }

        // spec-cite BSI TR-03110 part 3 A.2.3 — K_pi, the password key.
        paceKey = try createPaceKey(fromKey: password)
        // WIPED ON EVERY EXIT, INCLUDING THE FAILING ONES. K_pi is needed by
        // step 1 and by nothing after it, and it used to live on this object for
        // as long as the object did — through the whole of the rest of the
        // ceremony, through the operation the ceremony was for, and past every
        // error path. The `defer` is what makes its lifetime the ceremony's
        // rather than the handler's.
        //
        // WHAT IT DOES NOT DO IS WRITTEN AT `wipe`: a Swift array is
        // copy-on-write and no copy the runtime made can be reached from here.
        // This shortens the window; it does not close it.
        defer { wipe(&paceKey) }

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
        // THE EARLIEST POINT K_pi CAN GO. It is needed by step 1 and by nothing
        // after it; the `defer` above is the catch-all for the paths that never
        // reach here. Mirrors the twin's explicit wipe at the same line.
        wipe(&paceKey)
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

    // MARK: - Step 1, encrypted nonce

    /// spec-cite BSI TR-03110 part 3 3.2.1 — the chip chooses a random nonce s,
    /// enciphers it under K_pi with a zero initialisation vector, and sends the
    /// result in DO'80'. The terminal recovers s by deciphering.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the block cipher and mode are
    /// the ones the protocol object identifier named: Triple-DES or AES, CBC.
    func doStep1() async throws -> [UInt8] {
        Logger.pace.debug("=== PACE step 1 — encrypted nonce ===")
        let response = try await channel.generalAuthenticate(data: [], expectedLength: 256, isLast: false)
        let encryptedNonce = try unwrapDO(tag: 0x80, wrappedData: response.data)

        let decryptedNonce: [UInt8]
        switch cipherAlg.uppercased() {
        case "DESEDE", "3DES":
            decryptedNonce = tripleDESDecrypt(key: paceKey,
                                              message: encryptedNonce,
                                              iv: [UInt8](repeating: 0, count: 8))
        case let name where name.hasPrefix("AES"):
            decryptedNonce = aesDecrypt(key: paceKey,
                                        message: encryptedNonce,
                                        iv: [UInt8](repeating: 0, count: 16))
        default:
            throw CardError.unsupportedCipherAlgorithm(cipherAlg)
        }
        // The cipher signals failure with an empty result. A zero-length nonce
        // would map to the group's own generator and the ceremony would carry
        // on to fail two round trips later, on the token, with no diagnostic.
        guard !decryptedNonce.isEmpty else {
            throw CardError.paceFailed(step: .encryptedNonce, reason: "unable to decipher the nonce")
        }
        return decryptedNonce
    }

    // MARK: - Step 2, map nonce

    /// spec-cite BSI TR-03110 part 3 3.2.2 — the nonce is mapped onto fresh
    /// domain parameters. Which mapping is used was fixed by the object
    /// identifier, not negotiated here.
    func doStep2(cardNonce: [UInt8]) async throws -> OpaquePointer {
        Logger.pace.debug("=== PACE step 2 — map nonce ===")
        // `doPACE` has already refused everything but Generic Mapping, before
        // any command was sent. This switch is the same rule stated where the
        // work happens, so an interpreter driven straight into step 2 — which
        // the test seam can do — meets it too. Two owners, neither redundant.
        switch mappingType {
        case .gm:
            return try await doPACEStep2GM(cardNonce: cardNonce)
        case .cam, .im:
            throw CardError.unsupportedMappingType(mappingType.description)
        }
    }

    /// Generic Mapping: exchange anonymous Diffie-Hellman public keys, then map.
    ///
    /// spec-cite BSI TR-03110 part 3 3.2.2 and B.11 — the terminal sends its
    /// mapping public key in DO'81' and the chip answers with DO'82'.
    func doPACEStep2GM(cardNonce: [UInt8]) async throws -> OpaquePointer {
        // THE MAPPING KEY IS OURS FOR THE WHOLE FUNCTION, SO ITS CLEANUP GOES
        // ONE LINE AFTER IT IS MADE. Two exits the CARD controls — a chip that
        // does not answer step 2, or answers without DO'82' — used to leak it.
        let mappingKey = try makeMappingKey()
        defer { EVP_PKEY_free(mappingKey) }

        guard let pcdMappingEncodedPublicKey = OpenSSLUtils.getPublicKeyData(from: mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the mapping public key")
        }
        // spec-cite BSI TR-03110 part 3 B.11 — the mapping data object tags,
        // terminal then chip, from the standard's dynamic authentication table.
        let step2Data = wrapDO(b: 0x81, arr: pcdMappingEncodedPublicKey)
        let response = try await channel.generalAuthenticate(data: step2Data, expectedLength: 256, isLast: false)
        let piccMappingEncodedPublicKey = try unwrapDO(tag: 0x82, wrappedData: response.data)

        guard let bnNonce = BN_bin2bn(cardNonce, Int32(cardNonce.count), nil) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to convert the card nonce to a bignum")
        }
        defer { BN_free(bnNonce) }

        // The ephemeral params are the CALLER'S and are freed by the caller of
        // doPACE. The mapping key and the nonce die with this scope, on every
        // path.
        if agreementAlg == "DH" {
            return try doDHMappingAgreement(mappingKey: mappingKey,
                                            cardPublicKeyData: piccMappingEncodedPublicKey,
                                            nonce: bnNonce)
        }
        guard agreementAlg == "ECDH" else {
            throw CardError.unsupportedKeyAgreementAlgorithm(agreementAlg)
        }
        return try doECDHMappingAgreement(mappingKey: mappingKey,
                                          cardPublicKeyData: piccMappingEncodedPublicKey,
                                          nonce: bnNonce)
    }

    /// The terminal's mapping key pair.
    ///
    /// spec-cite BSI TR-03110 part 3 3.2.2 — a fresh ephemeral key pair over the
    /// domain parameters the object identifier named. `PACEInfo.createMappingKey`
    /// draws it from the CSPRNG; a test seam may supply the private scalar
    /// instead, and only for an elliptic curve, which is the only case a
    /// published transcript exists for.
    private func makeMappingKey() throws(CardError) -> OpaquePointer {
        let generated = try paceInfo.createMappingKey()
        guard let fixed = privateKeySource.fixedScalar(for: .mapping) else {
            return generated
        }
        defer { EVP_PKEY_free(generated) }
        guard let group = Self.namedGroup(of: generated) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "a fixed mapping key is supported for elliptic curves only")
        }
        defer { EC_GROUP_free(group) }
        guard let replaced = Self.keyPair(over: group, privateScalar: fixed) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to build the fixed mapping key")
        }
        return replaced
    }

    // MARK: - Step 3, key agreement

    /// spec-cite BSI TR-03110 part 3 3.2.3 and B.11 — the terminal sends its
    /// ephemeral public key in DO'83' and the chip answers with DO'84'. Both
    /// keys are over the MAPPED domain parameters from step 2.
    func doStep3KeyExchange(ephemeralParams: OpaquePointer) async throws -> (OpaquePointer, OpaquePointer) {
        Logger.pace.debug("=== PACE step 3 — key agreement ===")
        let ephemeralKeyPair = try generateEphemeralKeyPair(over: ephemeralParams)

        guard let publicKey = OpenSSLUtils.getPublicKeyData(from: ephemeralKeyPair) else {
            EVP_PKEY_free(ephemeralKeyPair)
            throw CardError.paceFailed(step: .keyExchange, reason: "unable to read the ephemeral public key")
        }

        let step3Data = wrapDO(b: 0x83, arr: publicKey)
        let cardEncodedPublicKey: [UInt8]
        do {
            let response = try await channel.generalAuthenticate(data: step3Data,
                                                                 expectedLength: 256,
                                                                 isLast: false)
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

    /// The terminal's ephemeral key pair, over the MAPPED domain parameters.
    ///
    /// spec-cite BSI TR-03110 part 3 3.2.3 — the key pair is generated over the
    /// parameters step 2 produced, whose generator is G' and not the curve's
    /// standard one. A key over the standard generator is on the right curve, of
    /// the right length, and fails on every card with no diagnostic.
    ///
    /// RETAINED DEPRECATION, and the measurement that justifies it.
    /// `EVP_PKEY_keygen` over `ephemeralParams` was tried and MEASURED WRONG: it
    /// re-materialises the group from its curve NAME and silently restores the
    /// standard generator, discarding the mapped one this whole step exists to
    /// use. `EVP_PKEY_fromdata` with explicit curve parameters is rejected for
    /// the reason given in doECDHMappingAgreement — it builds only GFp groups
    /// and drops the named-curve encoding TR-03110 makes the default for
    /// Brainpool. `EC_KEY_set_group` copies the EC_GROUP, custom generator and
    /// all, which is what is needed and what no EVP-level API offers.
    ///
    /// ECDH ONLY, AND THAT IS A DECLARED SCOPE BOUNDARY, not an unfinished
    /// branch: finite-field PACE is documented as out of scope in README.md and
    /// docs/POSITIONING.md. The ceremony genuinely gets this far — step 2 will
    /// happily map a Diffie-Hellman nonce — so the message names the actual
    /// reason rather than reporting a key generation fault that did not occur.
    ///
    /// - Returns: a key pair the caller owns and must free.
    func generateEphemeralKeyPair(over ephemeralParams: OpaquePointer) throws(CardError) -> OpaquePointer {
        guard agreementAlg != "DH" else {
            throw CardError.paceFailed(
                step: .keyExchange,
                reason: "PACE key exchange is implemented for elliptic curves only; " +
                        "this card offers finite-field Diffie-Hellman, which is out of scope"
            )
        }
        guard let mappedParams = EVP_PKEY_get0_EC_KEY(ephemeralParams),
              let mappedGroup = EC_KEY_get0_group(mappedParams) else {
            throw CardError.paceFailed(step: .keyExchange, reason: "the mapped parameters carry no group")
        }

        // The seam. Nil in production, which is the generate-at-random path
        // below, unchanged.
        if let fixed = privateKeySource.fixedScalar(for: .keyAgreement) {
            guard let fixedPair = Self.keyPair(over: mappedGroup, privateScalar: fixed) else {
                throw CardError.paceFailed(step: .keyExchange, reason: "unable to build the fixed ephemeral key")
            }
            return fixedPair
        }

        guard let ephEcKey = EC_KEY_new() else {
            throw CardError.paceFailed(step: .keyExchange, reason: "failed to create EC key")
        }
        defer { EC_KEY_free(ephEcKey) }
        guard EC_KEY_set_group(ephEcKey, mappedGroup) == 1,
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

    // MARK: - Step 4, mutual authentication

    /// spec-cite BSI TR-03110 part 3 3.2.4 and 3.4.3 — each party computes an
    /// authentication token over the OTHER party's ephemeral public key under
    /// the derived session checksum key. The terminal sends T_PCD in DO'85' and
    /// the chip answers with T_PICC in DO'86'.
    ///
    /// spec-cite BSI TR-03110 part 3 A.2.3 — the session keys are the key
    /// derivation function at counters 1 and 2 over the shared secret.
    func doStep4KeyAgreement(pcdKeyPair: OpaquePointer,
                             cardPublicKey: OpaquePointer) async throws -> ([UInt8], [UInt8]) {
        Logger.pace.debug("=== PACE step 4 — mutual authentication ===")
        let sharedSecret = OpenSSLUtils.computeSharedSecret(privateKeyPair: pcdKeyPair, publicKey: cardPublicKey)
        guard !sharedSecret.isEmpty else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "unable to compute the shared secret")
        }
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
        // §3.2.4 puts T_PICC in DO'86', and for Chip Authentication Mapping the
        // chip's data follows it in DO'8A'. The transplanted code only WARNED on
        // a different tag and then compared whatever it found against the
        // expected token: a comparison whose subject is unknown is not a check
        // that passed, it is a check that has not been defined.
        guard first.tag == 0x86 else {
            throw CardError.paceFailed(step: .keyAgreement,
                                       reason: "the card's authentication token is not in DO'86'")
        }

        let expectedPICCToken = try generateAuthenticationToken(publicKey: pcdKeyPair, macKey: macKey)
        // Constant time. An eight-octet MAC computed over card-supplied data and
        // compared against a value chosen by whoever controls the link; an
        // early-exit comparison leaks the expected token one octet at a time and
        // reduces forging the chip's half of the mutual authentication from
        // 2^64 to about 8 x 256 attempts.
        guard constantTimeEquals([UInt8](first.value), expectedPICCToken) else {
            Logger.pace.error("Card authentication token mismatch")
            throw CardError.paceFailed(step: .keyAgreement, reason: "card authentication token mismatch")
        }

        // CHIP AUTHENTICATION MAPPING WOULD READ THE ENCRYPTED CHIP
        // AUTHENTICATION DATA FROM tlvResponse[1] (DO'8A') HERE, AND DOES NOT.
        // THAT IS WHY CAM IS NOW REFUSED IN `doPACE` RATHER THAN ARRIVING HERE:
        // this line used to be reached by a CAM card, which then completed the
        // Generic Mapping ceremony and was reported as a successful PACE run
        // with the one property CAM exists to establish unchecked.
        return (encKey, macKey)
    }

    /// Establishes secure messaging with the derived keys and a zeroed counter.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.7 — the send sequence counter starts
    /// at zero, at the width the cipher requires: eight octets for Triple-DES
    /// and sixteen for AES. The width belongs to the cipher, not to this call.
    func paceCompleted(ksEnc: [UInt8], ksMac: [UInt8]) throws(CardError) {
        let algorithm: SecureMessagingAlgorithm
        switch cipherAlg.uppercased() {
        case let name where name.hasPrefix("DESEDE") || name == "3DES":
            Logger.pace.info("Restarting secure messaging with 3DES")
            algorithm = .des
        case let name where name.hasPrefix("AES"):
            Logger.pace.info("Restarting secure messaging with AES")
            algorithm = .aes
        default:
            throw CardError.unsupportedCipherAlgorithm(cipherAlg)
        }
        channel.installSecureMessaging(algorithm: algorithm,
                                       ksenc: ksEnc,
                                       ksmac: ksMac,
                                       ssc: SecureMessaging.zeroedCounter(for: algorithm))
    }

    // MARK: - Challenge hashing

    /// Hashes a challenge with the digest THE CALLER CHOSE, ready to be signed.
    ///
    /// ## THE DIGEST USED TO COME FROM THE CARD, AND IT WAS SHA-1
    ///
    /// This method used to call
    /// `inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation`, which is an
    /// ICAO 9303-11 §9.7.1 derivation rule and selects SHA-1 for Triple-DES and
    /// for the shortest AES. SHA-1 is entirely correct THERE. It was then used
    /// to choose the digest a qualified signing certificate's private half
    /// signs, where a collision is a second document with the same signature —
    /// a different job with different requirements — and the commonest card
    /// configuration in the field therefore signed a SHA-1 digest. The protocol
    /// object identifier that drove the choice is read out of EF.CardAccess, so
    /// the CARD was choosing the digest its own signature would be checked
    /// against.
    ///
    /// The two are decoupled. Key derivation still follows §9.7.1, unchanged and
    /// correctly; the signing digest is a `SigningDigest`, which has no SHA-1
    /// case, so the floor is the type rather than a check.
    ///
    /// - Parameter digest: what the signature will be over. `SigningDigest` for
    ///   the argument.
    /// - Returns: the digest of the challenge's UTF-8 octets, exactly as passed.
    ///   Nothing is prepended and no DigestInfo is constructed here.
    public func hashChallenge(_ challenge: String, digest: SigningDigest) throws(CardError) -> [UInt8] {
        guard let data = challenge.data(using: .utf8) else {
            throw CardError.malformedResponse(reason: "challenge is not valid UTF-8")
        }
        return try SecureMessagingSessionKeyGenerator().getHash(algo: digest.specName,
                                                                dataElements: [data])
    }

    // MARK: - Building a key pair from a given private scalar

    /// The named curve a key sits on, as an owned `EC_GROUP`.
    private static func namedGroup(of key: OpaquePointer) -> OpaquePointer? {
        guard let name = OpenSSLUtils.groupName(of: key) else { return nil }
        let nid = OBJ_txt2nid(name)
        guard nid != NID_undef else { return nil }
        return EC_GROUP_new_by_curve_name(nid)
    }

    /// An elliptic-curve key pair over `group` with a GIVEN private scalar.
    ///
    /// spec-cite BSI TR-03110 part 3 3.2.3 — the ephemeral public key is the
    /// private scalar times the generator OF THE DOMAIN PARAMETERS IN FORCE. For
    /// the key agreement step those are the mapped parameters, so this
    /// multiplies by the group's own stored generator — passing nil as the point
    /// to `EC_POINT_mul` — and never by the curve's standard one.
    ///
    /// Used only for a key the test seam supplied. The random path does not come
    /// through here; `EC_KEY_generate_key` draws its own scalar and derives its
    /// own point.
    private static func keyPair(over group: OpaquePointer, privateScalar: [UInt8]) -> OpaquePointer? {
        guard let scalar = BN_bin2bn(privateScalar, Int32(privateScalar.count), nil) else { return nil }
        defer { BN_clear_free(scalar) }
        guard let point = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(point) }
        guard EC_POINT_mul(group, point, scalar, nil, nil, nil) == 1 else { return nil }

        guard let ecKey = EC_KEY_new() else { return nil }
        defer { EC_KEY_free(ecKey) }
        guard EC_KEY_set_group(ecKey, group) == 1,
              EC_KEY_set_private_key(ecKey, scalar) == 1,
              EC_KEY_set_public_key(ecKey, point) == 1 else { return nil }

        guard let keyPair = EVP_PKEY_new() else { return nil }
        guard EVP_PKEY_set1_EC_KEY(keyPair, ecKey) == 1 else {
            EVP_PKEY_free(keyPair)
            return nil
        }
        return keyPair
    }
}
