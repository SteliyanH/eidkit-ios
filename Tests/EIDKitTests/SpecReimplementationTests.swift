//
//  SpecReimplementationTests.swift
//  EIDKitTests
//
//  PHASE TWO. Clause-level assertions on the reimplemented cryptographic core.
//
//  The 94-vector corpus in Fixtures/spec-known-answer-vectors.json is the
//  authority for the VALUES. It cannot, on its own, tell a correct
//  implementation from one that happens to agree on the inputs somebody
//  tabulated. This file adds the structural properties the clause text asserts
//  and the corpus does not reach:
//
//    * a precondition the standard states and the transplanted code ignored,
//    * an algebraic identity that must hold for a correctly decomposed
//      primitive and fails for a plausible wrong one,
//    * a seam's default behaviour, so that a test seam cannot become a
//      production behaviour change without a test noticing.
//
//  NOT ONE PRE-EXISTING TEST WAS MODIFIED to make the reimplementation pass.
//  Everything here is new, and everything here failed against at least one
//  plausible wrong implementation before it was committed.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
import CommonCrypto
import OpenSSL
@testable import EIDKit

@Suite("The reimplemented core, against the clauses it cites")
struct SpecReimplementationTests {

    // MARK: - ISO/IEC 9797-1 MAC algorithm 3

    /// ISO/IEC 9797-1 clause 6.1: the data the MAC is computed over is a whole
    /// number of blocks, because padding method 2 has already been applied.
    ///
    /// THE TRANSPLANTED IMPLEMENTATION DID NOT CHECK THIS. It computed
    /// `msg.count / 8` and iterated that many blocks, so a message of nine
    /// octets was silently checksummed as its first eight and the remaining
    /// octet never entered the computation. A checksum that ignores part of its
    /// input is not a checksum: it certifies a message the caller did not send.
    ///
    /// Nothing in this library reached it — secure messaging and the PACE token
    /// both pad first — so no byte on any wire changes. It is refused now
    /// because the next caller will not be so careful.
    @Test
    func theRetailMACRefusesDataThatIsNotAWholeNumberOfBlocks() {
        let key = [UInt8](repeating: 0x40, count: 16)
        let eight = [UInt8](repeating: 0xA5, count: 8)

        #expect(!desMAC(key: key, msg: eight).isEmpty, "a whole block must still be accepted")
        for length in [1, 7, 9, 15, 17, 23] {
            let ragged = [UInt8](repeating: 0xA5, count: length)
            #expect(desMAC(key: key, msg: ragged).isEmpty,
                    "ISO/IEC 9797-1 6.1 — \(length) octets is not a whole number of blocks")
        }
        // The empty message is not a whole number of blocks either: clause 6.1
        // splits D into q >= 1 blocks. The old code returned e_K(d_K'(0^64)) for
        // it, a fixed value independent of the message, which is the worst
        // possible answer to give a caller who thinks it is a MAC.
        #expect(desMAC(key: key, msg: []).isEmpty, "ISO/IEC 9797-1 6.1 — q is at least one")
    }

    /// The defect above, stated as the observable it produced.
    ///
    /// A nine-octet message and its own first eight octets must not share a
    /// checksum. Under the transplanted implementation they did.
    @Test
    func theRetailMACOfALongerMessageIsNotTheChecksumOfItsPrefix() {
        let key = [UInt8](repeating: 0x40, count: 16)
        let prefix = [UInt8](repeating: 0xA5, count: 8)
        let ragged = prefix + [0x5A]
        let prefixMAC = desMAC(key: key, msg: prefix)

        #expect(!prefixMAC.isEmpty)
        #expect(desMAC(key: key, msg: ragged) != prefixMAC,
                "a ragged message was checksummed as its prefix")
    }

    /// ISO/IEC 9797-1 clauses 6.2 and 6.4, as an algebraic identity.
    ///
    /// For a SINGLE block the iteration reduces to H_1 = e_K(D XOR 0^n) =
    /// e_K(D), and output transformation 3 then gives e_K(d_K'(e_K(D))) — which
    /// is exactly the encrypt-decrypt-encrypt of two-key Triple-DES on that
    /// block. So the retail MAC of one block must equal a Triple-DES
    /// encipherment of it under the same key, computed by a completely
    /// different code path (CommonCrypto's 3DES, over the 24-octet key form).
    ///
    /// This is worth having because it fails for the most plausible wrong
    /// decomposition. An implementation that ran the whole message through
    /// 3DES-CBC and took the last block — which is what "retail MAC" is often
    /// mistaken for — passes at one block and fails at two. Both are asserted.
    @Test
    func theRetailMACIsTripleDESOnOneBlockAndIsNotTripleDESCBCOnTwo() {
        let key = [UInt8](repeating: 0x40, count: 8) + [UInt8](repeating: 0x7C, count: 8)
        let zeroIV = [UInt8](repeating: 0, count: 8)
        let one = [UInt8](repeating: 0xA5, count: 8)
        let two = one + [UInt8](repeating: 0x5A, count: 8)

        // One block: the identity must hold exactly.
        let tripleOne = tripleDESEncrypt(key: key, message: one, iv: zeroIV)
        #expect(desMAC(key: key, msg: one) == tripleOne,
                "ISO/IEC 9797-1 6.4 — one block of algorithm 3 is an EDE encipherment")

        // Two blocks: it must NOT hold. Algorithm 3 chains under the LEFT key
        // half alone and applies K' only in the output transformation, so the
        // intermediate block is single-DES and the answers must part company.
        let tripleTwo = tripleDESEncrypt(key: key, message: two, iv: zeroIV)
        let lastCipherBlock = [UInt8](tripleTwo.suffix(8))
        #expect(desMAC(key: key, msg: two) != lastCipherBlock,
                "the retail MAC collapsed into a Triple-DES CBC-MAC")
        #expect(desMAC(key: key, msg: two).count == 8)
    }

    // MARK: - The key split

    /// ISO/IEC 9797-1 clause 7.3 keys algorithm 3 with K ‖ K'.
    ///
    /// The 24-octet key the ICAO derivation produces is K ‖ K' ‖ K, and the
    /// third block is redundant by construction. Feeding either form must give
    /// the same checksum — if it did not, the derivation's output length would
    /// silently change every checksum in a session.
    @Test
    func theRetailMACReadsExactlyTwoKeyBlocksOfEither() {
        let twoKey = [UInt8](repeating: 0x40, count: 8) + [UInt8](repeating: 0x7C, count: 8)
        let threeKey = twoKey + [UInt8](twoKey.prefix(8))
        let message = [UInt8](repeating: 0xA5, count: 24)

        #expect(desMAC(key: twoKey, msg: message) == desMAC(key: threeKey, msg: message),
                "ISO/IEC 9797-1 7.3 — the third key block is not part of the algorithm")
        // A key that cannot be split is refused rather than indexed past.
        #expect(desMAC(key: [UInt8](repeating: 0x40, count: 15), msg: message).isEmpty)
    }

    // MARK: - The block ciphers and their modes

    /// spec-cite NIST SP 800-67 2 and ICAO Doc 9303 part 11 9.8.6.1 — keying
    /// option 2 sets K3 = K1, so the sixteen octets ICAO derives and their
    /// explicit twenty-four-octet expansion are the same key bundle and must
    /// produce the same ciphertext.
    @Test
    func theTwoKeyAndThreeKeyTripleDESFormsAreTheSameKey() {
        let twoKey = [UInt8](repeating: 0x40, count: 8) + [UInt8](repeating: 0x7C, count: 8)
        let threeKey = twoKey + [UInt8](twoKey.prefix(8))
        let iv = [UInt8](repeating: 0, count: 8)
        let message = [UInt8](repeating: 0xA5, count: 16)

        let fromTwo = tripleDESEncrypt(key: twoKey, message: message, iv: iv)
        #expect(!fromTwo.isEmpty)
        #expect(fromTwo == tripleDESEncrypt(key: threeKey, message: message, iv: iv))
        #expect(tripleDESDecrypt(key: threeKey, message: fromTwo, iv: iv) == message)
    }

    /// A key that is neither keying form is refused rather than read past.
    ///
    /// THE TRANSPLANTED CODE EXTENDED ONLY THE 16-OCTET CASE and then passed
    /// CCCrypt a hardcoded length of twenty-four whatever the buffer actually
    /// held, so an eight-octet key was a sixteen-octet out-of-bounds read over
    /// key material. This is the memory-safety half of the fix; the value
    /// returned is empty, which every caller treats as a failure.
    @Test
    func tripleDESRefusesAKeyItCannotFormABundleFrom() {
        let iv = [UInt8](repeating: 0, count: 8)
        let message = [UInt8](repeating: 0xA5, count: 8)
        for length in [0, 1, 8, 15, 17, 23, 25, 32] {
            let key = [UInt8](repeating: 0x40, count: length)
            #expect(tripleDESEncrypt(key: key, message: message, iv: iv).isEmpty,
                    "a \(length)-octet Triple-DES key was accepted")
            #expect(tripleDESDecrypt(key: key, message: message, iv: iv).isEmpty,
                    "a \(length)-octet Triple-DES key was accepted")
        }
    }

    /// spec-cite NIST SP 800-38A 6.2 — in CBC the initialisation vector is part
    /// of the computation, in both directions.
    ///
    /// THE TRANSPLANTED `desDecrypt` ACCEPTED AN INITIALISATION VECTOR AND
    /// PASSED CCCRYPT A NULL POINTER, so every CBC decryption silently ran
    /// under a zero IV. Its only caller uses ECB, where an IV is not used at
    /// all, so nothing observable depended on it — but the parameter was a trap
    /// set inside a decryption for whoever called it next. This test fails
    /// against that implementation at the round trip.
    @Test
    func singleDESInCBCHonoursItsInitialisationVector() {
        let key = [UInt8](repeating: 0x40, count: 8)
        let iv = [UInt8](repeating: 0x5A, count: 8)
        let zeroIV = [UInt8](repeating: 0, count: 8)
        let message = [UInt8](repeating: 0xA5, count: 16)

        let cipher = desEncrypt(key: key, message: message, iv: iv)
        #expect(!cipher.isEmpty)
        #expect(desDecrypt(key: key, message: cipher, iv: iv) == message,
                "the CBC round trip did not honour the initialisation vector")
        // And the IV genuinely matters: a different one must not decrypt it.
        #expect(desDecrypt(key: key, message: cipher, iv: zeroIV) != message)
        #expect(desEncrypt(key: key, message: message, iv: zeroIV) != cipher)
    }

    /// spec-cite FIPS PUB 197 5 — AES admits 128-, 192- and 256-bit keys and no
    /// others. A length the standard does not define has no answer, and one
    /// invented for it would be indistinguishable from a correct one.
    @Test
    func aesRefusesAKeyLengthTheStandardDoesNotDefine() {
        let iv = [UInt8](repeating: 0, count: 16)
        let message = [UInt8](repeating: 0xA5, count: 16)
        for length in [0, 8, 15, 17, 20, 23, 25, 31, 33, 64] {
            let key = [UInt8](repeating: 0x40, count: length)
            #expect(aesEncrypt(key: key, message: message, iv: iv).isEmpty, "\(length) octets")
            #expect(aesDecrypt(key: key, message: message, iv: iv).isEmpty, "\(length) octets")
            #expect(aesECBEncrypt(key: key, message: message).isEmpty, "\(length) octets")
        }
        for length in [16, 24, 32] {
            let key = [UInt8](repeating: 0x40, count: length)
            #expect(!aesEncrypt(key: key, message: message, iv: iv).isEmpty, "\(length) octets")
        }
    }

    /// spec-cite NIST SP 800-38A 6.1 and 6.2 — with no padding mode in effect,
    /// ECB and CBC take a whole number of blocks. The secure messaging layer
    /// applies ISO/IEC 7816-4 padding method 2 before the cipher is reached, so
    /// a partial block here means a caller skipped a step, not that a padding
    /// scheme should be invented at this level.
    @Test
    func theBlockModesRefuseAPartialFinalBlock() {
        let aesKey = [UInt8](repeating: 0x40, count: 16)
        let aesIV = [UInt8](repeating: 0, count: 16)
        for length in [1, 15, 17, 31] {
            let ragged = [UInt8](repeating: 0xA5, count: length)
            #expect(aesEncrypt(key: aesKey, message: ragged, iv: aesIV).isEmpty, "\(length) octets")
            #expect(aesECBEncrypt(key: aesKey, message: ragged).isEmpty, "\(length) octets")
        }
        let desKey = [UInt8](repeating: 0x40, count: 16)
        let desIV = [UInt8](repeating: 0, count: 8)
        for length in [1, 7, 9, 15] {
            let ragged = [UInt8](repeating: 0xA5, count: length)
            #expect(tripleDESEncrypt(key: desKey, message: ragged, iv: desIV).isEmpty, "\(length) octets")
        }
    }

    // MARK: - The key derivation function

    /// spec-cite ICAO Doc 9303 part 11 9.7.1 and BSI TR-03110 part 3 A.2.3 —
    /// KDF(K, [r], c) = H(K ‖ [r] ‖ c), where c is a 32-bit unsigned integer in
    /// BIG-ENDIAN order.
    ///
    /// The corpus pins the answers at counters 1, 2 and 3, where three of the
    /// four counter octets are zero. That means it cannot tell a four-octet
    /// big-endian counter from a one-octet counter with three zeros in front of
    /// it, nor from several other encodings that agree on the first three
    /// counters and on nothing else. This recomputes the derivation from the
    /// clause, over a random seed the corpus never saw, with the concatenation
    /// spelled out in the test.
    @Test
    func theDerivationIsTheDigestOfTheSeedAndAFourOctetBigEndianCounter() throws {
        let generator = SecureMessagingSessionKeyGenerator()
        let seed = (0..<32).map { UInt8($0 &* 7 &+ 11) }

        for (mode, counter) in [(SecureMessagingSessionKeyGenerator.Mode.encryption, UInt8(1)),
                                (.mac, UInt8(2)),
                                (.pace, UInt8(3))] {
            let expectedSHA1 = calcSHA1Hash(seed + [0x00, 0x00, 0x00, counter])
            let aes128 = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                                 keyLength: 128, mode: mode)
            #expect(aes128 == [UInt8](expectedSHA1.prefix(16)),
                    "AES-128 takes sixteen octets of SHA-1 over K ‖ c")

            let expectedSHA256 = calcSHA256Hash(seed + [0x00, 0x00, 0x00, counter])
            let aes256 = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                                 keyLength: 256, mode: mode)
            #expect(aes256 == [UInt8](expectedSHA256.prefix(32)),
                    "AES-256 takes thirty-two octets of SHA-256 over K ‖ c")
            let aes192 = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                                 keyLength: 192, mode: mode)
            #expect(aes192 == [UInt8](expectedSHA256.prefix(24)),
                    "AES-192 takes twenty-four octets of the SAME SHA-256, not a shorter digest")
        }
    }

    /// The optional nonce r sits BETWEEN K and c, not after c.
    ///
    /// spec-cite BSI TR-03110 part 3 A.2.3 — the hash input is K ‖ [r] ‖ c.
    /// No derivation this library performs supplies r, so the corpus says
    /// nothing about where it goes; a rewrite that appended it after the counter
    /// would pass every vector and be wrong for the first caller that used it.
    @Test
    func theOptionalNonceIsHashedBetweenTheSeedAndTheCounter() throws {
        let generator = SecureMessagingSessionKeyGenerator()
        let seed = [UInt8](repeating: 0x3C, count: 16)
        let nonce = [UInt8](repeating: 0xE1, count: 8)

        let produced = try generator.deriveKey(keySeed: seed, cipherAlgName: "AES",
                                               keyLength: 128, nonce: nonce, mode: .encryption)
        let expected = calcSHA1Hash(seed + nonce + [0x00, 0x00, 0x00, 0x01])
        #expect(produced == [UInt8](expected.prefix(16)))

        let counterFirst = calcSHA1Hash(seed + [0x00, 0x00, 0x00, 0x01] + nonce)
        #expect(produced != [UInt8](counterFirst.prefix(16)), "r was hashed after c")
    }

    /// The cipher name is resolved ONCE, and the spellings a card can present
    /// resolve to the same key rather than to four slightly different rules.
    ///
    /// The transplanted version compared against the Java mnemonic "DESede" in
    /// four places, case-sensitively for Triple-DES and case-insensitively for
    /// AES. Cipher selection is the input to a key derivation; a rule that
    /// admits one spelling and rejects another decides whether a session gets a
    /// key or an error.
    @Test
    func theCipherSpellingsACardCanPresentResolveToTheSameKey() throws {
        let generator = SecureMessagingSessionKeyGenerator()
        let seed = [UInt8](repeating: 0x5A, count: 20)

        let tripleDES = try ["DESede", "3DES", "desede", "DESEDE"].map {
            try generator.deriveKey(keySeed: seed, cipherAlgName: $0, keyLength: 128, mode: .encryption)
        }
        #expect(Set(tripleDES.map(bytesToHex)).count == 1, "the Triple-DES spellings disagreed")
        #expect(tripleDES[0].count == 24)

        let aes = try ["AES", "aes", "AES-128"].map {
            try generator.deriveKey(keySeed: seed, cipherAlgName: $0, keyLength: 128, mode: .encryption)
        }
        #expect(Set(aes.map(bytesToHex)).count == 1, "the AES spellings disagreed")
        #expect(aes[0].count == 16)
    }

    /// A cipher name that carries a key length must not contradict the key
    /// length argument. Silently preferring one of them is how a session ends up
    /// with a key of a size neither the card nor the caller asked for.
    @Test
    func aCipherNameAndAKeyLengthThatDisagreeAreRefused() {
        let generator = SecureMessagingSessionKeyGenerator()
        let seed = [UInt8](repeating: 0x5A, count: 20)
        #expect(throws: CardError.self) {
            try generator.deriveKey(keySeed: seed, cipherAlgName: "AES-256",
                                    keyLength: 128, mode: .encryption)
        }
        #expect(throws: CardError.self) {
            try generator.deriveKey(keySeed: seed, cipherAlgName: "DESede",
                                    keyLength: 256, mode: .encryption)
        }
    }

    // MARK: - Secure messaging: the encoding rules the corpus does not reach

    private func makeSecureMessaging() -> SecureMessaging {
        SecureMessaging(algorithm: .aes,
                        ksenc: [UInt8](repeating: 0x11, count: 16),
                        ksmac: [UInt8](repeating: 0x22, count: 16),
                        ssc: SecureMessaging.zeroedCounter(for: .aes))
    }

    /// spec-cite ISO/IEC 7816-4 5.1 and ICAO Doc 9303 part 11 9.8.4 — DO'97'
    /// carries the Le field, which is two octets above 256.
    ///
    /// THE TRANSPLANTED CODE BUILT DO'97' FROM THE LAST OCTET of the expected
    /// length and special-cased only 256 and 65536, so a read of 1024 asked the
    /// card for `97 01 00` — that is, for 256 — and the checksum covered a
    /// description of a command that had not been sent. Reachable through the
    /// public `CardSession.overrideChunkSize`.
    @Test
    func theExpectedLengthIsEncodedAtItsFullWidth() throws {
        let secureMessaging = makeSecureMessaging()
        let protected = try secureMessaging.protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 1024)
        )
        let bytes = try #require(protected.rawEncoding)
        let do97 = Array(bytes.drop { $0 != 0x97 }.prefix(4))
        #expect(do97 == [0x97, 0x02, 0x04, 0x00],
                "DO'97' truncated 1024 to its low octet: \(bytesToHex(do97))")

        // The boundary cases keep their one-octet spellings, where 0x00 means
        // 256 and 0x0000 means 65536.
        for (le, expected) in [(255, [UInt8]([0x97, 0x01, 0xFF])),
                               (256, [0x97, 0x01, 0x00]),
                               (65536, [0x97, 0x02, 0x00, 0x00])] {
            let one = try makeSecureMessaging().protect(
                apdu: CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: le)
            )
            let raw = try #require(one.rawEncoding)
            #expect(Array(raw.drop { $0 != 0x97 }.prefix(expected.count)) == expected, "Le \(le)")
        }
    }

    /// spec-cite ISO/IEC 7816-4 5.1 — an APDU uses extended length fields when
    /// its DATA FIELD exceeds 255 octets, whatever it expects back.
    ///
    /// THE TRANSPLANTED CODE DECIDED THE LENGTH FORM FROM THE EXPECTED RESPONSE
    /// LENGTH ALONE and never looked at how long the data objects it had just
    /// built actually were. A protected command carrying more than about 247
    /// octets of data with no large Le therefore got a SHORT Lc field, into
    /// which the length helper wrote two octets — a malformed APDU, produced
    /// silently. Reachable through the public
    /// `CardSession.performSecurityOperation`.
    @Test
    func aLongProtectedDataFieldUsesExtendedLengthFields() throws {
        let secureMessaging = makeSecureMessaging()
        let body = [UInt8](repeating: 0xA5, count: 300)
        let protected = try secureMessaging.protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: body, le: nil)
        )
        let bytes = try #require(protected.rawEncoding)

        // Extended Lc: 0x00 then two octets, big-endian, and it must describe
        // the data objects that follow it exactly.
        #expect(bytes[4] == 0x00, "the extended Lc marker is missing")
        let declared = Int(bytes[5]) << 8 | Int(bytes[6])
        #expect(declared == bytes.count - 9, "Lc does not describe the data field")

        // And it must parse back as a well-formed case 4E command, which is the
        // property the transplanted encoding lost.
        let reparsed = try CommandAPDU(rawEncoding: bytes)
        #expect(reparsed.data?.count == declared)
        #expect(reparsed.le == 65536)
    }

    /// spec-cite ISO/IEC 7816-4 5.1 — a short Le field of 0x00 means 256 octets
    /// are expected, not none. `CommandAPDU` reports it as 0, reproducing
    /// CoreNFC's own parse, so secure messaging is the layer that has to apply
    /// the ISO meaning.
    ///
    /// THE TRANSPLANTED CODE TESTED `le > 0` and dropped DO'97' entirely for
    /// such a command, which §9.8.4 makes mandatory whenever Le is present.
    @Test
    func anExpectedLengthOfZeroMeansTheMaximumRatherThanNone() throws {
        let secureMessaging = makeSecureMessaging()
        let protected = try secureMessaging.protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 0)
        )
        let bytes = try #require(protected.rawEncoding)
        #expect(bytes.contains(0x97), "DO'97' was dropped for an Le of zero")
        #expect(Array(bytes.drop { $0 != 0x97 }.prefix(3)) == [0x97, 0x01, 0x00])

        // A command with no Le field at all still gets no DO'97'. The two cases
        // are different and must stay different.
        let none = try makeSecureMessaging().protect(
            apdu: CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: [0x01], le: nil)
        )
        #expect(!(try #require(none.rawEncoding)).contains(0x97))
    }

    /// spec-cite ICAO Doc 9303 part 11 9.8.5.1 and ISO/IEC 7816-4 5.1 — the
    /// secure messaging indication is set IN the class byte; bit b5 is the
    /// command-chaining bit and belongs to the command.
    ///
    /// PACE sends GENERAL AUTHENTICATE with the chaining bit set on every step
    /// but the last. Overwriting the class byte rather than masking it would
    /// un-chain them, and the card would answer the first step and abandon the
    /// ceremony.
    @Test
    func theCommandChainingBitSurvivesTheSecureMessagingMask() throws {
        for (plain, expected) in [(UInt8(0x00), UInt8(0x0C)), (0x10, 0x1C)] {
            let protected = try makeSecureMessaging().protect(
                apdu: CommandAPDU(cla: plain, ins: 0x86, p1: 0x00, p2: 0x00, data: [0x7C, 0x00], le: 256)
            )
            let bytes = try #require(protected.rawEncoding)
            #expect(bytes[0] == expected, "class \(plain) masked to \(bytes[0]), expected \(expected)")
        }
    }

    // MARK: - PACE Generic Mapping

    /// Builds the mapped domain parameters from the published worked example.
    private func mappedParametersFromTheWorkedExample() throws -> (OpaquePointer, SpecVector) {
        let corpus = try SpecCorpus.load()
        let vector = corpus.vector(named: "pace-mapping-brainpoolP256r1")
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: vector.inputNumber("domainParameterIdentifier"))
        let handler = try PACEHandler(cardAccess: access, channel: SilentPACEChannel())
        let mappingKey = try #require(
            OpenSSLTestKeys.ecKeyPair(nid: NID_brainpoolP256r1,
                                      privateScalarHex: vector.inputText("terminalMappingScalarHex")))
        defer { EVP_PKEY_free(mappingKey) }
        let nonce = try #require(OpenSSLTestKeys.bignum(fromHex: vector.inputText("nonceHex")))
        defer { BN_free(nonce) }
        let mapped = try handler.doECDHMappingAgreement(
            mappingKey: mappingKey,
            cardPublicKeyData: vector.inputBytes("chipMappingPublicPointHex"),
            nonce: nonce)
        return (mapped, vector)
    }

    /// spec-cite BSI TR-03110 part 3 3.4.1 — the output of Generic Mapping is a
    /// set of DOMAIN PARAMETERS, D' = (p, a, b, G', n, h). It is not a key.
    ///
    /// THE TRANSPLANTED CODE BUILT THE MAPPED PARAMETERS WITH `EC_KEY_dup` OVER
    /// THE MAPPING KEY, so the mapping key's PRIVATE SCALAR was copied into the
    /// object the function returns. `doPACEStep2GM` frees the mapping key on
    /// exit; the copy inside the returned parameters outlived that `defer` and
    /// stayed resident across two further card round trips, until `doPACE` freed
    /// the parameters. Nothing ever read it — the only consumer takes the
    /// GROUP — so it was pure lifetime, and pure lifetime is exactly the kind of
    /// thing that is never noticed until it is in a crash dump.
    @Test
    func theMappedDomainParametersCarryNoPrivateKey() throws {
        let (mapped, vector) = try mappedParametersFromTheWorkedExample()
        defer { EVP_PKEY_free(mapped) }

        // It must not pass by having produced nothing: the published mapped
        // generator has to be in there.
        let generator = try #require(OpenSSLTestKeys.generatorOctets(ofKey: mapped))
        #expect(bytesToHex(generator) == vector.expectedHex("mappedGeneratorHex"),
                "\(vector.citation) — the mapped generator is not installed")

        // The accessor answers with an EMPTY bignum for a keyless carrier
        // rather than with nothing, so the assertion is on the VALUE: whatever
        // comes back must be zero, and above all must not be the mapping key's
        // secret. Against the previous implementation it is that secret exactly.
        let scalar = OpenSSLTestKeys.privateScalar(ofKey: mapped)
        let rendered = scalar.map { bytesToHex(OpenSSLTestKeys.bignumToBytes($0)) } ?? ""
        if let scalar { BN_clear_free(scalar) }
        #expect(rendered.allSatisfy { $0 == "0" },
                "the mapped domain parameters carry a private key: \(rendered)")
        #expect(rendered.uppercased() != vector.inputText("terminalMappingScalarHex").uppercased(),
                "the mapping key's private scalar was copied into the mapped parameters")
    }

    /// spec-cite BSI TR-03110 part 3 3.4.1 — Generic Mapping replaces the base
    /// point and NOTHING ELSE. The order n and the cofactor h are carried over
    /// from the original domain parameters.
    ///
    /// This is a guard rather than a demonstrated fix, and the distinction is
    /// worth stating. The transplanted code read the order and the cofactor
    /// under a guard joined with `||` instead of `&&`, so it accepted EITHER
    /// read succeeding and would have installed a freshly allocated — that is,
    /// ZERO — cofactor alongside the mapped generator had the second read
    /// failed. Every curve this library uses has cofactor 1 and neither read
    /// fails, so the fault was latent and this test does not fire against it.
    /// A latent guard that accepts a wrong answer is still not a guard, and the
    /// property it was supposed to establish is now asserted directly.
    @Test
    func theMappedGroupKeepsTheCurvesOrderAndCofactor() throws {
        let (mapped, _) = try mappedParametersFromTheWorkedExample()
        defer { EVP_PKEY_free(mapped) }

        let mappedEC = try #require(EVP_PKEY_get1_EC_KEY(mapped))
        defer { EC_KEY_free(mappedEC) }
        let mappedGroup = try #require(EC_KEY_get0_group(mappedEC))
        let namedGroup = try #require(EC_GROUP_new_by_curve_name(NID_brainpoolP256r1))
        defer { EC_GROUP_free(namedGroup) }

        for read in [EC_GROUP_get_order, EC_GROUP_get_cofactor] {
            let fromMapped = try #require(BN_new())
            defer { BN_free(fromMapped) }
            let fromNamed = try #require(BN_new())
            defer { BN_free(fromNamed) }
            #expect(read(mappedGroup, fromMapped, nil) == 1, "the mapped group would not yield the value")
            #expect(read(namedGroup, fromNamed, nil) == 1)
            #expect(BN_cmp(fromMapped, fromNamed) == 0, "Generic Mapping changed more than the base point")
            // And it is not the zero a fresh allocation would have left behind.
            #expect(BN_is_zero(fromMapped) == 0, "the value is zero")
        }
    }
}
