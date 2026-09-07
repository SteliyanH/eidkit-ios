//
//  SecureMessagingSessionKeyGenerator.swift
//  EIDKit
//
//  The key derivation function ICAO 9303 and BSI TR-03110 share.
//
//  REIMPLEMENTED FROM THE SPECIFICATIONS, 2026-09-07.
//
//  spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation function.
//  spec-cite BSI TR-03110 part 3 A.2.3 — the same function, stated for PACE.
//
//  Both documents define ONE function and parameterise it three ways:
//
//        KDF(K, [r], c) = H(K ‖ [r] ‖ c)
//
//  where H is a digest FIXED BY THE CIPHER — never chosen independently — the
//  counter c is a 32-bit unsigned integer in big-endian order, and the optional
//  r is a nonce that only the AES key-agreement variants supply. The three
//  keys a session needs are the same function at three counters:
//
//        KSenc = KDF(K, 1)      KSmac = KDF(K, 2)      Kpi = KDF(pi, 3)
//
//  WHAT THE TRANSPLANT LOOKED LIKE, AND WHY THAT MATTERED. The previous version
//  selected the cipher by comparing against the Java mnemonic string "DESede",
//  in four separate places, with a lowercased `hasPrefix("aes")` fallback beside
//  an exact `== "AES-128"`. Cipher selection is the input to a key derivation:
//  a string comparison that admits one spelling and rejects another decides
//  whether a session gets a 3DES key or an error, and it decided it four times
//  with four slightly different rules. The strings are still ACCEPTED at the
//  boundary — they come off the card's EF.CardAccess by way of the protocol
//  object identifier, and this library does not get to choose their spelling —
//  but they are resolved ONCE, into a value, and every step after that is typed.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE, conservatively: this file's history contains derived
//  code, and reimplementing it does not retroactively clear the record.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Derives ENC, MAC and PACE password keys from a shared secret or a password.
public struct SecureMessagingSessionKeyGenerator {

    /// The counter c, which is the only thing that distinguishes the three
    /// derivations from one another.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1 — c is 1 for the encryption key,
    /// 2 for the message authentication key and 3 for the password key.
    public enum Mode: UInt8, Sendable {
        case encryption = 0x01
        case mac = 0x02
        case pace = 0x03
    }

    /// Used when no PACE key reference applies. See `deriveKey` on why the
    /// reference does not enter the derivation at all.
    public static let noPACEKeyReference: UInt8 = 0x00

    public init() {}

    // MARK: - What the cipher decides

    /// The cipher and key length, resolved from the spellings a card's
    /// EF.CardAccess can present, into the two things the derivation actually
    /// needs: which digest to run, and how many octets to take from it.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1 — the digest and the truncation
    /// are BOTH consequences of the cipher and key length. Neither is a
    /// parameter a caller may vary, which is why they are computed here and not
    /// passed in.
    enum DerivedKeySpecification: Equatable {
        /// Two-key Triple-DES, the 112- or 128-bit form ICAO derives.
        case tripleDES
        /// AES at 128, 192 or 256 bits, carried here as its octet count.
        case aes(octets: Int)

        /// spec-cite ICAO Doc 9303 part 11 9.7.1 — SHA-1 for Triple-DES and for
        /// AES-128; SHA-256 for AES-192 and AES-256.
        var digest: HashAlgorithm {
            switch self {
            case .tripleDES: return .sha1
            case .aes(let octets): return octets == 16 ? .sha1 : .sha256
            }
        }

        /// How many leading octets of the digest are key material.
        ///
        /// SHA-1 produces twenty octets and the 128-bit derivations take
        /// sixteen; SHA-256 produces thirty-two and AES-192 takes twenty-four.
        /// The remainder is discarded, which is the standard's instruction and
        /// not a truncation this code chose.
        var octetsFromDigest: Int {
            switch self {
            case .tripleDES: return 16
            case .aes(let octets): return octets
            }
        }

        /// Resolves the spellings that reach this library from a card.
        ///
        /// The cipher name arrives as the Java-style mnemonic the standards use
        /// in their tables and the protocol object identifiers imply: "DESede"
        /// or "3DES" for Triple-DES, "AES" with a separate key length, or the
        /// combined "AES-128" / "AES-192" / "AES-256". All of them are accepted;
        /// a name that is neither is an error, not a default.
        init(cipherName: String, keyLength: Int) throws(CardError) {
            let normalised = cipherName.uppercased()
            if normalised == "DESEDE" || normalised == "3DES" {
                // spec-cite ICAO Doc 9303 part 11 9.7.1 — the Triple-DES
                // derivation is defined for the two-key form only. 112 is that
                // key's effective strength and 128 its stored width; both
                // spellings appear in the field and both mean this key.
                guard keyLength == 112 || keyLength == 128 else {
                    throw CardError.unsupportedKeyLength(cipher: cipherName, keyLength: keyLength)
                }
                self = .tripleDES
                return
            }
            guard normalised.hasPrefix("AES") else {
                throw CardError.unsupportedCipherAlgorithm(cipherName)
            }
            // "AES-192" carries its length in its name; "AES" takes the length
            // argument. Where both are present they must not disagree.
            let suffix = normalised.dropFirst(3).drop { $0 == "-" || $0 == "_" }
            let named = suffix.isEmpty ? keyLength : Int(suffix) ?? -1
            guard named == keyLength || suffix.isEmpty else {
                throw CardError.unsupportedKeyLength(cipher: cipherName, keyLength: keyLength)
            }
            // spec-cite FIPS PUB 197 5 — AES is keyed at 128, 192 or 256 bits.
            switch named {
            case 128: self = .aes(octets: 16)
            case 192: self = .aes(octets: 24)
            case 256: self = .aes(octets: 32)
            default:
                throw CardError.unsupportedKeyLength(cipher: cipherName, keyLength: keyLength)
            }
        }
    }

    // MARK: - The derivation

    /// Derives an ENC or MAC key with the Triple-DES parameters ICAO 9303
    /// Appendix D uses for Basic Access Control.
    public func deriveKey(keySeed: [UInt8], mode: Mode) throws(CardError) -> [UInt8] {
        try deriveKey(keySeed: keySeed, cipherAlgName: "DESede", keyLength: 128, mode: mode)
    }

    /// KDF(K, [r], c) — the whole derivation, in the order the clause states it.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation function.
    /// spec-cite BSI TR-03110 part 3 A.2.3 — the same function for PACE.
    ///
    /// - Parameters:
    ///   - keySeed: K — the shared secret, or the password octets for `.pace`.
    ///   - cipherAlgName: the cipher's name as EF.CardAccess presents it.
    ///   - keyLength: the key length in BITS, as the protocol object identifier
    ///     implies it.
    ///   - nonce: r, the optional nonce. Absent for every derivation this
    ///     library performs, and present in the signature because the clause
    ///     defines the function with it.
    ///   - mode: the counter c.
    ///   - paceKeyReference: ACCEPTED AND DELIBERATELY NOT READ.
    ///     spec-cite BSI TR-03110 part 3 A.2.3 — the password key is the key
    ///     derivation function at counter three over the password itself, and
    ///     the password REFERENCE does not appear in the hash input at all.
    ///     The published worked example confirms it, and
    ///     `SpecKeyDerivationVectorTests.thePasswordReferenceParameterHasNoEffect`
    ///     asserts that varying it changes nothing. The parameter is retained
    ///     rather than removed only because that test — which pre-dates this
    ///     rewrite — passes it by name, and a rewrite may not edit the test that
    ///     checks it. It is not part of the derivation and must never become one.
    public func deriveKey(keySeed: [UInt8],
                          cipherAlgName: String,
                          keyLength: Int,
                          nonce: [UInt8]? = nil,
                          mode: Mode,
                          paceKeyReference: UInt8 = Self.noPACEKeyReference
    ) throws(CardError) -> [UInt8] {
        let specification = try DerivedKeySpecification(cipherName: cipherAlgName, keyLength: keyLength)

        // Step 1 — the hash input, K ‖ [r] ‖ c.
        //
        // c is a 32-bit unsigned integer in BIG-ENDIAN order. The counters in
        // use are 1, 2 and 3, so three of its four octets are always zero and a
        // little-endian implementation would produce identical bytes for the
        // low octet and differ only in where it put it — which is to say, it
        // would be wrong and would look right until someone tried counter 256.
        // Written as an explicit four-octet big-endian encoding for that reason.
        var input = Data(keySeed)
        if let nonce {
            input.append(contentsOf: nonce)
        }
        input.append(contentsOf: withUnsafeBytes(of: UInt32(mode.rawValue).bigEndian, Array.init))

        // Step 2 — H(K ‖ [r] ‖ c), with the digest the cipher implies.
        let digest = calcHash(dataElements: [input], algorithm: specification.digest)

        // Step 3 — take the key material from the leading octets of the digest.
        // A digest too short for the requested key would be a mismatch between
        // the two halves of the specification table, not something to pad.
        guard digest.count >= specification.octetsFromDigest else {
            throw CardError.unsupportedKeyLength(cipher: cipherAlgName, keyLength: keyLength)
        }
        let keyMaterial = [UInt8](digest[0..<specification.octetsFromDigest])

        switch specification {
        case .aes:
            // spec-cite ICAO Doc 9303 part 11 9.7.1 — the AES derivation ends
            // here. There is no parity step: AES has no parity bits.
            return keyMaterial
        case .tripleDES:
            // Step 4, Triple-DES only — assemble the key bundle, then adjust
            // parity.
            //
            // spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the sixteen octets are
            // Ka ‖ Kb, and the Triple-DES key bundle is Ka ‖ Kb ‖ Ka; the
            // derivation then ADJUSTS THE PARITY BITS, and the worked example
            // prints the adjusted values.
            //
            // The bundle is assembled BEFORE the adjustment, not after, and it
            // makes no difference here because the adjustment is per-octet and
            // the third block repeats the first — but stating it in the
            // clause's order is the point of this rewrite.
            let bundle = keyMaterial + keyMaterial.prefix(8)
            return Self.oddParityAdjusted(bundle)
        }
    }

    /// Sets the low bit of every octet so that the octet has odd parity.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the Triple-DES derivation ends
    /// on a parity adjustment.
    /// spec-cite FIPS PUB 46-3 — the low bit of a DES key octet is not key
    /// material, it is a parity bit.
    ///
    /// DES discards all eight of them during key scheduling, so an unadjusted
    /// key enciphers identically to its adjusted twin and no ciphertext ever
    /// reveals the omission — but the KEY MATERIAL is not the document's, and
    /// anything that VALIDATES parity refuses it at import rather than
    /// mis-enciphering with it. Java's `DESedeKeySpec.isParityAdjusted`,
    /// hardware security modules and some middleware all do exactly that.
    static func oddParityAdjusted(_ key: [UInt8]) -> [UInt8] {
        // spec-cite FIPS PUB 46-3 — odd parity in the low bit of every key
        // octet: mask the parity bit off, then set it if the remaining seven
        // bits have even weight.
        key.map { octet in
            let body = octet & 0xFE
            return body.nonzeroBitCount.isMultiple(of: 2) ? body | 0x01 : body
        }
    }

    // MARK: - The two string-shaped entry points this library still owes

    /// The digest implied by a cipher and key length, as a name.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1 — the digest is never chosen
    /// independently of the cipher.
    ///
    /// THE NAME IS JAVA-LINEAGE AND IS KEPT ON PURPOSE. It is the clearest
    /// remaining tell that this file was transplanted, and removing it would be
    /// cosmetic: `KeyDerivationTests.digestIsImpliedByCipherAndKeyLength` and
    /// `unsupportedCombinationsThrowTypedErrors` both call it by this name, and
    /// a rewrite may not edit the tests that check it. It is now three lines
    /// over the typed resolution above rather than a second, independently
    /// drifting rule table — which was the actual defect the name pointed at.
    public func inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(cipherAlg: String,
                                                                        keyLength: Int) throws(CardError) -> String {
        let specification = try DerivedKeySpecification(cipherName: cipherAlg, keyLength: keyLength)
        switch specification.digest {
        case .sha1: return "SHA1"
        case .sha256: return "SHA256"
        case .sha384: return "SHA384"
        case .sha512: return "SHA512"
        }
    }

    /// Hashes the concatenation of `dataElements` with a named digest.
    ///
    /// Used by `PACEHandler.hashChallenge`, which hashes a challenge with the
    /// digest the negotiated cipher implies rather than deriving a key.
    public func getHash(algo: String, dataElements: [Data]) throws(CardError) -> [UInt8] {
        guard let algorithm = HashAlgorithm(specName: algo) else {
            throw CardError.unsupportedDigestAlgorithm(algo)
        }
        return calcHash(dataElements: dataElements, algorithm: algorithm)
    }
}
