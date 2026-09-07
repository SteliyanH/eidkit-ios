//
//  SecureMessagingSessionKeyGenerator.swift
//  EIDKit
//
//  TR-SAC 1.01 §4.2 key derivation for secure messaging and PACE.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  TRANSPLANTED, NOT REWRITTEN. The digest choice, the mode counter and the
//  3DES key reassembly (E ‖ D ‖ E) are specification text; the byte order of
//  the concatenated hash input decides every session key that follows.
//
//  ONE EDIT DOES change the bytes this file returns, deliberately: the 3DES
//  branch omitted the parity adjustment the derivation ends on, so the keys it
//  produced were the raw digest prefix and did not equal the ones the document
//  prints. spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the key derivation ends
//  with a parity adjustment. See `oddParityAdjusted`.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Derives ENC, MAC and PACE keys from a shared secret or a password.
public struct SecureMessagingSessionKeyGenerator {

    /// The key-derivation mode counter, TR-SAC 1.01 §4.2.
    public enum Mode: UInt8, Sendable {
        case encryption = 0x01
        // spec-cite ICAO Doc 9303 part 11 9.7.1 — the key derivation counters.
        case mac = 0x02
        case pace = 0x03
    }

    /// Used when no PACE key reference applies.
    public static let noPACEKeyReference: UInt8 = 0x00

    public init() {}

    /// Derives an ENC or MAC key with the default 3DES parameters.
    public func deriveKey(keySeed: [UInt8], mode: Mode) throws(CardError) -> [UInt8] {
        try deriveKey(keySeed: keySeed, cipherAlgName: "DESede", keyLength: 128, mode: mode)
    }

    /// Derives an ENC, MAC or PACE key.
    /// - Parameters:
    ///   - keySeed: the shared secret or password octets.
    ///   - cipherAlgName: the Java mnemonic the specification uses — `DESede` or `AES`.
    ///   - keyLength: key length in bits.
    ///   - nonce: optional nonce.
    ///   - mode: which of the three derivations to perform.
    ///   - paceKeyReference: the PACE password reference, when deriving a PACE key.
    public func deriveKey(keySeed: [UInt8],
                          cipherAlgName: String,
                          keyLength: Int,
                          nonce: [UInt8]? = nil,
                          mode: Mode,
                          paceKeyReference: UInt8 = Self.noPACEKeyReference
    ) throws(CardError) -> [UInt8] {
        let digestAlgo = try inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: cipherAlgName,
            keyLength: keyLength
        )
        let modeArr: [UInt8] = [0x00, 0x00, 0x00, mode.rawValue]
        var dataEls = [Data(keySeed)]
        if let nonce {
            dataEls.append(Data(nonce))
        }
        dataEls.append(Data(modeArr))
        let hashResult = try getHash(algo: digestAlgo, dataElements: dataEls)

        let normalisedCipher = cipherAlgName.lowercased()
        if cipherAlgName == "DESede" || cipherAlgName == "3DES" {
            // TR-SAC 1.01 §4.2.1: E (octets 1–8), D (octets 9–16), E again.
            switch keyLength {
            case 112, 128:
                guard hashResult.count >= 16 else {
                    throw CardError.unsupportedKeyLength(cipher: cipherAlgName, keyLength: keyLength)
                }
                // spec-cite ICAO Doc 9303 part 11 9.7.1.1 — the derivation
                // does not end at the digest prefix: it ends with a PARITY
                // ADJUSTMENT over every octet of the assembled key, and the
                // worked example prints the adjusted values. Returning the
                // prefix and stopping produced key material that differs from
                // the document — invisibly, because DES discards the parity
                // bits when it schedules a key.
                let keyMaterial = [UInt8](hashResult[0..<16])
                return Self.oddParityAdjusted(keyMaterial + keyMaterial.prefix(8))
            default:
                throw CardError.unsupportedKeyLength(cipher: cipherAlgName, keyLength: keyLength)
            }
        } else if normalisedCipher == "aes" || normalisedCipher.hasPrefix("aes") {
            // TR-SAC 1.01 §4.2.2.
            let byteCount: Int
            switch keyLength {
            case 128: byteCount = 16
            case 192: byteCount = 24
            // spec-cite FIPS 197 — the AES key sizes in bits and the byte counts they imply.
            case 256: byteCount = 32
            default:
                throw CardError.unsupportedKeyLength(cipher: cipherAlgName, keyLength: keyLength)
            }
            guard hashResult.count >= byteCount else {
                throw CardError.unsupportedKeyLength(cipher: cipherAlgName, keyLength: keyLength)
            }
            return [UInt8](hashResult[0..<byteCount])
        }
        throw CardError.unsupportedCipherAlgorithm(cipherAlgName)
    }

    /// Sets the low bit of every octet so that the octet has odd parity.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.1.1, and FIPS 46-3 — the low bit of
    /// a DES key octet is not key material, it is a parity bit.
    ///
    /// DES discards all eight of them during key scheduling, so an unadjusted
    /// key enciphers identically to its adjusted twin and no ciphertext ever
    /// reveals the omission — but the KEY MATERIAL is not the document's, and
    /// anything that VALIDATES parity refuses it at import rather than
    /// mis-enciphering with it. Java's `DESedeKeySpec.isParityAdjusted`,
    /// hardware security modules and some middleware all do exactly that.
    static func oddParityAdjusted(_ key: [UInt8]) -> [UInt8] {
        // spec-cite FIPS 46-3 — odd parity in the low bit of every key octet.
        key.map { octet in
            let body = octet & 0xFE
            return body.nonzeroBitCount.isMultiple(of: 2) ? body | 0x01 : body
        }
    }

    /// TR-SAC 1.01: the digest is implied by the cipher and key length, never
    /// chosen independently.
    public func inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(cipherAlg: String,
                                                                        keyLength: Int) throws(CardError) -> String {
        if cipherAlg == "DESede" || cipherAlg == "AES-128" {
            return "SHA1"
        }
        if cipherAlg == "AES" && keyLength == 128 {
            return "SHA1"
        }
        if cipherAlg == "AES-256" || cipherAlg == "AES-192" {
            return "SHA256"
        }
        if cipherAlg == "AES" && (keyLength == 192 || keyLength == 256) {
            return "SHA256"
        }
        throw CardError.unsupportedKeyLength(cipher: cipherAlg, keyLength: keyLength)
    }

    /// Hashes the concatenation of `dataElements`.
    public func getHash(algo: String, dataElements: [Data]) throws(CardError) -> [UInt8] {
        guard let algorithm = HashAlgorithm(specName: algo) else {
            throw CardError.unsupportedDigestAlgorithm(algo)
        }
        return calcHash(dataElements: dataElements, algorithm: algorithm)
    }
}
