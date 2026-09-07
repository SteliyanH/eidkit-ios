//
//  MessageAuthentication.swift
//  EIDKit
//
//  The two cryptographic checksums ICAO 9303 secure messaging is defined over.
//
//  REIMPLEMENTED FROM THE SPECIFICATIONS, 2026-09-07. The previous version was
//  transplanted and carried the upstream loop shape; this one is written from
//  the clause text and every stage below names the clause it performs. The
//  checksum bytes are unchanged — the round function has one correct answer —
//  and that identity is ASSERTED rather than assumed, by the RFC 4493 and
//  SP 800-38B corpus and by the ICAO Appendix D transcript.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE. That is deliberate and conservative: this file's history
//  contains derived code, and reimplementing it does not retroactively clear
//  the record.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import CommonCrypto
import OSLog

/// The block cipher families secure messaging can be negotiated onto.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.1 — secure messaging is defined for
/// Triple-DES and for AES, and the checksum algorithm follows from that choice
/// rather than being negotiated separately.
public enum SecureMessagingAlgorithm: Sendable, Hashable {
    case des
    case aes
}

/// Computes the cryptographic checksum secure messaging applies, selected by
/// the negotiated cipher.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum algorithm is fixed by
/// the secure messaging cipher: the retail MAC for Triple-DES, AES-CMAC for AES.
///
/// The result is returned UNTRUNCATED. Truncation to eight octets is the
/// caller's step, because the two callers that need it — the checksum data
/// object and the PACE authentication token — cite different clauses for it,
/// and one of them must see the full-width value in order to reject a short one.
///
/// Returns an EMPTY array when no checksum can be computed. Every call site
/// treats a short or empty result as a failure and refuses to continue; see
/// `SecureMessaging.unprotect` and `PACEHandler.generateAuthenticationToken`.
public func mac(algorithm: SecureMessagingAlgorithm, key: [UInt8], msg: [UInt8]) -> [UInt8] {
    switch algorithm {
    case .des: return desMAC(key: key, msg: msg)
    case .aes: return aesMAC(key: key, msg: msg)
    }
}

// MARK: - The retail MAC

/// ISO/IEC 9797-1 MAC algorithm 3 with DES, the "retail MAC".
///
/// spec-cite ICAO Doc 9303 part 11 9.8.3.1 — the cryptographic checksum for
/// Triple-DES secure messaging is ISO/IEC 9797-1 MAC algorithm 3 with block
/// cipher DES, a zero initial value and padding method 2.
///
/// Written from ISO/IEC 9797-1 clause 7.3, which decomposes into exactly three
/// named stages. The variable names below are the standard's:
///
///   1. SPLIT (clause 6.1). The padded data D is divided into q blocks
///      D_1 … D_q of the block length n = 8 octets. The standard requires the
///      input to be a whole number of blocks; applying padding method 2 is the
///      CALLER'S step, because secure messaging pads a concatenation this
///      function never sees.
///   2. ITERATION (clause 6.2). H_0 = 0^n, and H_i = e_K(D_i XOR H_(i-1)).
///      A CBC chain under the left key half with a zero initial value.
///   3. OUTPUT TRANSFORMATION 3 (clause 6.4). MAC = e_K(d_K'(H_q)), where K is
///      the left half of the key and K' the right half. Together with stage 2
///      this is the encrypt-decrypt-encrypt that makes the retail MAC a
///      Triple-DES computation on its final block and a single-DES computation
///      on every block before it — which is the entire reason the algorithm
///      exists, and the reason it must not be spelled as one 3DES-CBC pass.
///
/// - Parameters:
///   - key: K ‖ K', at least sixteen octets. A 24-octet key from the ICAO
///     derivation is accepted and its third block ignored, which is correct:
///     the third block of a two-key Triple-DES key repeats the first, and
///     algorithm 3 takes exactly two.
///   - msg: the data D, ALREADY PADDED to a multiple of eight octets.
/// - Returns: the eight-octet checksum, or an empty array when the input does
///   not satisfy the standard's preconditions.
public func desMAC(key: [UInt8], msg: [UInt8]) -> [UInt8] {
    // ISO/IEC 9797-1 7.3 — algorithm 3 is keyed with two block cipher keys.
    // Anything shorter cannot be split into K and K'.
    guard key.count >= 16 else {
        Logger.secureMessaging.error("retail MAC called with a \(key.count)-octet key; 16 required")
        return []
    }
    // ISO/IEC 9797-1 6.1 — the padded data is a whole number of blocks. The
    // transplanted version divided the length by eight and DROPPED THE
    // REMAINDER, which computes a checksum over a prefix of the message and
    // reports it as a checksum over the message. A checksum that silently
    // ignores input is not a checksum. Every caller in this library pads first,
    // so no reachable call changes; one that has not padded is now refused.
    let blockSize = 8
    guard !msg.isEmpty, msg.count.isMultiple(of: blockSize) else {
        Logger.secureMessaging.error("retail MAC called with \(msg.count) octets; a positive multiple of 8 required")
        return []
    }

    // Named K and K' after the standard; see .swiftlint.yml on ISO vocabulary.
    let K = [UInt8](key[0..<8])
    let kPrime = [UInt8](key[8..<16])
    let zeroIV = [UInt8](repeating: 0, count: blockSize)

    // Stage 2 — the iteration. H_0 = 0^n; H_i = e_K(D_i XOR H_(i-1)).
    // Spelled as an explicit XOR followed by a single-block ECB encipherment
    // rather than handed to a CBC mode, because that is what clause 6.2 says
    // and because the next stage needs H_q itself, not a ciphertext stream.
    var h = zeroIV
    for start in stride(from: 0, to: msg.count, by: blockSize) {
        let block = [UInt8](msg[start..<start + blockSize])
        let enciphered = desEncrypt(key: K,
                                    message: xor(block, h),
                                    iv: zeroIV,
                                    options: UInt32(kCCOptionECBMode))
        guard enciphered.count == blockSize else {
            Logger.secureMessaging.error("retail MAC iteration failed to encipher a block")
            return []
        }
        h = enciphered
    }

    // Stage 3 — output transformation 3. MAC = e_K(d_K'(H_q)).
    let deciphered = desDecrypt(key: kPrime,
                                message: h,
                                iv: zeroIV,
                                options: UInt32(kCCOptionECBMode))
    guard deciphered.count == blockSize else {
        Logger.secureMessaging.error("retail MAC output transformation failed to decipher")
        return []
    }
    let checksum = desEncrypt(key: K,
                              message: deciphered,
                              iv: zeroIV,
                              options: UInt32(kCCOptionECBMode))
    guard checksum.count == blockSize else {
        Logger.secureMessaging.error("retail MAC output transformation failed to encipher")
        return []
    }
    return checksum
}

// MARK: - AES-CMAC

/// AES-CMAC, the checksum AES secure messaging and PACE are defined over.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.3.2 — the cryptographic checksum for AES
/// secure messaging is AES-CMAC as specified in NIST SP 800-38B, truncated to
/// eight octets by the caller.
///
/// spec-cite BSI TR-03110 part 3 A.2.4 — the PACE authentication token is the
/// same primitive over a different message, which is why this function returns
/// the full sixteen octets and neither caller inherits the other's truncation.
///
/// THE SUBKEY GENERATION OF RFC 4493 SECTION 2.3 AND THE TWO-CASE FINAL BLOCK
/// OF SECTION 2.4 ARE DELIBERATELY NOT RESTATED HERE. They are OpenSSL's
/// `EVP_MAC` CMAC implementation, exercised directly by the RFC 4493 §4 and
/// SP 800-38B Appendix D vectors in the corpus — all three key lengths, and
/// every message length from one to forty-eight octets, which covers both the
/// complete-final-block and the padded-final-block branch many times over.
/// Restating a published algorithm that a linked library already implements
/// correctly would be a third thing to keep right, not a second check.
public func aesMAC(key: [UInt8], msg: [UInt8]) -> [UInt8] {
    OpenSSLUtils.generateAESCMAC(key: key, message: msg)
}
