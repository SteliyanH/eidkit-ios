//
//  SymmetricCrypto.swift
//  EIDKit
//
//  The block ciphers and modes ICAO 9303 secure messaging and BSI TR-03110
//  PACE are defined over: AES in CBC and ECB, Triple-DES in CBC, and single DES
//  as the round function the retail MAC is built from.
//
//  REIMPLEMENTED FROM THE SPECIFICATIONS, 2026-09-07. The previous version was
//  transplanted: six near-identical copies of one CommonCrypto call, each with
//  its own subtly different treatment of the key, the initialisation vector and
//  the failure path. Two of those differences were defects and one was a
//  memory-safety hazard; see the notes at `tripleDESKey`, `desDecrypt` and
//  `aesDecrypt`.
//
//  IT IS NOW ONE CALL, CHECKED ONCE, wrapped in functions named after the
//  clauses that select them. NO CIPHERTEXT MOVES: the SP 800-38A vectors, the
//  ICAO Appendix D transcript, the PACE worked example and the byte-parity
//  harness all still produce the same octets.
//
//  FAILURE IS AN EMPTY ARRAY, AND THAT IS A CONTRACT, not an oversight. These
//  functions sit under a `throws` boundary in `SecureMessaging` and
//  `PACEHandler`, which is where a typed error belongs. A caller that ignores
//  the result gets a value that cannot be mistaken for ciphertext.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE, conservatively: this file's history contains derived
//  code, and reimplementing it does not retroactively clear the record.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import CommonCrypto

// MARK: - The one call

/// Everything CommonCrypto needs for one operation, gathered so that it can be
/// checked in one place instead of six.
private struct BlockCipherRequest {
    let name: String
    let operation: Int
    let algorithm: Int
    /// `true` selects ECB; `false` selects CBC, which is CommonCrypto's default.
    let ecb: Bool
    let key: [UInt8]
    /// The key lengths the algorithm admits, in octets.
    let keyLengths: [Int]
    /// Required to be nil in ECB, and one block in CBC.
    let iv: [UInt8]?
    let input: [UInt8]
    let blockSize: Int
}

/// Runs one block cipher operation, having first checked everything the
/// standards require of its arguments.
///
/// NO PADDING IS EVER APPLIED HERE. spec-cite ICAO Doc 9303 part 11 9.8.6.1 —
/// the command data is padded by the secure messaging layer, with ISO/IEC
/// 7816-4 padding method 2, before it reaches the cipher. Letting CommonCrypto
/// add PKCS#7 as well would append a second, wrong padding, so no padding
/// option is set on any call — and that absence is why the length precondition
/// below has to be enforced by hand.
private func run(_ request: BlockCipherRequest) -> [UInt8] {
    // spec-cite NIST SP 800-38A 6.1 and 6.2 — in ECB and CBC the plaintext is a
    // sequence of complete blocks. With no padding mode set, an input that is
    // not a whole number of blocks has no defined answer. CommonCrypto reports
    // it as kCCAlignmentError; catching it here makes the diagnostic name the
    // length rather than a numeric status.
    guard !request.input.isEmpty, request.input.count.isMultiple(of: request.blockSize) else {
        Logger.secureMessaging.error(
            "\(request.name): \(request.input.count) octets is not a whole number of blocks"
        )
        return []
    }
    // A key of the wrong length used to reach CCCrypt WITH A HARDCODED LENGTH,
    // so an eight-octet buffer could be read as twenty-four. That is an
    // out-of-bounds read over key material, reachable from any caller that gets
    // a length wrong. The length passed to CCCrypt is now the key's own, and a
    // key the algorithm does not admit never gets there.
    guard request.keyLengths.contains(request.key.count) else {
        Logger.secureMessaging.error("\(request.name): \(request.key.count) is not a valid key length")
        return []
    }
    if request.ecb {
        // spec-cite NIST SP 800-38A 6.1 — ECB takes no initialisation vector.
        // Accepting one and ignoring it is how a caller comes to believe a
        // chained mode is in use when it is not.
        guard request.iv == nil else {
            Logger.secureMessaging.error("\(request.name): ECB takes no initialisation vector")
            return []
        }
    } else {
        // spec-cite NIST SP 800-38A 6.2 — CBC's initialisation vector is one
        // block. A short or absent one is not a zero IV; it is a mistake.
        guard let iv = request.iv, iv.count == request.blockSize else {
            Logger.secureMessaging.error("\(request.name): CBC needs a full-block initialisation vector")
            return []
        }
    }

    let options = CCOptions(request.ecb ? kCCOptionECBMode : 0)
    let capacity = request.input.count + request.blockSize
    var output = Data(count: capacity)
    var written = 0
    var status = CCCryptorStatus(kCCUnspecifiedError)

    request.key.withUnsafeBytes { keyBytes in
        request.input.withUnsafeBytes { inputBytes in
            output.withUnsafeMutableBytes { outputBytes in
                let call: (UnsafeRawPointer?) -> Void = { ivPointer in
                    status = CCCrypt(CCOperation(request.operation),
                                     CCAlgorithm(request.algorithm),
                                     options,
                                     keyBytes.baseAddress,
                                     request.key.count,
                                     ivPointer,
                                     inputBytes.baseAddress,
                                     request.input.count,
                                     outputBytes.bindMemory(to: UInt8.self).baseAddress,
                                     capacity,
                                     &written)
                }
                if let iv = request.iv {
                    iv.withUnsafeBytes { call($0.baseAddress) }
                } else {
                    call(nil)
                }
            }
        }
    }

    guard status == kCCSuccess else {
        Logger.secureMessaging.error("\(request.name) failed with status \(status)")
        return []
    }
    output.count = written
    return [UInt8](output)
}

// MARK: - AES

/// spec-cite FIPS PUB 197 5 — AES is keyed at 128, 192 or 256 bits.
private let aesKeyLengths = [kCCKeySizeAES128, kCCKeySizeAES192, kCCKeySizeAES256]

/// AES in CBC mode, no padding.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — AES secure messaging enciphers the
/// padded command data in CBC mode, with the initialisation vector derived from
/// the send sequence counter.
/// spec-cite NIST SP 800-38A 6.2 — the CBC encryption equations.
///
/// - Parameters:
///   - key: 16, 24 or 32 octets.
///   - message: a whole number of 16-octet blocks, padded by the caller.
///   - iv: 16 octets.
public func aesEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    run(BlockCipherRequest(name: "aesEncrypt",
                           operation: kCCEncrypt,
                           algorithm: kCCAlgorithmAES,
                           ecb: false,
                           key: key,
                           keyLengths: aesKeyLengths,
                           iv: iv,
                           input: message,
                           blockSize: kCCBlockSizeAES128))
}

/// AES in CBC mode, no padding — the inverse cipher.
///
/// spec-cite NIST SP 800-38A 6.2 — the CBC decryption equations.
///
/// THE TRANSPLANTED VERSION EXTENDED A 16-OCTET KEY TO 24 by repeating its
/// first half — the two-key Triple-DES rule, applied to AES, where it means
/// nothing. It then handed CCCrypt the length of the ORIGINAL key, so the
/// appended octets were never read and no plaintext ever differed. It is gone
/// rather than kept, because a reader cannot tell a harmless mistake from a
/// load-bearing one, and the next person to touch that length argument would
/// have made it load-bearing.
public func aesDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    run(BlockCipherRequest(name: "aesDecrypt",
                           operation: kCCDecrypt,
                           algorithm: kCCAlgorithmAES,
                           ecb: false,
                           key: key,
                           keyLengths: aesKeyLengths,
                           iv: iv,
                           input: message,
                           blockSize: kCCBlockSizeAES128))
}

/// AES in ECB mode, no padding.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the initialisation vector for AES
/// secure messaging is the send sequence counter enciphered in ECB mode under
/// the session encryption key. That single-block encipherment is the only
/// reason ECB appears anywhere in this library.
/// spec-cite NIST SP 800-38A 6.1 — the ECB encryption equations.
public func aesECBEncrypt(key: [UInt8], message: [UInt8]) -> [UInt8] {
    run(BlockCipherRequest(name: "aesECBEncrypt",
                           operation: kCCEncrypt,
                           algorithm: kCCAlgorithmAES,
                           ecb: true,
                           key: key,
                           keyLengths: aesKeyLengths,
                           iv: nil,
                           input: message,
                           blockSize: kCCBlockSizeAES128))
}

// MARK: - Triple-DES

/// Brings a Triple-DES key to the three-block form the cipher takes.
///
/// spec-cite NIST SP 800-67 2 — the Triple Data Encryption Algorithm is keyed
/// with a bundle (K1, K2, K3), and keying option 2 sets K3 = K1. ICAO 9303
/// derives sixteen octets, which is that keying option in its two-key form: the
/// third block is not new key material, it is a restatement of the first.
/// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — secure messaging enciphers with
/// two-key Triple-DES in CBC mode.
///
/// A key that is neither form is REJECTED. The transplanted code extended only
/// the 16-octet case, then told CCCrypt the key was 24 octets long whatever it
/// actually was, so an 8-octet key produced a 16-octet out-of-bounds read.
private func tripleDESKey(_ key: [UInt8]) -> [UInt8]? {
    switch key.count {
    case kCCKeySize3DES: return key
    case kCCKeySize3DES - kCCKeySizeDES: return key + key.prefix(kCCKeySizeDES)
    default:
        Logger.secureMessaging.error("\(key.count) is not a Triple-DES key length")
        return nil
    }
}

/// Two-key Triple-DES in CBC mode, no padding.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the padded command data is
/// enciphered with Triple-DES in CBC mode under KSenc, with a zero
/// initialisation vector.
public func tripleDESEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    guard let bundle = tripleDESKey(key) else { return [] }
    return run(BlockCipherRequest(name: "tripleDESEncrypt",
                                  operation: kCCEncrypt,
                                  algorithm: kCCAlgorithm3DES,
                                  ecb: false,
                                  key: bundle,
                                  keyLengths: [kCCKeySize3DES],
                                  iv: iv,
                                  input: message,
                                  blockSize: kCCBlockSize3DES))
}

/// Two-key Triple-DES in CBC mode, no padding — the inverse cipher.
///
/// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the response data is deciphered
/// with the same key and the same zero initialisation vector.
public func tripleDESDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    guard let bundle = tripleDESKey(key) else { return [] }
    return run(BlockCipherRequest(name: "tripleDESDecrypt",
                                  operation: kCCDecrypt,
                                  algorithm: kCCAlgorithm3DES,
                                  ecb: false,
                                  key: bundle,
                                  keyLengths: [kCCKeySize3DES],
                                  iv: iv,
                                  input: message,
                                  blockSize: kCCBlockSize3DES))
}

// MARK: - Single DES

/// Single DES, in CBC or ECB.
///
/// spec-cite FIPS PUB 46-3 — the DES encipherment function. This exists for one
/// caller: ISO/IEC 9797-1 MAC algorithm 3 chains under a single DES key and
/// applies the second key only in its output transformation, so the retail MAC
/// cannot be expressed with the Triple-DES functions above.
///
/// - Parameter options: pass `kCCOptionECBMode` for ECB. Anything else is CBC,
///   and CBC uses `iv`.
public func desEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8], options: UInt32 = 0) -> [UInt8] {
    let ecb = options & UInt32(kCCOptionECBMode) != 0
    return run(BlockCipherRequest(name: "desEncrypt",
                                  operation: kCCEncrypt,
                                  algorithm: kCCAlgorithmDES,
                                  ecb: ecb,
                                  key: key,
                                  keyLengths: [kCCKeySizeDES],
                                  iv: ecb ? nil : iv,
                                  input: message,
                                  blockSize: kCCBlockSizeDES))
}

/// Single DES, in CBC or ECB — the inverse cipher.
///
/// spec-cite FIPS PUB 46-3 — the DES decipherment function.
///
/// THE TRANSPLANTED VERSION TOOK AN INITIALISATION VECTOR AND THREW IT AWAY: it
/// bound the argument in a `withUnsafeBytes` closure whose parameter was
/// discarded, and passed CCCrypt a null pointer, so a CBC call silently ran
/// under a zero IV. Its only caller passes `kCCOptionECBMode`, where an IV is
/// not used at all, so nothing observable ever depended on it — but a parameter
/// accepted and ignored is a trap set for the next caller, and this one was set
/// inside a decryption. The argument is honoured now.
public func desDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8], options: UInt32 = 0) -> [UInt8] {
    let ecb = options & UInt32(kCCOptionECBMode) != 0
    return run(BlockCipherRequest(name: "desDecrypt",
                                  operation: kCCDecrypt,
                                  algorithm: kCCAlgorithmDES,
                                  ecb: ecb,
                                  key: key,
                                  keyLengths: [kCCKeySizeDES],
                                  iv: ecb ? nil : iv,
                                  input: message,
                                  blockSize: kCCBlockSizeDES))
}
