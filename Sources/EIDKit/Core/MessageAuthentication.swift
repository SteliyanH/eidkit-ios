//
//  MessageAuthentication.swift
//  EIDKit
//
//  Retail MAC (ISO 9797-1 algorithm 3) and AES-CMAC.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  `desMAC` is TRANSPLANTED, NOT REWRITTEN: it is the ICAO 9303 retail MAC and
//  its loop structure is the specification's.
//
//  `aesMAC` routes to OpenSSL, which has since been migrated from the
//  deprecated CMAC_* family to EVP_MAC. Byte-for-byte identical, pinned by
//  Tests/EIDKitTests/Fixtures/crypto-parity-vectors.json and independently by
//  the RFC 4493 and NIST SP 800-38B known-answer vectors.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import CommonCrypto
import OSLog

/// The block cipher families secure messaging can be negotiated onto.
public enum SecureMessagingAlgorithm: Sendable, Hashable {
    case des
    case aes
}

/// Computes the MAC secure messaging uses, selected by the negotiated cipher.
public func mac(algorithm: SecureMessagingAlgorithm, key: [UInt8], msg: [UInt8]) -> [UInt8] {
    switch algorithm {
    case .des: return desMAC(key: key, msg: msg)
    case .aes: return aesMAC(key: key, msg: msg)
    }
}

/// ISO 9797-1 MAC algorithm 3 ("retail MAC") with DES, as ICAO 9303 specifies
/// for 3DES secure messaging.
///
/// `key` must be at least 16 bytes: the first eight are the CBC key, the second
/// eight the final decrypt key. Callers below this line always supply a derived
/// 16-byte KSmac; a shorter key is a programming error, and is rejected rather
/// than indexed past the end.
public func desMAC(key: [UInt8], msg: [UInt8]) -> [UInt8] {
    guard key.count >= 16 else {
        Logger.secureMessaging.error("desMAC called with a \(key.count)-byte key; 16 required")
        return []
    }
    let size = msg.count / 8
    var y: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0]
    for i in 0..<size {
        let tmp = [UInt8](msg[i * 8..<i * 8 + 8])
        y = desEncrypt(key: [UInt8](key[0..<8]), message: tmp, iv: y)
    }
    let iv: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0]
    let b = desDecrypt(key: [UInt8](key[8..<16]),
                       message: y,
                       iv: iv,
                       options: UInt32(kCCOptionECBMode))
    let a = desEncrypt(key: [UInt8](key[0..<8]),
                       message: b,
                       iv: iv,
                       options: UInt32(kCCOptionECBMode))
    return a
}

/// AES-CMAC, as TR-03110 specifies for AES secure messaging.
public func aesMAC(key: [UInt8], msg: [UInt8]) -> [UInt8] {
    OpenSSLUtils.generateAESCMAC(key: key, message: msg)
}
