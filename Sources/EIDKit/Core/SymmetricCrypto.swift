//
//  SymmetricCrypto.swift
//  EIDKit
//
//  AES, Triple-DES and single-DES primitives over CommonCrypto.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/AESEncryption.swift and siblings.
//  See NOTICE.
//
//  TRANSPLANTED, NOT REWRITTEN. Every one of these functions sits inside the
//  secure-messaging and PACE byte-flow. The bodies below are the source bodies.
//  The only edits are the lowerCamelCase names Swift convention requires, and
//  the logger the diagnostics go to. In particular the 16-byte key extension
//  (`fixedKey += key[0..<8]`) and the `return []` on a CommonCrypto failure are
//  reproduced exactly: both are observable in the derived session keys, and
//  wave 2 measures byte-parity against them.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import CommonCrypto

/// Encrypts a message using AES/CBC/NOPADDING with a specified key and initialisation vector
/// - Parameter key: Key use to encrypt
/// - Parameter message: Message to encrypt
/// - Parameter iv: Initialisation vector

public func aesEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    let dataLength = message.count
    let cryptLen = message.count + kCCBlockSizeAES128
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(key.count)
    let operation: CCOperation = CCOperation(kCCEncrypt)
    let algorithm: CCAlgorithm = CCAlgorithm(kCCAlgorithmAES)
    let options: CCOptions = CCOptions(0)
    var numBytesEncrypted = 0
    
    var cryptStatus = CCCryptorStatus(kCCSuccess)
    key.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            iv.withUnsafeBytes { ivBytes in
                cryptData.withUnsafeMutableBytes { cryptBytes in
                    cryptStatus = CCCrypt(operation,
                                          algorithm,
                                          options,
                                          keyBytes.baseAddress,
                                          keyLength,
                                          ivBytes.baseAddress,
                                          dataBytes.baseAddress,
                                          dataLength,
                                          cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                                          cryptLen,
                                          &numBytesEncrypted)
                }
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("AES Encrypt Error: \(cryptStatus)")
    }
    return []
}

/// Decrypts a message using AES/CBC/NOPADDING with a specified key and initialisation vector
/// - Parameter key: Key use to decrypt
/// - Parameter message: Message to decrypt
/// - Parameter iv: Initialisation vector

public func aesDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    var fixedKey = key
    if key.count == 16 {
        fixedKey += key[0..<8]
    }
    let data = Data(message)
    let dataLength = message.count
    let cryptLen = data.count + kCCBlockSizeAES128
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(key.count)
    let operation: CCOperation = UInt32(kCCDecrypt)
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithmAES)
    let options: CCOptions = UInt32(0)
    var numBytesEncrypted = 0
    
    let cryptStatus = fixedKey.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            cryptData.withUnsafeMutableBytes { cryptBytes in
                CCCrypt(operation,
                        algorithm,
                        options,
                        keyBytes.baseAddress,
                        keyLength,
                        iv,
                        dataBytes.baseAddress,
                        dataLength,
                        cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                        cryptLen,
                        &numBytesEncrypted)
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("AES Decrypt Error: \(cryptStatus)")
    }
    return []
}

/// Decrypts a message using AES/ECB/NOPADDING with a specified key and initialisation vector
/// - Parameter key: Key use to decrypt
/// - Parameter message: Message to decrypt
/// - Parameter iv: Initialisation vector

public func aesECBEncrypt(key: [UInt8], message: [UInt8]) -> [UInt8] {
    let dataLength = message.count
    let cryptLen = message.count + kCCBlockSizeAES128
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(key.count)
    let operation: CCOperation = CCOperation(kCCEncrypt)
    let algorithm: CCAlgorithm = CCAlgorithm(kCCAlgorithmAES)
    let options: CCOptions = CCOptions(kCCOptionECBMode)
    var numBytesEncrypted = 0
    
    let cryptStatus = key.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            cryptData.withUnsafeMutableBytes { cryptBytes in
                CCCrypt(operation,
                        algorithm,
                        options,
                        keyBytes.baseAddress,
                        keyLength,
                        nil,
                        dataBytes.baseAddress,
                        dataLength,
                        cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                        cryptLen,
                        &numBytesEncrypted)
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("aesECBEncrypt Error: \(cryptStatus)")
    }
    return []
}

/// Encrypts a message using DES3 with a specified key and initialisation vector
/// - Parameter key: Key use to encrypt
/// - Parameter message: Message to encrypt
/// - Parameter iv: Initialisation vector

public func tripleDESEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    // Fix key data - if length is 16 then take the first 98 bytes and append them to the end to make 24 bytes
    var fixedKey = key
    if key.count == 16 {
        fixedKey += key[0..<8]
    }
    let dataLength = message.count
    let cryptLen = message.count + kCCBlockSize3DES
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(kCCKeySize3DES)
    let operation: CCOperation = UInt32(kCCEncrypt)
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithm3DES)
    let options: CCOptions = UInt32(0)
    var numBytesEncrypted = 0
    
    let cryptStatus = fixedKey.withUnsafeBytes {keyBytes in
        message.withUnsafeBytes { dataBytes in
            iv.withUnsafeBytes { ivBytes in
                cryptData.withUnsafeMutableBytes { cryptBytes in
                    CCCrypt(operation,
                            algorithm,
                            options,
                            keyBytes.baseAddress,
                            keyLength,
                            ivBytes.baseAddress,
                            dataBytes.baseAddress,
                            dataLength,
                            cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                            cryptLen,
                            &numBytesEncrypted)
                }
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("Error: \(cryptStatus)")
    }
    return []
}

/// Decrypts a message using DES3 with a specified key and initialisation vector
/// - Parameter key: Key use to decrypt
/// - Parameter message: Message to decrypt
/// - Parameter iv: Initialisation vector

public func tripleDESDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8]) -> [UInt8] {
    var fixedKey = key
    if key.count == 16 {
        fixedKey += key[0..<8]
    }
    let data = Data(message)
    let dataLength = message.count
    let cryptLen = data.count + kCCBlockSize3DES
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(kCCKeySize3DES)
    let operation: CCOperation = UInt32(kCCDecrypt)
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithm3DES)
    let options: CCOptions = UInt32(0)
    var numBytesEncrypted = 0
    
    let cryptStatus = fixedKey.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            cryptData.withUnsafeMutableBytes { cryptBytes in
                CCCrypt(operation,
                        algorithm,
                        options,
                        keyBytes.baseAddress,
                        keyLength,
                        iv,
                        dataBytes.baseAddress,
                        dataLength,
                        cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                        cryptLen,
                        &numBytesEncrypted)
                
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("Error: \(cryptStatus)")
    }
    return []
}

/// Encrypts a message using DES with a specified key and initialisation vector
/// - Parameter key: Key use to encrypt
/// - Parameter message: Message to encrypt
/// - Parameter iv: Initialisation vector
/// - Parameter options: Encryption options to use

public func desEncrypt(key: [UInt8], message: [UInt8], iv: [UInt8], options: UInt32 = 0) -> [UInt8] {
    let dataLength = message.count
    let cryptLen = message.count + kCCBlockSizeDES
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(kCCKeySizeDES)
    let operation: CCOperation = UInt32(kCCEncrypt)
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithmDES)
    let options: CCOptions = options
    var numBytesEncrypted = 0
    
    let cryptStatus = key.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            iv.withUnsafeBytes { ivBytes in
                cryptData.withUnsafeMutableBytes { cryptBytes in
                    CCCrypt(operation,
                            algorithm,
                            options,
                            keyBytes.baseAddress,
                            keyLength,
                            ivBytes.baseAddress,
                            dataBytes.baseAddress,
                            dataLength,
                            cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                            cryptLen,
                            &numBytesEncrypted)
                }
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("Error: \(cryptStatus)")
    }
    return []
}

/// Decrypts a message using DES with a specified key and initialisation vector
/// - Parameter key: Key use to decrypt
/// - Parameter message: Message to decrypt
/// - Parameter iv: Initialisation vector
/// - Parameter options: Decryption options to use

public func desDecrypt(key: [UInt8], message: [UInt8], iv: [UInt8], options: UInt32 = 0) -> [UInt8] {
    let dataLength = message.count
    let cryptLen = message.count + kCCBlockSizeDES
    var cryptData = Data(count: cryptLen)
    let keyLength = size_t(kCCKeySizeDES)
    let operation: CCOperation = UInt32(kCCDecrypt)
    let algorithm: CCAlgorithm = UInt32(kCCAlgorithmDES)
    let options: CCOptions = options
    var numBytesEncrypted = 0
    
    let cryptStatus = key.withUnsafeBytes { keyBytes in
        message.withUnsafeBytes { dataBytes in
            iv.withUnsafeBytes { ivBytes in
                cryptData.withUnsafeMutableBytes { cryptBytes in
                    CCCrypt(operation,
                            algorithm,
                            options,
                            keyBytes.baseAddress,
                            keyLength,
                            nil,
                            dataBytes.baseAddress,
                            dataLength,
                            cryptBytes.bindMemory(to: UInt8.self).baseAddress,
                            cryptLen,
                            &numBytesEncrypted)
                }
            }
        }
    }
    
    if cryptStatus == kCCSuccess {
        cryptData.count = Int(numBytesEncrypted)
        return [UInt8](cryptData)
    } else {
        Logger.secureMessaging.error("Error: \(cryptStatus)")
    }
    return []
}
