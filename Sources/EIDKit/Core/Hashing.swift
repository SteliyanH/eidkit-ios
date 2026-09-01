//
//  Hashing.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  TRANSPLANTED. Digest selection feeds PACE key derivation and challenge
//  hashing; the algorithm names are the Java mnemonics BSI TR-03110 and the
//  card's own EF.CardAccess speak, so they are matched case-insensitively
//  exactly as the source did.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import CommonCrypto
import CryptoKit

/// The digest algorithms EIDKit can compute, named as they appear in
/// TR-03110 / ICAO 9303 derivations.
public enum HashAlgorithm: String, Sendable, CaseIterable {
    case sha1
    case sha256
    case sha384
    case sha512

    /// Accepts both the bare (`"SHA256"`) and hyphenated (`"SHA-256"`)
    /// spellings the specifications use interchangeably.
    public init?(specName: String) {
        let normalised = specName.lowercased().replacingOccurrences(of: "-", with: "")
        guard let value = HashAlgorithm(rawValue: normalised) else { return nil }
        self = value
    }

    func makeHasher() -> any HashFunction {
        switch self {
        case .sha1: return Insecure.SHA1()
        case .sha256: return SHA256()
        case .sha384: return SHA384()
        case .sha512: return SHA512()
        }
    }
}

/// Hashes a sequence of data elements with the named algorithm.
public func calcHash(dataElements: [Data], algorithm: HashAlgorithm) -> [UInt8] {
    var hasher = algorithm.makeHasher()
    for element in dataElements {
        hasher.update(data: element)
    }
    return Array(hasher.finalize())
}

/// Hashes `data` with the algorithm named by `hashAlgorithm`.
///
/// SHA-224 has no CryptoKit equivalent and stays on CommonCrypto.
public func calcHash(data: [UInt8], hashAlgorithm: String) throws(CardError) -> [UInt8] {
    let normalised = hashAlgorithm.lowercased().replacingOccurrences(of: "-", with: "")
    if normalised == "sha224" {
        return calcSHA224Hash(data)
    }
    guard let algorithm = HashAlgorithm(specName: hashAlgorithm) else {
        throw CardError.unsupportedDigestAlgorithm(hashAlgorithm)
    }
    return calcHash(dataElements: [Data(data)], algorithm: algorithm)
}

public func calcSHA1Hash(_ data: [UInt8]) -> [UInt8] {
    calcHash(dataElements: [Data(data)], algorithm: .sha1)
}

public func calcSHA256Hash(_ data: [UInt8]) -> [UInt8] {
    calcHash(dataElements: [Data(data)], algorithm: .sha256)
}

public func calcSHA384Hash(_ data: [UInt8]) -> [UInt8] {
    calcHash(dataElements: [Data(data)], algorithm: .sha384)
}

public func calcSHA512Hash(_ data: [UInt8]) -> [UInt8] {
    calcHash(dataElements: [Data(data)], algorithm: .sha512)
}

public func calcSHA224Hash(_ data: [UInt8]) -> [UInt8] {
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA224_DIGEST_LENGTH))
    data.withUnsafeBytes {
        _ = CC_SHA224($0.baseAddress, CC_LONG(data.count), &digest)
    }
    return digest
}
