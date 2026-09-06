//
//  OSSLParameters.swift
//  EIDKit
//
//  A safe way to build an `OSSL_PARAM` list from Swift.
//
//  WHY THIS FILE EXISTS. OpenSSL 3 replaced most of its typed setters with
//  `OSSL_PARAM` arrays, and an `OSSL_PARAM` does not own anything: it is a
//  struct of BORROWED pointers, one to the parameter's name and one to its
//  value. Written the obvious way —
//
//      OSSL_PARAM_construct_utf8_string("cipher", name, 0)
//
//  — Swift materialises a temporary C string for the literal, hands OpenSSL its
//  address, and frees it the instant the call returns. The struct is then
//  holding a dangling pointer. Nothing crashes and nothing is logged: the
//  parameter simply fails to match any name OpenSSL knows, `set_params`
//  cheerfully returns 1 because it matched nothing, and the operation fails
//  later with an EMPTY error queue.
//
//  That failure mode cost real time during the wave 2 migration, and every one
//  of the five OpenSSL families being migrated needs parameter lists. So the
//  lifetime is managed once, here, and never open-coded again.
//
//  SPDX-License-Identifier: MIT
//

import Darwin
import Foundation
import OpenSSL

/// One entry in an `OSSL_PARAM` list.
enum OSSLParameter {
    /// A UTF-8 string parameter, such as `group` or `cipher`.
    case utf8(name: String, value: String)
    /// An unsigned integer parameter, such as `pad`.
    case uint(name: String, value: UInt32)
    /// An octet-string parameter, such as an elliptic-curve point encoding.
    case octets(name: String, value: [UInt8])
    /// A bignum parameter, such as a Diffie-Hellman public value. The BIGNUM is
    /// BORROWED — it must outlive the call, and this list does not free it.
    ///
    /// OpenSSL stores bignum parameters in NATIVE byte order, not the
    /// big-endian order everything else in this library uses, which is why the
    /// value goes through `OSSL_PARAM_set_BN` rather than `BN_bn2bin`.
    case bignum(name: String, value: OpaquePointer)
}

/// Runs `body` with a NULL-terminated `OSSL_PARAM` array whose backing storage
/// is guaranteed to outlive the call.
///
/// The array is valid only for the duration of `body`. Do not let it escape —
/// OpenSSL copies what it needs out of a parameter list during `set_params`,
/// `init` or `generate`, and never retains the list itself.
func withOSSLParameters<Result>(_ entries: [OSSLParameter],
                                _ body: (UnsafeMutablePointer<OSSL_PARAM>?) -> Result) -> Result {
    var strings: [UnsafeMutablePointer<CChar>] = []
    var integers: [UnsafeMutablePointer<UInt32>] = []
    var buffers: [UnsafeMutableRawPointer] = []
    defer {
        strings.forEach { free($0) }
        integers.forEach { $0.deallocate() }
        buffers.forEach { $0.deallocate() }
    }

    /// Duplicates into storage this function owns, so the pointer survives the
    /// Swift string it came from.
    func persist(_ text: String) -> UnsafeMutablePointer<CChar>? {
        guard let copy = strdup(text) else { return nil }
        strings.append(copy)
        return copy
    }

    var params: [OSSL_PARAM] = []
    for entry in entries {
        switch entry {
        case let .utf8(name, value):
            guard let namePtr = persist(name), let valuePtr = persist(value) else {
                return body(nil)
            }
            params.append(OSSL_PARAM_construct_utf8_string(namePtr, valuePtr, 0))
        case let .uint(name, value):
            guard let namePtr = persist(name) else { return body(nil) }
            let box = UnsafeMutablePointer<UInt32>.allocate(capacity: 1)
            box.initialize(to: value)
            integers.append(box)
            params.append(OSSL_PARAM_construct_uint(namePtr, box))

        case let .octets(name, value):
            guard let namePtr = persist(name) else { return body(nil) }
            let box = UnsafeMutableRawPointer.allocate(byteCount: max(value.count, 1),
                                                       alignment: MemoryLayout<UInt8>.alignment)
            buffers.append(box)
            value.withUnsafeBytes { source in
                if let base = source.baseAddress {
                    box.copyMemory(from: base, byteCount: value.count)
                }
            }
            params.append(OSSL_PARAM_construct_octet_string(namePtr, box, value.count))

        case let .bignum(name, value):
            guard let namePtr = persist(name) else { return body(nil) }
            let width = max(Int((BN_num_bits(value) + 7) / 8), 1)
            let box = UnsafeMutableRawPointer.allocate(byteCount: width,
                                                       alignment: MemoryLayout<UInt8>.alignment)
            buffers.append(box)
            var param = OSSL_PARAM_construct_BN(namePtr,
                                                box.assumingMemoryBound(to: UInt8.self),
                                                width)
            guard OSSL_PARAM_set_BN(&param, value) == 1 else { return body(nil) }
            params.append(param)
        }
    }
    params.append(OSSL_PARAM_construct_end())

    return params.withUnsafeMutableBufferPointer { buffer in
        body(buffer.baseAddress)
    }
}

/// The OSSL_PARAM names this library uses, spelled once.
///
/// OpenSSL declares these as C preprocessor macros (`OSSL_PKEY_PARAM_GROUP_NAME`
/// and friends), which do not survive the import into Swift. They are string
/// literals in the C headers too — these are the same literals, not a
/// translation, and a typo in one is the silent no-match described above.
enum OSSLParameterName {
    /// `OSSL_MAC_PARAM_CIPHER`
    static let cipher = "cipher"
    /// `OSSL_PKEY_PARAM_GROUP_NAME`
    static let groupName = "group"
    /// `OSSL_PKEY_PARAM_PUB_KEY`
    static let publicKey = "pub"
    /// `OSSL_PKEY_PARAM_PRIV_KEY`
    static let privateKey = "priv"
    /// `OSSL_PKEY_PARAM_FFC_P`
    static let ffcP = "p"
    /// `OSSL_PKEY_PARAM_FFC_Q`
    static let ffcQ = "q"
    /// `OSSL_PKEY_PARAM_FFC_G`
    static let ffcG = "g"
    /// `OSSL_EXCHANGE_PARAM_PAD` — see `computeSharedSecret`.
    static let pad = "pad"
}

/// The `selection` bitmask `EVP_PKEY_fromdata` takes.
///
/// OpenSSL spells these as macros over `OSSL_KEYMGMT_SELECT_*`, which do not
/// survive the import into Swift. The arithmetic is written out so the value
/// can be checked against the header rather than trusted.
enum EVPKeySelection {
    private static let privateKey: Int32 = 0x01
    // spec-cite OpenSSL 3.x <openssl/evp.h> — the EVP_PKEY_*_KEY selection bits, an OpenSSL constant and not a card one.
    private static let publicKey: Int32 = 0x02
    private static let domainParameters: Int32 = 0x04
    private static let otherParameters: Int32 = 0x80

    /// `EVP_PKEY_KEY_PARAMETERS` — domain and other parameters.
    static let keyParameters = domainParameters | otherParameters
    /// `EVP_PKEY_PUBLIC_KEY` — the parameters plus the public component.
    static let publicKeyAndParameters = keyParameters | publicKey
    /// `EVP_PKEY_KEYPAIR` — everything.
    static let keyPair = publicKeyAndParameters | privateKey
}
