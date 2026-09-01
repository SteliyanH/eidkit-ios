//
//  OpenSSLTestKeys.swift
//  EIDKitTests
//
//  Builds EVP_PKEY values from FIXED scalars, so that key-handling functions
//  can be pinned to exact output bytes.
//
//  This is the only file in the test target that touches OpenSSL directly, and
//  it exists for one reason. Every key the library makes at runtime is random,
//  and a random key can only be checked for shape. A key built from a scalar
//  written down in a fixture can be checked for BYTES — which is what the proof
//  ladder's first rung requires.
//
//  It deliberately uses the low-level EC_KEY / DH constructors even though the
//  library is migrating off them. That is not an oversight: the fixture's job
//  is to produce the SAME key before and after the migration, so it must not
//  move when the library does. It is scaffolding, not shipped code.
//
//  EVERY SCALAR HERE IS INVENTED. Nothing came off a card.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL

enum OpenSSLTestKeys {

    // MARK: - Elliptic curve

    /// An EC key pair over `nid`, with the private scalar taken from hex and
    /// the public point derived from it.
    static func ecKeyPair(nid: Int32, privateScalarHex: String) -> OpaquePointer? {
        guard let ecKey = EC_KEY_new_by_curve_name(nid) else { return nil }
        defer { EC_KEY_free(ecKey) }
        guard let group = EC_KEY_get0_group(ecKey) else { return nil }

        var scalar: OpaquePointer?
        guard BN_hex2bn(&scalar, privateScalarHex) > 0, let scalar else { return nil }
        defer { BN_free(scalar) }

        guard let point = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(point) }
        guard EC_POINT_mul(group, point, scalar, nil, nil, nil) == 1,
              EC_KEY_set_private_key(ecKey, scalar) == 1,
              EC_KEY_set_public_key(ecKey, point) == 1 else { return nil }

        guard let pkey = EVP_PKEY_new() else { return nil }
        guard EVP_PKEY_set1_EC_KEY(pkey, ecKey) == 1 else {
            EVP_PKEY_free(pkey)
            return nil
        }
        return pkey
    }

    // MARK: - Diffie-Hellman

    /// The three RFC 5114 groups TR-03110 Table 6 names, by the index
    /// `PACEInfo.getParameterSpec()` returns for them.
    ///
    /// These are the values of RFC 5114 sections 2.1, 2.2 and 2.3 — a published
    /// standard, identical for every card in the world.
    static func dhGroup(index: Int) -> OpaquePointer? {
        switch index {
        case 0: return DH_get_1024_160()
        case 1: return DH_get_2048_224()
        case 2: return DH_get_2048_256()
        default: return nil
        }
    }

    /// A DH key pair in group `index`, with the private exponent taken from hex
    /// and the public value derived as `g^x mod p`.
    static func dhKeyPair(index: Int, privateHex: String) -> OpaquePointer? {
        guard let dh = dhGroup(index: index) else { return nil }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)

        var priv: OpaquePointer?
        guard BN_hex2bn(&priv, privateHex) > 0, let priv else { return nil }
        guard let pub = BN_new(), let ctx = BN_CTX_new() else {
            BN_free(priv)
            return nil
        }
        defer { BN_CTX_free(ctx) }
        guard BN_mod_exp(pub, g, priv, p, ctx) == 1 else {
            BN_free(priv)
            BN_free(pub)
            return nil
        }
        // Ownership of both bignums passes to the DH structure.
        guard DH_set0_key(dh, pub, priv) == 1 else { return nil }

        guard let pkey = EVP_PKEY_new() else { return nil }
        guard EVP_PKEY_set1_DH(pkey, dh) == 1 else {
            EVP_PKEY_free(pkey)
            return nil
        }
        return pkey
    }

    /// The `p`, `q` and `g` of a DH group, as big-endian octets. Pinning these
    /// is how the RFC 5114 named-group migration is proved: the named group
    /// must be the same group.
    static func dhGroupParameters(index: Int) -> (p: [UInt8], q: [UInt8], g: [UInt8])? {
        guard let dh = dhGroup(index: index) else { return nil }
        defer { DH_free(dh) }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        guard let p, let q, let g else { return nil }
        return (bignumToBytes(p), bignumToBytes(q), bignumToBytes(g))
    }

    /// The `p`, `q` and `g` of the DH group inside an EVP_PKEY, read through
    /// the OpenSSL 3 parameter interface rather than a `DH*` handle.
    static func dhGroupParameters(ofKey key: OpaquePointer) -> (p: [UInt8], q: [UInt8], g: [UInt8])? {
        guard let p = bignumParameter(key, OSSL_PKEY_PARAM_FFC_P),
              let q = bignumParameter(key, OSSL_PKEY_PARAM_FFC_Q),
              let g = bignumParameter(key, OSSL_PKEY_PARAM_FFC_G) else { return nil }
        return (p, q, g)
    }

    private static func bignumParameter(_ key: OpaquePointer, _ name: String) -> [UInt8]? {
        var bn: OpaquePointer?
        guard EVP_PKEY_get_bn_param(key, name, &bn) == 1, let bn else { return nil }
        defer { BN_free(bn) }
        return bignumToBytes(bn)
    }

    // MARK: - Bignums

    static func bignumToBytes(_ bn: OpaquePointer) -> [UInt8] {
        let count = Int((BN_num_bits(bn) + 7) / 8)
        guard count > 0 else { return [] }
        var out = [UInt8](repeating: 0, count: count)
        _ = BN_bn2bin(bn, &out)
        return out
    }

    static func bignum(fromHex hex: String) -> OpaquePointer? {
        var bn: OpaquePointer?
        guard BN_hex2bn(&bn, hex) > 0 else { return nil }
        return bn
    }
}

// MARK: - Hex

/// Test-side hex decoding. Strict: anything that is not an even-length run of
/// hexadecimal digits is a broken fixture and should stop the test, not decode
/// to something plausible.
func hexToBytes(_ hex: String) -> [UInt8] {
    let characters = Array(hex.filter { !$0.isWhitespace })
    precondition(characters.count % 2 == 0, "odd-length hex in fixture: \(hex.prefix(32))…")
    var out: [UInt8] = []
    out.reserveCapacity(characters.count / 2)
    var index = 0
    while index < characters.count {
        guard let byte = UInt8(String(characters[index...index + 1]), radix: 16) else {
            preconditionFailure("non-hexadecimal character in fixture: \(hex.prefix(32))…")
        }
        out.append(byte)
        index += 2
    }
    return out
}

func bytesToHex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02X", $0) }.joined()
}
