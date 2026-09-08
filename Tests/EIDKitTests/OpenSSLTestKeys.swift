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
@testable import EIDKit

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
    /// The parameter interface serves provider-native keys only, so this falls
    /// back to a `DH*` handle for the legacy key `doDHMappingAgreement` returns
    /// — which must stay legacy, because it carries a custom generator.
    static func dhGroupParameters(ofKey key: OpaquePointer) -> (p: [UInt8], q: [UInt8], g: [UInt8])? {
        if let p = bignumParameter(key, OSSL_PKEY_PARAM_FFC_P),
           let q = bignumParameter(key, OSSL_PKEY_PARAM_FFC_Q),
           let g = bignumParameter(key, OSSL_PKEY_PARAM_FFC_G) {
            return (p, q, g)
        }
        guard let dh = EVP_PKEY_get0_DH(key) else { return nil }
        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dh, &p, &q, &g)
        guard let p, let q, let g else { return nil }
        return (bignumToBytes(p), bignumToBytes(q), bignumToBytes(g))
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

// MARK: - Curve inspection

extension OpenSSLTestKeys {

    /// The GENERATOR of the group a key belongs to, as an uncompressed point.
    ///
    /// PACE Generic Mapping replaces the generator: `G' = s.G + H`. Reading it
    /// back out is the only way to tell a key generated over the MAPPED group
    /// from one generated over the curve's standard group — the two are
    /// indistinguishable by every other property, and confusing them produces a
    /// key that is well formed and useless.
    static func generatorOctets(ofKey key: OpaquePointer) -> [UInt8]? {
        guard let ecKey = EVP_PKEY_get1_EC_KEY(key) else { return nil }
        defer { EC_KEY_free(ecKey) }
        guard let group = EC_KEY_get0_group(ecKey) else { return nil }
        return pointOctets(group: group, point: EC_GROUP_get0_generator(group))
    }

    /// The standard generator of a named curve, for comparison.
    static func standardGeneratorOctets(nid: Int32) -> [UInt8]? {
        guard let group = EC_GROUP_new_by_curve_name(nid) else { return nil }
        defer { EC_GROUP_free(group) }
        return pointOctets(group: group, point: EC_GROUP_get0_generator(group))
    }

    static func pointOctets(group: OpaquePointer, point: OpaquePointer?) -> [UInt8]? {
        guard let point else { return nil }
        let width = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, nil, 0, nil)
        guard width > 0 else { return nil }
        var out = [UInt8](repeating: 0, count: width)
        guard EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, &out, width, nil) == width else {
            return nil
        }
        return out
    }

    /// Builds the exact impostor a metadata-only check cannot see: a key whose
    /// GROUP is the mapped one, but whose public point was computed over the
    /// curve's STANDARD generator.
    ///
    /// This is a NEGATIVE CONTROL. It is what a broken key generation routine
    /// produces, and any assertion that passes it is not testing what it claims
    /// to test. Nothing in the library builds keys this way.
    ///
    /// - Parameter mappedParams: a key carrying the mapped group.
    static func impostorKeyOverStandardGenerator(mappedParams: OpaquePointer,
                                                 scalarHex: String) -> OpaquePointer? {
        guard let mappedEC = EVP_PKEY_get1_EC_KEY(mappedParams) else { return nil }
        defer { EC_KEY_free(mappedEC) }
        guard let mappedGroup = EC_KEY_get0_group(mappedEC) else { return nil }

        var scalar: OpaquePointer?
        guard BN_hex2bn(&scalar, scalarHex) > 0, let scalar else { return nil }
        defer { BN_free(scalar) }

        // The public point over the STANDARD generator of the same curve.
        let nid = EC_GROUP_get_curve_name(mappedGroup)
        guard let standardGroup = EC_GROUP_new_by_curve_name(nid) else { return nil }
        defer { EC_GROUP_free(standardGroup) }
        guard let point = EC_POINT_new(standardGroup) else { return nil }
        defer { EC_POINT_free(point) }
        guard EC_POINT_mul(standardGroup, point, scalar, nil, nil, nil) == 1 else { return nil }

        // Now attach it to the MAPPED group, so the metadata lies.
        guard let forged = EC_KEY_new() else { return nil }
        defer { EC_KEY_free(forged) }
        guard EC_KEY_set_group(forged, mappedGroup) == 1,
              EC_KEY_set_private_key(forged, scalar) == 1,
              EC_KEY_set_public_key(forged, point) == 1 else {
            return nil
        }
        guard let pkey = EVP_PKEY_new() else { return nil }
        guard EVP_PKEY_set1_EC_KEY(pkey, forged) == 1 else {
            EVP_PKEY_free(pkey)
            return nil
        }
        return pkey
    }

    /// The PRIVATE SCALAR of an elliptic-curve key. The caller frees it.
    ///
    /// Needed because reading a key's group metadata proves nothing about the
    /// key: an implementation that generated the public point over the
    /// STANDARD generator and then attached mapped-group metadata would look
    /// identical. Only `Q == d.G` distinguishes them, and that needs `d`.
    static func privateScalar(ofKey key: OpaquePointer) -> OpaquePointer? {
        var scalar: OpaquePointer?
        if EVP_PKEY_get_bn_param(key, "priv", &scalar) == 1, let scalar {
            return scalar
        }
        // The parameter interface serves provider-native keys; the PACE
        // ephemeral key is deliberately legacy, because it must carry a group
        // whose generator was replaced.
        guard let ecKey = EVP_PKEY_get1_EC_KEY(key) else { return nil }
        defer { EC_KEY_free(ecKey) }
        guard let stored = EC_KEY_get0_private_key(ecKey) else { return nil }
        return BN_dup(stored)
    }

    /// `scalar . point` on the named curve, as an uncompressed point.
    ///
    /// The multiplication is by an explicit POINT, not by the group's stored
    /// generator, so the caller chooses which generator the check is made
    /// against — which is the entire point of the exercise.
    static func multiply(nid: Int32, point: [UInt8], by scalar: OpaquePointer) -> [UInt8]? {
        guard let group = EC_GROUP_new_by_curve_name(nid) else { return nil }
        defer { EC_GROUP_free(group) }
        guard let base = EC_POINT_new(group), let product = EC_POINT_new(group) else { return nil }
        defer {
            EC_POINT_free(base)
            EC_POINT_free(product)
        }
        guard EC_POINT_oct2point(group, base, point, point.count, nil) == 1 else { return nil }
        // product = 0.G + scalar.base
        guard EC_POINT_mul(group, product, nil, base, scalar, nil) == 1 else { return nil }
        return pointOctets(group: group, point: product)
    }

    /// Computes `s.G + H` independently of the implementation under test, where
    /// `G` is the curve's standard generator and `H` the mapping shared secret
    /// point. This is BSI TR-03110 §3.4.1's Generic Mapping, written out.
    static func expectedMappedGenerator(nid: Int32, nonce: [UInt8], sharedPoint: [UInt8]) -> [UInt8]? {
        guard let group = EC_GROUP_new_by_curve_name(nid) else { return nil }
        defer { EC_GROUP_free(group) }
        guard let scalar = BN_bin2bn(nonce, Int32(nonce.count), nil) else { return nil }
        defer { BN_free(scalar) }
        guard let hPoint = EC_POINT_new(group), let mapped = EC_POINT_new(group) else { return nil }
        defer {
            EC_POINT_free(hPoint)
            EC_POINT_free(mapped)
        }
        guard EC_POINT_oct2point(group, hPoint, sharedPoint, sharedPoint.count, nil) == 1 else { return nil }
        // mapped = scalar * G + 1 * H
        guard EC_POINT_mul(group, mapped, scalar, hPoint, BN_value_one(), nil) == 1 else { return nil }
        return pointOctets(group: group, point: mapped)
    }
}

/// A `PACEChannel` that answers nothing. Generic Mapping is pure arithmetic
/// once the card's mapping key is in hand, so these tests need a handler but no
/// card traffic at all.
final class SilentPACEChannel: PACEChannel {
    func setAuthenticationTemplate(oid: String, keyReference: UInt8, domainId: UInt8) async throws -> ResponseAPDU {
        throw TransportError.notConnected
    }

    func generalAuthenticate(data: [UInt8], expectedLength: Int, isLast: Bool) async throws -> ResponseAPDU {
        throw TransportError.notConnected
    }

    func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {}
}

/// Builds a synthetic EF.CardAccess advertising one PACEInfo.
///
/// SYNTHESISED, not recorded. The structure is BSI TR-03110's
/// `SecurityInfos ::= SET OF SecurityInfo` with a single
/// `PACEInfo ::= SEQUENCE { protocol OID, version INTEGER, parameterId INTEGER }`.
/// It identifies no card: the object identifier is from the specification and
/// the parameter identifier is whichever curve the test wants.
func syntheticCardAccess(oid: String, parameterId: Int) throws -> CardAccess {
    let encodedOID = OpenSSLUtils.asn1EncodeOID(oid: oid)
    let body = encodedOID + [0x02, 0x01, 0x02] + [0x02, 0x01, UInt8(parameterId)]
    let sequence = try [0x30] + toAsn1Length(body.count) + body
    let set = try [0x31] + toAsn1Length(sequence.count) + sequence
    return try CardAccess(set)
}
