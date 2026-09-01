//
//  PACEMapping.swift
//  EIDKit
//
//  PACE Generic Mapping, and the key and token encodings around it.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/PACEHandler.swift. See NOTICE.
//
//  SPLIT OUT OF PACEHandler.swift, and not only for length. EVERY DEPRECATED
//  OPENSSL CALL LEFT IN THIS LIBRARY IS IN THIS FILE, which makes the retention
//  auditable in one place instead of scattered through the ceremony.
//
//  They are here because Generic Mapping REPLACES THE GENERATOR of the domain
//  parameters — G' = s.G + H over a curve, g' = g^s . H mod p over a finite
//  field — and then has to hand the modified group onward as an EVP_PKEY.
//  OpenSSL 3 has no OSSL_PARAM route to a group whose generator is not one of
//  the named ones: EVP_PKEY_fromdata with explicit curve parameters works only
//  for groups built by EC_GROUP_new_curve_GFp and silently drops the
//  named-curve encoding that TR-03110 makes the default for Brainpool. The only
//  carrier for a custom-generator group is an EC_KEY or a DH, so those stay.
//
//  EC_POINT_* and EC_GROUP_* are NOT deprecated in OpenSSL 3 and are the right
//  tools for the arithmetic itself. What is deprecated here is only the
//  plumbing that moves a modified group into and out of an EVP_PKEY.
//
//  Each retention carries a comment naming the API considered and why it does
//  not fit. GenericMappingTests and DHGenericMappingTests recompute both mapped
//  generators from the specification and assert them.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import OpenSSL
import CryptoTokenKit

extension PACEHandler {

    /// Diffie-Hellman Generic Mapping: g' = g^s · H mod p.
    ///
    /// RETAINED DEPRECATIONS, and the reason for each.
    ///
    /// `DH_compute_key` — considered `EVP_PKEY_derive`, and rejected. H is
    /// wanted as a BIGNUM for the modular arithmetic below, not as a padded
    /// octet string, and building a full peer EVP_PKEY to get it would be more
    /// machinery for less clarity. The length it returns IS used here; see the
    /// comment at the call.
    ///
    /// `DHparams_dup`, `DH_get0_pqg`, `DH_set0_pqg`, `EVP_PKEY_set1_DH` —
    /// considered `EVP_PKEY_fromdata` with `OSSL_PKEY_PARAM_FFC_P`, `_Q` and
    /// `_G`, and rejected. Those parameters describe a group, but OpenSSL 3
    /// accepts a caller-supplied generator only for groups it can also name,
    /// and this generator is by construction not one of them. There is no
    /// OSSL_PARAM route to "the RFC 5114 group, but with a different g". The
    /// only carrier is a `DH` structure.
    ///
    /// The arithmetic itself is `BN_mod_exp` and `BN_mod_mul`, which are not
    /// deprecated. DHGenericMappingTests recomputes g' from TR-03110 §3.4.1
    /// and compares, including a deliberately short H.
    func doDHMappingAgreement(mappingKey: OpaquePointer,
                              cardPublicKeyData: [UInt8],
                              nonce: OpaquePointer) throws(CardError) -> OpaquePointer {
        guard let dhMappingKey = EVP_PKEY_get1_DH(mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the DH mapping key")
        }

        let bn = BN_bin2bn(cardPublicKeyData, Int32(cardPublicKeyData.count), nil)
        defer { BN_free(bn) }

        // THE SAME LENGTH BUG THAT AFFLICTED computeSharedSecret, IN ITS SECOND
        // HOME. DH_compute_key writes the shared secret with no leading zero
        // bytes and RETURNS how many it wrote. The source discarded that
        // return value and converted the whole DH_size buffer, so whenever the
        // secret was short the trailing zeros were read as significant and H
        // came out multiplied by a power of 256. That is roughly one run in
        // 256, and it produces a mapped generator neither party agrees on.
        //
        // Here H is only ever a BIGNUM, so the stripping itself is harmless —
        // taking the returned length is exactly right, and no padding is
        // needed.
        var secret = [UInt8](repeating: 0, count: Int(DH_size(dhMappingKey)))
        let secretLength = DH_compute_key(&secret, bn, dhMappingKey)
        guard secretLength > 0, Int(secretLength) <= secret.count else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to compute the DH mapping secret")
        }

        let bnH = BN_bin2bn(secret, secretLength, nil)
        defer { BN_clear_free(bnH) }

        guard let ephemeralKey = DHparams_dup(dhMappingKey) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to initialise ephemeral parameters from the DH mapping key")
        }
        defer { DH_free(ephemeralKey) }

        var p: OpaquePointer?
        var q: OpaquePointer?
        var g: OpaquePointer?
        DH_get0_pqg(dhMappingKey, &p, &q, &g)

        guard let bnG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(bnG) }
        guard let newG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(newG) }

        // bnG  = g^nonce mod p
        // newG = bnG · h mod p
        let bnCtx = BN_CTX_new()
        defer { BN_CTX_free(bnCtx) }
        guard BN_mod_exp(bnG, g, nonce, p, bnCtx) == 1,
              BN_mod_mul(newG, bnG, bnH, p, bnCtx) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to generate the mapped parameters")
        }
        guard DH_set0_pqg(ephemeralKey, BN_dup(p), BN_dup(q), BN_dup(newG)) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to set the DH p, q and g parameters")
        }

        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        guard EVP_PKEY_set1_DH(ephemeralParams, ephemeralKey) == 1 else {
            EVP_PKEY_free(ephemeralParams)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to set the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// Elliptic-curve Generic Mapping: G' = s·G + H.
    ///
    /// `EC_POINT_*` and `EC_GROUP_*` are NOT deprecated in OpenSSL 3 and there
    /// is no EVP-level equivalent for this point arithmetic. They stay, and so
    /// does `EC_GROUP_set_generator`, which is the whole point of the step.
    ///
    /// RETAINED DEPRECATIONS: `EVP_PKEY_get1_EC_KEY`, `EC_KEY_dup`,
    /// `EC_KEY_set_group` and `EVP_PKEY_set1_EC_KEY` — considered
    /// `EVP_PKEY_fromdata` with explicit curve parameters
    /// (`OSSL_PKEY_PARAM_EC_P`, `_A`, `_B`, `_GENERATOR`, …) and rejected: that
    /// path builds only `EC_GROUP_new_curve_GFp` groups and drops the
    /// named-curve encoding, which TR-03110 makes the default for Brainpool.
    /// The only carrier for a group whose generator was replaced is an
    /// `EC_KEY`. Substituting here would mangle the algorithm to escape a
    /// deprecation, which the war council forbids.
    ///
    /// GenericMappingTests recomputes G' = s·G + H from the specification and
    /// asserts both that it is installed and that it is NOT the curve's
    /// standard generator.
    func doECDHMappingAgreement(mappingKey: OpaquePointer,
                                cardPublicKeyData: [UInt8],
                                nonce: OpaquePointer) throws(CardError) -> OpaquePointer {
        let ecMappingKey = EVP_PKEY_get1_EC_KEY(mappingKey)
        defer { EC_KEY_free(ecMappingKey) }
        guard let group = EC_GROUP_dup(EC_KEY_get0_group(ecMappingKey)) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the EC group")
        }
        defer { EC_GROUP_free(group) }

        guard let order = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate the order bignum")
        }
        defer { BN_free(order) }
        guard let cofactor = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate the cofactor bignum")
        }
        defer { BN_free(cofactor) }

        guard EC_GROUP_get_order(group, order, nil) == 1 ||
              EC_GROUP_get_cofactor(group, cofactor, nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to read the order or cofactor from the group")
        }

        // The shared secret is needed as an EC_POINT, not as the truncated
        // octet string EVP_PKEY_derive returns for this curve.
        guard let sharedSecretMappingPoint = computeECDHMappingKeyPoint(privateKey: mappingKey,
                                                                        inputKey: cardPublicKeyData) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "failed to compute the shared secret mapping point")
        }
        defer { EC_POINT_free(sharedSecretMappingPoint) }

        guard let newGenerator = EC_POINT_new(group) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the mapped generator point")
        }
        defer { EC_POINT_free(newGenerator) }

        // G' = (G · nonce) + (H · 1)
        guard EC_POINT_mul(group, newGenerator, nonce, sharedSecretMappingPoint, BN_value_one(), nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to map the nonce to a new generator")
        }

        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        let ephemeralKey = EC_KEY_dup(ecMappingKey)
        defer { EC_KEY_free(ephemeralKey) }

        guard EVP_PKEY_set1_EC_KEY(ephemeralParams, ephemeralKey) == 1,
              EC_GROUP_set_generator(group, newGenerator, order, cofactor) == 1,
              EC_GROUP_check(group, nil) == 1,
              EC_KEY_set_group(ephemeralKey, group) == 1 else {
            EVP_PKEY_free(ephemeralParams)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to configure the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// Generates an eight-byte authentication token over an encoded public key.
    func generateAuthenticationToken(publicKey: OpaquePointer, macKey: [UInt8]) throws(CardError) -> [UInt8] {
        var encodedPublicKeyData = try encodePublicKey(oid: paceOID, key: publicKey)
        if cipherAlg == "DESede" {
            encodedPublicKeyData = pad(encodedPublicKeyData, blockSize: 8)
        }
        let maccedPublicKeyDataObject = mac(algorithm: cipherAlg == "DESede" ? .des : .aes,
                                            key: macKey,
                                            msg: encodedPublicKeyData)
        guard maccedPublicKeyDataObject.count >= 8 else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "authentication token is shorter than 8 bytes")
        }
        return [UInt8](maccedPublicKeyDataObject[0..<8])
    }

    /// Encodes a public key as the TLV structure TR-SAC 1.01 §4.5.1–4.5.2 defines.
    func encodePublicKey(oid: String, key: OpaquePointer) throws(CardError) -> [UInt8] {
        let encodedOid = oidToBytes(oid: oid, replaceTag: false)
        guard let pubKeyData = OpenSSLUtils.getPublicKeyData(from: key) else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "unable to read the public key data")
        }
        let keyType = EVP_PKEY_get_base_id(key)
        let tag: TKTLVTag = (keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX) ? 0x84 : 0x86
        guard let encOid = TKBERTLVRecord(from: Data(encodedOid)) else {
            throw CardError.invalidASN1Value(expectedTag: nil)
        }
        let encPub = TKBERTLVRecord(tag: tag, value: Data(pubKeyData))
        let record = TKBERTLVRecord(tag: 0x7F49, records: [encOid, encPub])
        return [UInt8](record.data)
    }

    /// Derives the PACE password key from the credential octets.
    func createPaceKey(fromKey key: String) throws(CardError) -> [UInt8] {
        let keyBytes: [UInt8] = Array(key.utf8)
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: keyBytes,
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       mode: .pace)
    }

    /// Derives the PACE password key from an MRZ key, which is hashed first.
    ///
    /// Retained for completeness of the TR-03110 password set; the eID
    /// operations in this library use `createPaceKey(fromKey:)`.
    func createPaceKey(fromMRZ mrzKey: String) throws(CardError) -> [UInt8] {
        let hash = calcSHA1Hash(Array(mrzKey.utf8))
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: hash,
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       nonce: nil,
                                       mode: .pace,
                                       paceKeyReference: paceKeyReference)
    }

    /// Multiplies a private key by a peer public key to obtain a new EC point.
    ///
    /// The result must be a POINT, not an octet string. `EVP_PKEY_derive`
    /// returns only the x-coordinate of the shared point and discards the y —
    /// which is the standard ECDH secret, and useless here, because Generic
    /// Mapping needs H itself to add to s.G. That is why this is not a call to
    /// `computeSharedSecret`, and why `EC_POINT_mul` stays: OpenSSL 3 does not
    /// deprecate it and offers no EVP-level equivalent.
    ///
    /// MIGRATED, partially: the private scalar and the curve now come out
    /// through `EVP_PKEY_get_bn_param` and `EC_GROUP_new_by_curve_name` rather
    /// than `EVP_PKEY_get1_EC_KEY` and the `EC_KEY_get0_*` accessors. The
    /// mapping key is always on a NAMED curve — the generator is not replaced
    /// until after this runs — so rebuilding the group from its name is exact.
    func computeECDHMappingKeyPoint(privateKey: OpaquePointer, inputKey: [UInt8]) -> OpaquePointer? {
        guard let name = OpenSSLUtils.groupName(of: privateKey) else { return nil }
        let nid = OBJ_txt2nid(name)
        guard nid != NID_undef, let group = EC_GROUP_new_by_curve_name(nid) else { return nil }
        defer { EC_GROUP_free(group) }

        var scalar: OpaquePointer?
        guard EVP_PKEY_get_bn_param(privateKey, OSSLParameterName.privateKey, &scalar) == 1,
              let scalar else {
            Logger.pace.error("unable to read the mapping private key")
            return nil
        }
        defer { BN_clear_free(scalar) }

        guard let ecp = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(ecp) }
        guard EC_POINT_oct2point(group, ecp, inputKey, inputKey.count, nil) != 0 else { return nil }
        guard let output = EC_POINT_new(group) else { return nil }
        guard EC_POINT_mul(group, output, nil, ecp, scalar, nil) == 1 else {
            EC_POINT_free(output)
            return nil
        }
        return output
    }
}
