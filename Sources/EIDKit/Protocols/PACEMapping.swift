//
//  PACEMapping.swift
//  EIDKit
//
//  PACE Generic Mapping, and the key and token encodings around it.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/PACEHandler.swift. See NOTICE.
//
//  SPLIT OUT OF PACEHandler.swift, and not only for length. THIS FILE IS NOT
//  THE ONLY HOME OF THE RETAINED DEPRECATIONS, and an earlier version of this
//  header said it was. It carries SIX of the thirteen entries in
//  tools/openssl-deprecation-allowlist.txt; the other SEVEN are in
//  PACEHandler.swift's generateEphemeralKeyPair, which builds the ephemeral key
//  pair over the group this file maps and needs the same EC_KEY carrier for the
//  same reason. The allowlist, which the deprecations gate checks against the
//  tree on every run, is the authoritative list — nine distinct EC_KEY-family
//  symbols, each with its retention rationale at its own call site. A header
//  that claims to hold all of them is how the next reader misses one.
//
//  The six in this file are here because Generic Mapping REPLACES THE GENERATOR
//  of the domain parameters — G' = s.G + H over a curve, g' = g^s . H mod p
//  over a finite field — and must then hand the modified group onward as an
//  EVP_PKEY.
//
//  THE TWO HALVES OF THIS FILE ANSWER THAT DIFFERENTLY, and the difference is
//  the whole point.
//
//  ELLIPTIC CURVE — still deprecated. EVP_PKEY_fromdata with explicit curve
//  parameters builds only groups made by EC_GROUP_new_curve_GFp and silently
//  drops the named-curve encoding that TR-03110 makes the default for
//  Brainpool; EVP_PKEY_keygen over mapped parameters was MEASURED to restore
//  the curve's STANDARD generator and discard the mapped one. The only carrier
//  for a custom-generator curve is an EC_KEY, so EC_KEY stays.
//
//  FINITE FIELD — migrated, and the earlier note claiming it could not be was
//  WRONG. It reasoned by analogy from the curve case: "OpenSSL 3 accepts a
//  caller-supplied generator only for groups it can also name." MEASURED on
//  3.6.3, the finite-field keymgmt does nothing of the kind — explicit p, q
//  and g go in, come back identical, and survive key generation. A curve's
//  domain parameters carry an encoding that matters; finite-field parameters
//  are three integers. doDHMappingAgreement now holds no deprecated call.
//
//  EC_POINT_* and EC_GROUP_* are NOT deprecated in OpenSSL 3 and are the right
//  tools for the arithmetic itself. What is deprecated here is only the
//  plumbing that moves a modified CURVE into and out of an EVP_PKEY.
//
//  Each retention carries a comment naming the API considered and why it does
//  not fit. GenericMappingTests and DHGenericMappingTests recompute both mapped
//  generators from the specification and assert them, and the finite-field one
//  is additionally pinned byte for byte against its pre-migration output.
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
    /// FULLY MIGRATED. Nothing deprecated is left in this function.
    ///
    ///   - `EVP_PKEY_get1_DH` + `DH_get0_pqg` -> `EVP_PKEY_todata`
    ///   - `DH_size` + `DH_compute_key`        -> `EVP_PKEY_derive`, padded
    ///   - `DHparams_dup` + `DH_set0_pqg` + `EVP_PKEY_set1_DH` + `DH_free`
    ///                                         -> `EVP_PKEY_fromdata`
    ///
    /// THE PREVIOUS COUNCIL RETAINED ALL OF THESE, AND ITS REASON WAS WRONG.
    /// The note read: OpenSSL 3 "accepts a caller-supplied generator only for
    /// groups it can also name", so a mapped group could only be carried by a
    /// raw `DH` structure. That is true of ELLIPTIC CURVES, where
    /// `EVP_PKEY_fromdata` rebuilds the group from its name and silently
    /// restores the standard generator — measured, and the reason the
    /// elliptic-curve half of this file is still deprecated. It was assumed to
    /// be true of finite fields by analogy. It is not. Measured on OpenSSL
    /// 3.6.3: `EVP_PKEY_fromdata` on `DHX` stores explicit `p`, `q` and `g`
    /// exactly as given, reads them back identical, and `EVP_PKEY_generate`
    /// over them keeps the caller's generator. See
    /// `OpenSSLUtils.finiteFieldKey`.
    ///
    /// A curve's domain parameters carry a named-curve encoding that TR-03110
    /// makes the default for Brainpool; finite-field parameters are three
    /// integers and nothing else. The analogy was the error.
    ///
    /// THE ZERO-STRIPPING HAZARD, in its second home. `DH_compute_key` writes
    /// the mapping secret with no leading zero bytes and RETURNS how many it
    /// wrote; the original source discarded that length and converted the whole
    /// `DH_size` buffer, so a short secret was read as H multiplied by a power
    /// of 256 — about one run in 256, and a mapped generator neither party
    /// agrees on. `EVP_PKEY_derive` strips exactly the same way unless
    /// `OSSL_EXCHANGE_PARAM_PAD` is set, so the naive substitution REPRODUCES
    /// the bug rather than removing it. `computeSharedSecret` sets the pad, and
    /// this function goes through it for that reason and no other.
    ///
    /// H is wanted as a BIGNUM, and `BN_bin2bn` reads leading zeros and the
    /// absence of them to the same value — so the padded and the stripped
    /// octet strings give the IDENTICAL H, and that is why the substitution is
    /// byte-exact. It is not a reason to leave the pad off: an octet string
    /// whose length depends on its value is a hazard waiting for the next
    /// caller.
    ///
    /// The arithmetic itself is `BN_mod_exp` and `BN_mod_mul`, which are not
    /// deprecated and are unchanged. `DHGenericMappingTests` recomputes g' from
    /// TR-03110 §3.4.1, pins it against the pre-migration bytes, and does both
    /// with a searched-for short H in every one of the three RFC 5114 groups.
    func doDHMappingAgreement(mappingKey: OpaquePointer,
                              cardPublicKeyData: [UInt8],
                              nonce: OpaquePointer) throws(CardError) -> OpaquePointer {
        guard let typeName = OpenSSLUtils.finiteFieldTypeName(of: mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "the mapping key is not a finite-field key")
        }
        guard let group = OpenSSLUtils.finiteFieldParameters(of: mappingKey) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the DH mapping key")
        }
        defer {
            BN_free(group.p)
            if let q = group.q { BN_free(q) }
            BN_free(group.g)
        }

        let bnH = try mappingSecret(mappingKey: mappingKey,
                                    typeName: typeName,
                                    group: group,
                                    cardPublicKeyData: cardPublicKeyData)
        defer { BN_clear_free(bnH) }

        // ONE ALLOCATION PER GUARD, EACH WITH ITS CLEANUP ON THE NEXT LINE.
        // These three shared a single guard and a single cleanup block, which
        // leaks: a guard with several bindings stops at the FIRST nil, so a
        // failure of the second or third allocation left the ones already made
        // with no owner and never reached the block that would have freed them.
        guard let bnG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(bnG) }
        guard let newG = BN_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum")
        }
        defer { BN_free(newG) }
        guard let bnCtx = BN_CTX_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate a bignum context")
        }
        defer { BN_CTX_free(bnCtx) }

        // bnG  = g^nonce mod p
        // newG = bnG · H mod p
        guard BN_mod_exp(bnG, group.g, nonce, group.p, bnCtx) == 1,
              BN_mod_mul(newG, bnG, bnH, group.p, bnCtx) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to generate the mapped parameters")
        }

        // p and q are carried over unchanged; ONLY g moves. The mapped key has
        // no group NAME, which is right — a mapped group is not a named one.
        guard let ephemeralParams = OpenSSLUtils.finiteFieldKey(typeName: typeName,
                                                                p: group.p,
                                                                q: group.q,
                                                                g: newG,
                                                                publicValue: nil) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// H, the mapping shared secret, as a BIGNUM.
    ///
    /// The peer key is built from the mapping key's OWN `p`, `q` and `g` rather
    /// than from a group name, because the mapping key may carry explicit
    /// parameters and no name at all. Its type name must match the private
    /// key's: `EVP_PKEY_derive_set_peer` was MEASURED to reject a `DH` peer
    /// against a `DHX` private key outright.
    private func mappingSecret(mappingKey: OpaquePointer,
                               typeName: String,
                               group: (p: OpaquePointer, q: OpaquePointer?, g: OpaquePointer),
                               cardPublicKeyData: [UInt8]) throws(CardError) -> OpaquePointer {
        guard let cardPublicValue = BN_bin2bn(cardPublicKeyData, Int32(cardPublicKeyData.count), nil) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the card's mapping public key")
        }
        defer { BN_free(cardPublicValue) }

        guard let cardKey = OpenSSLUtils.finiteFieldKey(typeName: typeName,
                                                        p: group.p,
                                                        q: group.q,
                                                        g: group.g,
                                                        publicValue: cardPublicValue) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to build the card's mapping public key")
        }
        defer { EVP_PKEY_free(cardKey) }

        // Padded, by way of computeSharedSecret. See the note above.
        let secret = OpenSSLUtils.computeSharedSecret(privateKeyPair: mappingKey, publicKey: cardKey)
        guard !secret.isEmpty else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to compute the DH mapping secret")
        }
        guard let bnH = BN_bin2bn(secret, Int32(secret.count), nil) else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to read the DH mapping secret")
        }
        return bnH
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

        let ephemeralKey = EC_KEY_dup(ecMappingKey)
        defer { EC_KEY_free(ephemeralKey) }

        // ORDER MATTERS HERE. `ephemeralParams` is the one allocation in this
        // function whose cleanup cannot be a `defer` — it is the return value —
        // so nothing fallible may stand between making it and the guard that
        // frees it on failure. The EC_KEY_dup above used to sit in that gap.
        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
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
        // spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic authentication data object tags.
        let tag: TKTLVTag = (keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX) ? 0x84 : 0x86
        guard let encOid = TKBERTLVRecord(from: Data(encodedOid)) else {
            throw CardError.invalidASN1Value(expectedTag: nil)
        }
        let encPub = TKBERTLVRecord(tag: tag, value: Data(pubKeyData))
        let record = TKBERTLVRecord(tag: 0x7F49, records: [encOid, encPub])
        return [UInt8](record.data)
    }

    // spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic authentication data object tags.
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
