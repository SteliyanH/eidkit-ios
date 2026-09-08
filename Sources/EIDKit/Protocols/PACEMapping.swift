//
//  PACEMapping.swift
//  EIDKit
//
//  PACE Generic Mapping, and the encodings the ceremony wraps around it.
//
//  spec-cite BSI TR-03110 part 3 3.4.1 — Generic Mapping. The nonce the chip
//  sends is mapped onto FRESH DOMAIN PARAMETERS whose generator both parties
//  derive but neither chooses:
//
//        elliptic curve      G' = s.G + H
//        finite field        g' = g^s . H  mod p
//
//  where s is the decrypted nonce and H is the shared secret of an anonymous
//  Diffie-Hellman exchange run for this purpose alone.
//
//  REIMPLEMENTED FROM THE SPECIFICATION, 2026-09-07. The arithmetic is
//  unchanged and was already right — the corpus pins the mapped generator on
//  BrainpoolP256r1 against the published worked example and on NIST P-256
//  against BouncyCastle, and both still pass — but the file now states each
//  step as the clause states it, and two things that were wrong on their own
//  terms are fixed. See `doECDHMappingAgreement`.
//
//  WHY DEPRECATED OpenSSL CALLS SURVIVE HERE, AND ONLY HERE. Generic Mapping
//  REPLACES THE GENERATOR of a set of domain parameters, and then has to hand
//  the result onward as an `EVP_PKEY`. The two halves of this file answer that
//  differently and the difference is the point:
//
//    ELLIPTIC CURVE — still deprecated. `EVP_PKEY_fromdata` with explicit curve
//    parameters builds only groups made by `EC_GROUP_new_curve_GFp` and drops
//    the named-curve encoding TR-03110 makes the default for Brainpool;
//    `EVP_PKEY_keygen` over mapped parameters was MEASURED to restore the
//    curve's standard generator and discard the mapped one. The only carrier
//    for a custom-generator curve is an `EC_KEY`, so `EC_KEY` stays.
//
//    FINITE FIELD — migrated. Measured on OpenSSL 3.6.3: explicit p, q and g go
//    into `EVP_PKEY_fromdata` on `DHX`, come back identical, and survive key
//    generation. A curve's domain parameters carry an encoding that matters;
//    finite-field parameters are three integers. `doDHMappingAgreement` holds
//    no deprecated call.
//
//  `EC_POINT_*` and `EC_GROUP_*` are NOT deprecated in OpenSSL 3 and are the
//  right tools for the arithmetic itself. What is deprecated here is only the
//  plumbing that moves a modified CURVE into and out of an `EVP_PKEY`. The
//  authoritative list of retained deprecations is
//  tools/openssl-deprecation-allowlist.txt, which the deprecations gate checks
//  against this tree on every run; each retention carries its rationale at its
//  own call site.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE, conservatively: this file's history contains derived
//  code, and reimplementing it does not retroactively clear the record.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import OpenSSL
import CryptoTokenKit

extension PACEHandler {

    // MARK: - Generic Mapping over a finite field

    /// g' = g^s · H mod p.
    ///
    /// spec-cite BSI TR-03110 part 3 3.4.1 — the finite-field Generic Mapping.
    /// The modulus p and, where present, the subgroup order q are carried over
    /// UNCHANGED; only the generator moves. The mapped group has no NAME, which
    /// is correct: a mapped group is not a named one.
    ///
    /// THE ZERO-STRIPPING HAZARD LIVES HERE. `DH_compute_key` writes the mapping
    /// secret with no leading zero octets and returns how many it wrote; the
    /// original code discarded that length and converted the whole `DH_size`
    /// buffer, so a short secret was read as H multiplied by a power of 256 —
    /// about one run in 256, and a mapped generator neither party agrees on.
    /// `EVP_PKEY_derive` strips exactly the same way unless
    /// `OSSL_EXCHANGE_PARAM_PAD` is set, so a naive substitution REPRODUCES the
    /// bug rather than removing it. `computeSharedSecret` sets the pad, and this
    /// function goes through it for that reason and no other.
    ///
    /// H is wanted as a BIGNUM, and `BN_bin2bn` reads leading zeros and their
    /// absence to the same value — so padded and stripped octet strings give the
    /// IDENTICAL H, which is why the substitution is byte-exact. That is not a
    /// reason to leave the pad off: an octet string whose LENGTH depends on its
    /// VALUE is a hazard waiting for the next caller.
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

        // H — the anonymous Diffie-Hellman secret, as a BIGNUM.
        let bnH = try mappingSecret(mappingKey: mappingKey,
                                    typeName: typeName,
                                    group: group,
                                    cardPublicKeyData: cardPublicKeyData)
        defer { BN_clear_free(bnH) }

        // ONE ALLOCATION PER GUARD, EACH WITH ITS CLEANUP ON THE NEXT LINE.
        // These three shared a single guard and a single cleanup block, which
        // leaks: a guard with several bindings stops at the FIRST nil, so a
        // failure of the second or third left the ones already made with no
        // owner and never reached the block that would have freed them.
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

        // The mapping itself, in the clause's two steps:
        //   bnG  = g^s mod p
        //   newG = bnG · H mod p
        // `BN_mod_exp` and `BN_mod_mul` are not deprecated and are unchanged.
        guard BN_mod_exp(bnG, group.g, nonce, group.p, bnCtx) == 1,
              BN_mod_mul(newG, bnG, bnH, group.p, bnCtx) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to generate the mapped parameters")
        }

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
    /// spec-cite BSI TR-03110 part 3 3.4.1 — H is the shared secret of an
    /// anonymous Diffie-Hellman key agreement between the terminal's mapping key
    /// and the chip's mapping public key.
    ///
    /// The peer key is built from the mapping key's OWN p, q and g rather than
    /// from a group name, because the mapping key may carry explicit parameters
    /// and no name at all. Its type name must match the private key's:
    /// `EVP_PKEY_derive_set_peer` was MEASURED to reject a `DH` peer against a
    /// `DHX` private key outright.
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

    // MARK: - Generic Mapping over an elliptic curve

    /// G' = s·G + H.
    ///
    /// spec-cite BSI TR-03110 part 3 3.4.1 — the elliptic-curve Generic Mapping.
    /// The curve's field, coefficients, order and cofactor are carried over
    /// UNCHANGED; only the base point moves. The result is a set of DOMAIN
    /// PARAMETERS, not a key.
    ///
    /// RETAINED DEPRECATIONS: `EVP_PKEY_get1_EC_KEY`, `EC_KEY_set_group` and
    /// `EVP_PKEY_set1_EC_KEY`. `EVP_PKEY_fromdata` with explicit curve
    /// parameters (`OSSL_PKEY_PARAM_EC_P`, `_A`, `_B`, `_GENERATOR`, …) was
    /// considered and rejected: it builds only `EC_GROUP_new_curve_GFp` groups
    /// and drops the named-curve encoding TR-03110 makes the default for
    /// Brainpool. The only carrier for a group whose generator was replaced is
    /// an `EC_KEY`. Substituting here would mangle the algorithm to escape a
    /// deprecation, which the war council forbids.
    ///
    /// TWO THINGS WERE WRONG ON THEIR OWN TERMS AND ARE FIXED HERE:
    ///
    ///  1. THE ORDER AND COFACTOR WERE READ WITH `||`, NOT `&&`. Both are
    ///     required — `EC_GROUP_set_generator` takes them together — but the
    ///     guard accepted either one succeeding. If reading the cofactor failed
    ///     while reading the order succeeded, a freshly allocated and therefore
    ///     ZERO cofactor was installed with the mapped generator, and the guard
    ///     reported nothing. Every curve this library uses has cofactor 1, so
    ///     the failure was latent rather than observed, and a latent guard that
    ///     accepts a wrong answer is not a guard.
    ///
    ///  2. THE MAPPED PARAMETERS WERE A DUPLICATE OF THE MAPPING KEY, private
    ///     scalar and all. `EC_KEY_dup(ecMappingKey)` copies the key pair, so
    ///     the mapping key's secret was copied into the object this function
    ///     RETURNS and outlived the `defer` in `doPACEStep2GM` that frees the
    ///     mapping key — it then lived until `doPACE` freed the parameters,
    ///     across two more card round trips. Nothing reads it: the only consumer
    ///     is `generateEphemeralKeyPair`, which takes the GROUP. §3.4.1 makes
    ///     the output of the mapping a set of domain parameters, and that is now
    ///     what is built — a keyless `EC_KEY` carrying the mapped group.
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

        // BOTH, not either. See note 1 above.
        guard EC_GROUP_get_order(group, order, nil) == 1,
              EC_GROUP_get_cofactor(group, cofactor, nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to read the order or cofactor from the group")
        }

        // H, as a POINT. Not the octet string `EVP_PKEY_derive` returns: that is
        // the x-coordinate alone, which is the standard ECDH secret and useless
        // here, because the mapping has to ADD H to s.G.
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

        // G' = (G · s) + (H · 1). `EC_POINT_mul` computes
        // generator*scalar + point*coefficient in one call, which is exactly the
        // shape of the clause's equation.
        guard EC_POINT_mul(group, newGenerator, nonce, sharedSecretMappingPoint, BN_value_one(), nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "failed to map the nonce to a new generator")
        }

        // Install G' in the copied group and check the result is a usable curve.
        // Everything fallible happens BEFORE `ephemeralParams` is allocated, so
        // the one allocation whose cleanup cannot be a `defer` — it is the
        // return value — has nothing between its creation and the guard that
        // frees it on failure.
        guard EC_GROUP_set_generator(group, newGenerator, order, cofactor) == 1,
              EC_GROUP_check(group, nil) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "the mapped group is not a valid curve")
        }
        guard let mappedParameters = EC_KEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the mapped parameters")
        }
        defer { EC_KEY_free(mappedParameters) }
        guard EC_KEY_set_group(mappedParameters, group) == 1 else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to install the mapped group")
        }

        guard let ephemeralParams = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to create the ephemeral parameters")
        }
        guard EVP_PKEY_set1_EC_KEY(ephemeralParams, mappedParameters) == 1 else {
            EVP_PKEY_free(ephemeralParams)
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to configure the ephemeral parameters")
        }
        return ephemeralParams
    }

    /// H = d · P — the terminal's mapping private key times the chip's mapping
    /// public point, as a POINT.
    ///
    /// spec-cite BSI TR-03110 part 3 3.4.1 — the mapping secret is a curve
    /// point, not the x-coordinate ECDH would give.
    ///
    /// The mapping key is always on a NAMED curve — the generator is not
    /// replaced until after this runs — so rebuilding the group from its name is
    /// exact. `EC_POINT_mul` is not deprecated in OpenSSL 3 and has no
    /// EVP-level equivalent.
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
        // THE POINT AT INFINITY IS NOT A PUBLIC KEY, AND `oct2point` ACCEPTS IT.
        //
        // A single 0x00 octet is its valid encoding, so the decode above
        // succeeds and the multiplication below then yields infinity as well:
        // the mapped generator becomes the identity, every key over the mapped
        // parameters is the identity, and the ceremony proceeds with a shared
        // secret both sides can compute without knowing anything. Every octet of
        // `inputKey` came off a card.
        //
        // The Android twin has always refused it — `decodePoint` rejects
        // `isInfinity` before returning — and this is the mirror. `EC_POINT_*`
        // is not deprecated in OpenSSL 3 and has no EVP-level equivalent.
        guard EC_POINT_is_at_infinity(group, ecp) == 0 else {
            Logger.pace.error("the card sent a mapping public key at infinity")
            return nil
        }
        guard let output = EC_POINT_new(group) else { return nil }
        guard EC_POINT_mul(group, output, nil, ecp, scalar, nil) == 1 else {
            EC_POINT_free(output)
            return nil
        }
        return output
    }

    // MARK: - The authentication token

    /// T = MAC(K_MAC, encoded peer public key), truncated to eight octets.
    ///
    /// spec-cite BSI TR-03110 part 3 3.4.3 — the authentication token is a
    /// message authentication code over the OTHER party's ephemeral public key,
    /// encoded as a public key data object, computed under the session checksum
    /// key and truncated to its eight leading octets.
    ///
    /// Each party MACs the key it RECEIVED, not the one it sent, which is what
    /// makes the exchange mutual: a token can only be produced by someone who
    /// holds the session key, and it can only be checked by someone who knows
    /// which key the other side sent.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.3.1 — under Triple-DES the checksum
    /// is the retail MAC, which takes a whole number of blocks, so the encoded
    /// key is padded with ISO/IEC 7816-4 padding method 2 first. AES-CMAC takes
    /// any length and is given the encoding unpadded.
    func generateAuthenticationToken(publicKey: OpaquePointer, macKey: [UInt8]) throws(CardError) -> [UInt8] {
        try generateAuthenticationToken(oid: paceOID,
                                        cipherAlgorithm: cipherAlg,
                                        publicKey: publicKey,
                                        macKey: macKey)
    }

    /// The same token, with the two negotiated parameters passed in rather than
    /// read off this handler.
    ///
    /// IDENTICAL ARITHMETIC — the overload above is now one call to this one, so
    /// there is no second implementation to drift. It exists because the token
    /// is defined over inputs, not over a handler's state: TR-03110 §3.4.3 names
    /// the protocol object identifier, the cipher, the peer's public key and the
    /// session checksum key, and every one of them is an argument here.
    ///
    /// This is also the signature the Android twin has always had, so the two
    /// files now read as translations rather than as one function and one
    /// method. What it makes possible on this platform is a simulated chip that
    /// computes ITS half of the mutual authentication with the library's own
    /// code instead of a second copy of the clause written for a test — see
    /// `PACEChip` in the test target. The parameters are the ceremony's, not a
    /// caller's to choose freely: `doPACE` reads both out of EF.CardAccess.
    func generateAuthenticationToken(oid: String,
                                     cipherAlgorithm: String,
                                     publicKey: OpaquePointer,
                                     macKey: [UInt8]) throws(CardError) -> [UInt8] {
        let usesTripleDES = cipherAlgorithm.uppercased().hasPrefix("DESEDE") || cipherAlgorithm == "3DES"
        var tokenInput = try encodePublicKey(oid: oid, key: publicKey)
        if usesTripleDES {
            tokenInput = pad(tokenInput, blockSize: 8)
        }
        let checksum = mac(algorithm: usesTripleDES ? .des : .aes, key: macKey, msg: tokenInput)
        // TRUNCATION IS ONLY VALID DOWNWARDS. A checksum shorter than eight
        // octets means none could be computed; padding one out would manufacture
        // an authentication token, and a manufactured token compared against the
        // card's is a mutual authentication that authenticates nothing.
        guard checksum.count >= 8 else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "authentication token is shorter than 8 bytes")
        }
        return [UInt8](checksum[0..<8])
    }

    /// The public key data object the authentication token is computed over.
    ///
    /// spec-cite BSI TR-03110 part 3 D.3.4 — the public key data object is
    /// tag 0x7F49 containing the protocol object identifier (tag 0x06) and the
    /// public key value. Only the OID and the key value are included when the
    /// object is used as a token input; the domain parameters are not, because
    /// both parties already agreed them.
    /// spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic
    /// authentication data object tags.
    ///
    /// The value's tag depends on the key agreement: an elliptic-curve public
    /// point is tag 0x86, a finite-field public value is tag 0x84.
    func encodePublicKey(oid: String, key: OpaquePointer) throws(CardError) -> [UInt8] {
        let encodedOid = oidToBytes(oid: oid, replaceTag: false)
        guard let pubKeyData = OpenSSLUtils.getPublicKeyData(from: key) else {
            throw CardError.paceFailed(step: .keyAgreement, reason: "unable to read the public key data")
        }
        // spec-cite BSI TR-03110 part 3 D.3 — the tag of the public key value
        // inside the public key data object, from the standard's encoding
        // tables: a finite-field public value, then an elliptic-curve point.
        let keyType = EVP_PKEY_get_base_id(key)
        let valueTag: TKTLVTag = (keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX) ? 0x84 : 0x86
        guard let encOid = TKBERTLVRecord(from: Data(encodedOid)) else {
            throw CardError.invalidASN1Value(expectedTag: nil)
        }
        let encPub = TKBERTLVRecord(tag: valueTag, value: Data(pubKeyData))
        // spec-cite BSI TR-03110 part 3 D.3.4 — the public key data object tag,
        // from the standard's encoding tables.
        let record = TKBERTLVRecord(tag: 0x7F49, records: [encOid, encPub])
        return [UInt8](record.data)
    }

    // MARK: - The password key

    /// K_pi — the key the encrypted nonce is deciphered with.
    ///
    /// spec-cite BSI TR-03110 part 3 A.2.3 — the password key is the key
    /// derivation function at counter three, over the password octets
    /// themselves. The password REFERENCE names which password is in use and
    /// does not enter the derivation.
    func createPaceKey(fromKey key: String) throws(CardError) -> [UInt8] {
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: Array(key.utf8),
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       mode: .pace)
    }

    /// K_pi from a machine-readable-zone password, which is HASHED first.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.7.2 — the MRZ password is the SHA-1
    /// digest of the concatenated document number, date of birth and date of
    /// expiry with their check digits; a CAN, PIN or PUK is used directly.
    ///
    /// Retained for completeness of the TR-03110 password set. The eID
    /// operations in this library use `createPaceKey(fromKey:)`.
    func createPaceKey(fromMRZ mrzKey: String) throws(CardError) -> [UInt8] {
        let generator = SecureMessagingSessionKeyGenerator()
        return try generator.deriveKey(keySeed: calcSHA1Hash(Array(mrzKey.utf8)),
                                       cipherAlgName: cipherAlg,
                                       keyLength: keyLength,
                                       nonce: nil,
                                       mode: .pace,
                                       paceKeyReference: paceKeyReference)
    }
}
