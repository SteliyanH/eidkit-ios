//
//  OpenSSLUtils.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/OpenSSLUtils.swift. See NOTICE.
//
//  MIGRATED TO OPENSSL 3, behind the byte-parity harness in
//  Tests/EIDKitTests/Fixtures/crypto-parity-vectors.json. The CMAC_*, DH_*,
//  EC_KEY_* and EVP_PKEY_get1_* families are gone from this file: MAC through
//  EVP_MAC, key handling through EVP_PKEY_fromdata and the OSSL_PARAM
//  interface, key agreement through EVP_PKEY_derive.
//
//  ONE DELIBERATE DIVERGENCE from the pre-migration bytes, and it is a bug fix:
//  the Diffie-Hellman shared secret is now the fixed-length, left-zero-padded
//  value TR-03110 calls Z. See computeSharedSecret.
//
//  ONE RETAINED DEPRECATION, as a fallback only: a legacy DH key read in
//  getPublicKeyData. The reason is at the call site.
//
//  EC_POINT_* and EC_GROUP_* are NOT deprecated in OpenSSL 3 and have no
//  EVP-level equivalent for PACE Generic Mapping's point arithmetic. They stay,
//  and the rest of them live in PACEMapping.swift.
//
//  What WAS removed: the passive-authentication surface — PKCS#7 and CMS
//  parsing, master-list trust-chain verification, SOD digest checking, RSA
//  signature recovery and ECDSA verification. All of it was reachable only from
//  the passport data-group path, which this library does not have.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import OpenSSL
import SwiftASN1

/// Thin helpers over OpenSSL. Not a general-purpose wrapper — only what the
/// PACE ceremony and certificate reading need.
public enum OpenSSLUtils {

    // MARK: - Diagnostics

    /// The current OpenSSL error queue, rendered for logging.
    public static func getOpenSSLError() -> String {
        guard let out = BIO_new(BIO_s_mem()) else { return "Unknown" }
        defer { BIO_free(out) }
        ERR_print_errors(out)
        return bioToString(bio: out)
    }

    /// Reads a memory BIO out as a string.
    static func bioToString(bio: OpaquePointer) -> String {
        let len = BIO_ctrl(bio, BIO_CTRL_PENDING, 0, nil)
        guard len > 0 else { return "" }
        var buffer = [CChar](repeating: 0, count: len + 1)
        BIO_read(bio, &buffer, Int32(len))
        // Guarantee null termination; BIO_read does not add one.
        buffer[len] = 0
        return String(cString: buffer)
    }

    // MARK: - PEM

    static func x509ToPEM(x509: OpaquePointer) throws -> String {
        guard let out = BIO_new(BIO_s_mem()) else {
            throw OpenSSLError.unableToAllocate("PEM output buffer")
        }
        defer { BIO_free(out) }
        PEM_write_bio_X509(out, x509)
        return bioToString(bio: out)
    }

    static func publicKeyToPEM(pubKey: OpaquePointer) throws -> String {
        guard let out = BIO_new(BIO_s_mem()) else {
            throw OpenSSLError.unableToAllocate("PEM output buffer")
        }
        defer { BIO_free(out) }
        PEM_write_bio_PUBKEY(out, pubKey)
        return bioToString(bio: out)
    }

    // MARK: - Certificates

    /// Parses the DER bytes read out of a card certificate file.
    public static func certificate(fromCardBytes certBytes: [UInt8]) throws -> X509Wrapper {
        let pemDocument = PEMDocument(type: "CERTIFICATE", derBytes: certBytes)
        guard let pemData = pemDocument.pemString.data(using: .ascii) else {
            throw OpenSSLError.unableToReadCertificateFromCard("certificate is not ASCII-encodable as PEM")
        }
        do {
            return try certificate(fromPEM: pemData)
        } catch {
            throw OpenSSLError.unableToReadCertificateFromCard("unable to parse certificate from card bytes")
        }
    }

    /// Parses a PEM-encoded certificate.
    public static func certificate(fromPEM pemData: Data) throws -> X509Wrapper {
        let x509: OpaquePointer = try pemData.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            let bytesPtr = buffer.bindMemory(to: UInt8.self).baseAddress
            let certBio = BIO_new_mem_buf(bytesPtr, Int32(buffer.count))
            defer { BIO_free(certBio) }
            guard let rawX509 = PEM_read_bio_X509(certBio, nil, nil, nil) else {
                throw OpenSSLError.unableToReadCertificateFromPEM("unable to parse PEM data")
            }
            return rawX509
        }
        guard let wrapper = X509Wrapper(with: x509) else {
            throw OpenSSLError.unableToReadCertificateFromPEM("unable to duplicate certificate")
        }
        return wrapper
    }

    // MARK: - MAC

    /// AES-CMAC, as BSI TR-03110 specifies for AES secure messaging.
    ///
    /// MIGRATED from the deprecated CMAC_* family to EVP_MAC. This is the
    /// hottest path in the library — the DO'8E' checksum on every APDU after
    /// PACE — and the substitution is total: byte-for-byte identical output,
    /// pinned by Fixtures/crypto-parity-vectors.json and by the RFC 4493
    /// known-answer vectors.
    ///
    /// The migration also closed a silent failure. The CMAC_* version called
    /// CMAC_Init only for key lengths of 16, 24 or 32 bytes, then called
    /// CMAC_Update and CMAC_Final unconditionally — so a key of any other
    /// length ran the MAC over an uninitialised context. The guard below
    /// returns empty instead, which is what every caller already treats as
    /// failure.
    public static func generateAESCMAC(key: [UInt8], message: [UInt8]) -> [UInt8] {
        // OSSL_MAC_PARAM_CIPHER; the cipher names are OpenSSL's own.
        let cipherName: String
        switch key.count {
        case 16: cipherName = "AES-128-CBC"
        case 24: cipherName = "AES-192-CBC"
        case 32: cipherName = "AES-256-CBC"
        default:
            Logger.openSSL.error("generateAESCMAC: unsupported key length \(key.count)")
            return []
        }

        guard let algorithm = EVP_MAC_fetch(nil, "CMAC", nil) else {
            Logger.openSSL.error("EVP_MAC_fetch(CMAC): \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        defer { EVP_MAC_free(algorithm) }
        guard let ctx = EVP_MAC_CTX_new(algorithm) else {
            Logger.openSSL.error("EVP_MAC_CTX_new: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        defer { EVP_MAC_CTX_free(ctx) }

        let initialised = withOSSLParameters(
            [.utf8(name: OSSLParameterName.cipher, value: cipherName)]
        ) { params in
            EVP_MAC_init(ctx, key, key.count, params) == 1
        }
        guard initialised else {
            Logger.openSSL.error("EVP_MAC_init: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }

        guard EVP_MAC_update(ctx, message, message.count) == 1 else {
            Logger.openSSL.error("EVP_MAC_update: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }

        var mac = [UInt8](repeating: 0, count: 32)
        var macLength = 0
        guard EVP_MAC_final(ctx, &mac, &macLength, mac.count) == 1, macLength <= mac.count else {
            Logger.openSSL.error("EVP_MAC_final: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        return [UInt8](mac[0..<macLength])
    }

    // MARK: - Object identifiers

    /// DER-encodes an object identifier.
    public static func asn1EncodeOID(oid: String) -> [UInt8] {
        let obj = OBJ_txt2obj(oid.cString(using: .utf8), 1)
        let payloadLen = i2d_ASN1_OBJECT(obj, nil)
        guard payloadLen > 0 else { return [] }
        var data = [UInt8](repeating: 0, count: Int(payloadLen))
        _ = data.withUnsafeMutableBytes { ptr in
            var newPtr = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self)
            return i2d_ASN1_OBJECT(obj, &newPtr)
        }
        return data
    }

    // MARK: - Key handling

    /// Extracts the raw public key octets from an EVP_PKEY.
    ///
    /// MIGRATED off `EVP_PKEY_get0_DH` / `EVP_PKEY_get0_EC_KEY` and the
    /// `EC_KEY_*` accessors to the OpenSSL 3 parameter interface. The encodings
    /// are unchanged and pinned by the parity fixture:
    ///
    ///   - Diffie-Hellman: the public value as a big-endian integer with no
    ///     leading zero bytes, exactly as `BN_bn2bin` produced it.
    ///   - Elliptic curve: the point in the key's conversion form, which is
    ///     uncompressed by default — the `04 || X || Y` encoding TR-03110
    ///     puts in the 0x83 and 0x84 data objects.
    public static func getPublicKeyData(from key: OpaquePointer) -> [UInt8]? {
        let keyType = EVP_PKEY_get_base_id(key)
        if keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX {
            var publicValue: OpaquePointer?
            if EVP_PKEY_get_bn_param(key, OSSLParameterName.publicKey, &publicValue) == 1,
               let publicValue {
                defer { BN_free(publicValue) }
                return bignumToBytes(publicValue)
            }
            // RETAINED DEPRECATION, as a fallback only. The parameter interface
            // serves PROVIDER-NATIVE keys; it returns nothing for a key built
            // through EVP_PKEY_set1_DH. Every DH key this library generates is
            // provider-native and takes the branch above — but
            // doDHMappingAgreement must hand back a legacy key, because
            // carrying a custom generator is the one thing OSSL_PARAM cannot
            // express. Reaching such a key here is legitimate, so it is read
            // the old way rather than reported as an error.
            guard let dh = EVP_PKEY_get0_DH(key) else { return nil }
            var legacyPublicValue: OpaquePointer?
            DH_get0_key(dh, &legacyPublicValue, nil)
            guard let legacyPublicValue else { return nil }
            return bignumToBytes(legacyPublicValue)
        }
        if keyType == EVP_PKEY_EC {
            var length = 0
            guard EVP_PKEY_get_octet_string_param(key, OSSLParameterName.publicKey,
                                                  nil, 0, &length) == 1, length > 0 else {
                return nil
            }
            var data = [UInt8](repeating: 0, count: length)
            guard EVP_PKEY_get_octet_string_param(key, OSSLParameterName.publicKey,
                                                  &data, length, &length) == 1 else {
                return nil
            }
            return uncompressedPoint(encoded: [UInt8](data[0..<length]), groupOf: key)
        }
        // The source returned an empty array rather than nil for a key type it
        // did not recognise. Preserved: callers distinguish the two.
        return []
    }

    /// A bignum as big-endian octets with no leading zero bytes.
    static func bignumToBytes(_ bignum: OpaquePointer) -> [UInt8] {
        let byteCount = Int((BN_num_bits(bignum) + 7) / 8)
        guard byteCount > 0 else { return [] }
        var data = [UInt8](repeating: 0, count: byteCount)
        _ = BN_bn2bin(bignum, &data)
        return data
    }

    /// Re-encodes an elliptic-curve point in the UNCOMPRESSED form,
    /// `04 || X || Y`.
    ///
    /// This is not cosmetic. BSI TR-03110 carries public keys in the PACE
    /// 0x83 and 0x84 data objects as uncompressed points, and a card handed a
    /// compressed one rejects the ceremony. `EVP_PKEY_get_octet_string_param`
    /// hands back whatever conversion form the key happens to be carrying —
    /// measured here as COMPRESSED for a key bridged out of an `EC_KEY`, which
    /// is exactly what the parity fixture caught. The specification's
    /// requirement is stated here rather than left to a library default.
    ///
    /// The point arithmetic goes through `EC_GROUP`/`EC_POINT`, which OpenSSL 3
    /// does NOT deprecate and for which there is no EVP-level equivalent. This
    /// is the shape the war council prescribes: EVP_PKEY for key handling,
    /// EC_POINT for the curve, bridged via octet strings.
    static func uncompressedPoint(encoded: [UInt8], groupOf key: OpaquePointer) -> [UInt8]? {
        guard let name = groupName(of: key) else { return nil }
        let nid = OBJ_txt2nid(name)
        guard nid != NID_undef, let group = EC_GROUP_new_by_curve_name(nid) else {
            Logger.openSSL.error("unknown elliptic curve group \(name)")
            return nil
        }
        defer { EC_GROUP_free(group) }
        guard let point = EC_POINT_new(group) else { return nil }
        defer { EC_POINT_free(point) }
        guard EC_POINT_oct2point(group, point, encoded, encoded.count, nil) == 1 else {
            Logger.openSSL.error("EC_POINT_oct2point: \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        let width = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, nil, 0, nil)
        guard width > 0 else { return nil }
        var out = [UInt8](repeating: 0, count: width)
        guard EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                                 &out, width, nil) == width else {
            return nil
        }
        return out
    }

    /// The name of the domain parameter group a key belongs to, such as
    /// `brainpoolP256r1` or `dh_2048_256`.
    static func groupName(of key: OpaquePointer) -> String? {
        var buffer = [CChar](repeating: 0, count: 128)
        var length = 0
        guard EVP_PKEY_get_utf8_string_param(key, OSSLParameterName.groupName,
                                             &buffer, buffer.count, &length) == 1,
              length > 0 else {
            return nil
        }
        return String(cString: buffer)
    }

    /// Decodes a peer public key against the domain parameters of `params`.
    /// The caller owns the returned key and must free it.
    ///
    /// MIGRATED off `DH_new`/`DH_set0_key` and `EC_KEY_new`/`EC_KEY_set_group`/
    /// `EC_KEY_set_public_key` to `EVP_PKEY_fromdata`.
    ///
    /// The migration also repaired the Diffie-Hellman branch. The source built
    /// a `DH` structure carrying ONLY the public value — no p, no q, no g — so
    /// the returned key was not a key at all, merely a container that
    /// `computeSharedSecret` reached into for its bignum. That worked only
    /// because the DH branch there never used the peer's parameters. It cannot
    /// survive the move to `EVP_PKEY_derive`, which validates that both sides
    /// share a group, and it was wrong on its own terms: a peer key with no
    /// group cannot be checked against anything.
    public static func decodePublicKeyFromBytes(pubKeyData: [UInt8], params: OpaquePointer) -> OpaquePointer? {
        guard let group = groupName(of: params) else {
            Logger.openSSL.error("decodePublicKeyFromBytes: the parameters carry no group name")
            return nil
        }
        let keyType = EVP_PKEY_get_base_id(params)
        let isFiniteField = keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX
        // "DH", "DHX" or "EC" — the peer key must be the same kind as the
        // parameters it is decoded against, or the derivation will refuse it.
        guard let typeName = EVP_PKEY_get0_type_name(params) else { return nil }

        guard let ctx = EVP_PKEY_CTX_new_from_name(nil, typeName, nil) else {
            Logger.openSSL.error("EVP_PKEY_CTX_new_from_name: \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_fromdata_init(ctx) == 1 else {
            Logger.openSSL.error("EVP_PKEY_fromdata_init: \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }

        // Finite-field public values are integers; elliptic-curve ones are
        // point encodings. Same parameter name, different OSSL_PARAM type.
        var publicValue: OpaquePointer?
        defer { if let publicValue { BN_free(publicValue) } }
        let entry: OSSLParameter
        if isFiniteField {
            publicValue = BN_bin2bn(pubKeyData, Int32(pubKeyData.count), nil)
            guard let publicValue else { return nil }
            entry = .bignum(name: OSSLParameterName.publicKey, value: publicValue)
        } else {
            entry = .octets(name: OSSLParameterName.publicKey, value: pubKeyData)
        }

        var key: OpaquePointer?
        let built = withOSSLParameters([
            .utf8(name: OSSLParameterName.groupName, value: group),
            entry
        ]) { parameters -> Bool in
            guard let parameters else { return false }
            return EVP_PKEY_fromdata(ctx, &key, EVPKeySelection.publicKeyAndParameters, parameters) == 1
        }
        guard built, let key else {
            Logger.openSSL.error("EVP_PKEY_fromdata: \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        return key
    }

    /// Generates a fresh key pair in a NAMED domain parameter group.
    ///
    /// MIGRATED from `DH_get_1024_160`/`DH_generate_key`/`EVP_PKEY_set1_DH` and
    /// `EC_KEY_new_by_curve_name`/`EC_KEY_generate_key`/`EVP_PKEY_set1_EC_KEY`
    /// to a single `EVP_PKEY_generate` over `OSSL_PKEY_PARAM_GROUP_NAME`. Five
    /// deprecated calls become one modern one, and the key never exists as a
    /// raw `DH*` or `EC_KEY*` that has to be freed on nine separate paths.
    ///
    /// The names are OpenSSL's own: `dh_1024_160`, `dh_2048_224` and
    /// `dh_2048_256` for the RFC 5114 groups BSI TR-03110 Table 6 selects, and
    /// the short name of a curve NID for the elliptic ones.
    ///
    /// - Parameters:
    ///   - typeName: `DHX` or `EC`.
    ///   - groupName: the OpenSSL name of the domain parameter group.
    /// - Returns: a key pair the caller owns and must free.
    static func generateKeyPair(typeName: String, groupName: String) -> OpaquePointer? {
        guard let ctx = EVP_PKEY_CTX_new_from_name(nil, typeName, nil) else {
            Logger.openSSL.error("EVP_PKEY_CTX_new_from_name(\(typeName)): \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_keygen_init(ctx) == 1 else {
            Logger.openSSL.error("EVP_PKEY_keygen_init: \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        var key: OpaquePointer?
        let generated = withOSSLParameters([
            .utf8(name: OSSLParameterName.groupName, value: groupName)
        ]) { parameters -> Bool in
            guard let parameters, EVP_PKEY_CTX_set_params(ctx, parameters) == 1 else { return false }
            return EVP_PKEY_generate(ctx, &key) == 1
        }
        guard generated, let key else {
            Logger.openSSL.error("EVP_PKEY_generate(\(groupName)): \(OpenSSLUtils.getOpenSSLError())")
            return nil
        }
        return key
    }

    /// Computes the PACE shared secret.
    ///
    /// MIGRATED off `DH_compute_key`. Both branches now go through
    /// `EVP_PKEY_derive`, and the Diffie-Hellman branch sets
    /// `OSSL_EXCHANGE_PARAM_PAD`.
    ///
    /// THE PAD IS THE WHOLE POINT. `DH_compute_key` renders the shared secret
    /// as a bignum with no leading zero bytes and returns its length; the
    /// source sized a buffer at `DH_size`, called it, and discarded that
    /// length — handing back the stripped secret LEFT-ALIGNED with trailing
    /// zeros. Roughly one run in 256 the secret is short and the derived
    /// session keys are then computed from a value neither party holds, so PACE
    /// works on most cards and fails on some with nothing to point at.
    ///
    /// `EVP_PKEY_derive` on a DH key defaults to the same stripping. With
    /// `pad` set it returns the fixed-length, left-zero-padded big-endian
    /// integer — which is what BSI TR-03110 means by Z, what BouncyCastle hands
    /// the Android implementation, and what the elliptic-curve branch of this
    /// function has always produced.
    ///
    /// This is a DELIBERATE divergence from the wave 1 bytes, and the only one
    /// in the OpenSSL migration. See DHSharedSecretParityTests.
    public static func computeSharedSecret(privateKeyPair: OpaquePointer, publicKey: OpaquePointer) -> [UInt8] {
        let keyType = EVP_PKEY_get_base_id(privateKeyPair)
        let isFiniteField = keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX

        guard let ctx = EVP_PKEY_CTX_new(privateKeyPair, nil) else {
            Logger.openSSL.error("EVP_PKEY_CTX_new: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_derive_init(ctx) == 1 else {
            Logger.openSSL.error("EVP_PKEY_derive_init: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        if isFiniteField {
            let padded = withOSSLParameters([.uint(name: OSSLParameterName.pad, value: 1)]) { parameters in
                parameters.map { EVP_PKEY_CTX_set_params(ctx, $0) == 1 } ?? false
            }
            guard padded else {
                Logger.openSSL.error("EVP_PKEY_CTX_set_params(pad): \(OpenSSLUtils.getOpenSSLError())")
                return []
            }
        }
        guard EVP_PKEY_derive_set_peer(ctx, publicKey) == 1 else {
            Logger.openSSL.error("EVP_PKEY_derive_set_peer: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }

        var length = 0
        guard EVP_PKEY_derive(ctx, nil, &length) == 1, length > 0 else {
            Logger.openSSL.error("EVP_PKEY_derive (size): \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        var secret = [UInt8](repeating: 0, count: length)
        guard EVP_PKEY_derive(ctx, &secret, &length) == 1 else {
            Logger.openSSL.error("EVP_PKEY_derive: \(OpenSSLUtils.getOpenSSLError())")
            return []
        }
        Logger.openSSL.debug("computeSharedSecret - \(length) bytes")
        return [UInt8](secret[0..<length])
    }
}

/// DER-encodes an object identifier, optionally replacing the leading `0x06`
/// universal tag with the context tag `0x80` that TR-03110 uses inside its
/// authentication templates.
public func oidToBytes(oid: String, replaceTag: Bool) -> [UInt8] {
    var encOID = OpenSSLUtils.asn1EncodeOID(oid: oid)
    if replaceTag, !encOID.isEmpty {
        encOID[0] = 0x80
    }
    return encOID
}
