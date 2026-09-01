//
//  OpenSSLUtils.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/OpenSSLUtils.swift. See NOTICE.
//
//  TRANSPLANTED, NOT MIGRATED. Every OpenSSL call below is the source's call,
//  unchanged, including the ones OpenSSL 3.x marks deprecated (the CMAC_*,
//  DH_*, EC_KEY_* and EVP_PKEY_get1_* families). Migrating them is wave 2's
//  work and must happen behind known-answer vectors and a byte-parity harness;
//  a substitution made here would silently move the baseline that harness
//  measures against. In particular DH_compute_key strips leading zero bytes
//  where EVP_PKEY_derive does not — a roughly one-in-256 interop failure that
//  only short-shared-secret test vectors will catch.
//
//  EC_POINT_* and EC_GROUP_* are NOT deprecated in OpenSSL 3.x and have no
//  EVP-level equivalent for PACE Generic Mapping's point arithmetic. They stay.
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

    /// AES-CMAC over the CMAC_* family.
    ///
    /// DEPRECATED IN OPENSSL 3.x. The modern substitution is EVP_MAC with
    /// OSSL_MAC_PARAM_CIPHER; it is a clean swap and is scheduled for wave 2,
    /// gated on known-answer vectors. Kept as-is here to preserve the parity
    /// baseline.
    public static func generateAESCMAC(key: [UInt8], message: [UInt8]) -> [UInt8] {
        let ctx = CMAC_CTX_new()
        defer { CMAC_CTX_free(ctx) }
        var key = key
        var mac = [UInt8](repeating: 0, count: 32)
        var maclen: Int = 0
        if key.count == 16 {
            CMAC_Init(ctx, &key, key.count, EVP_aes_128_cbc(), nil)
        } else if key.count == 24 {
            CMAC_Init(ctx, &key, key.count, EVP_aes_192_cbc(), nil)
        } else if key.count == 32 {
            CMAC_Init(ctx, &key, key.count, EVP_aes_256_cbc(), nil)
        }
        CMAC_Update(ctx, message, message.count)
        CMAC_Final(ctx, &mac, &maclen)
        guard maclen <= mac.count else { return [] }
        return [UInt8](mac[0..<maclen])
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
    public static func getPublicKeyData(from key: OpaquePointer) -> [UInt8]? {
        var data: [UInt8] = []
        let v = EVP_PKEY_get_base_id(key)
        if v == EVP_PKEY_DH || v == EVP_PKEY_DHX {
            guard let dh = EVP_PKEY_get0_DH(key) else {
                return nil
            }
            var dhPubKey: OpaquePointer?
            DH_get0_key(dh, &dhPubKey, nil)
            let nrBytes = (BN_num_bits(dhPubKey) + 7) / 8
            data = [UInt8](repeating: 0, count: Int(nrBytes))
            _ = BN_bn2bin(dhPubKey, &data)
        } else if v == EVP_PKEY_EC {
            guard let ec = EVP_PKEY_get0_EC_KEY(key),
                  let ecPub = EC_KEY_get0_public_key(ec),
                  let ecGroup = EC_KEY_get0_group(ec) else {
                return nil
            }
            let form = EC_KEY_get_conv_form(ec)
            let len = EC_POINT_point2oct(ecGroup, ecPub, form, nil, 0, nil)
            if len == 0 {
                return nil
            }
            data = [UInt8](repeating: 0, count: Int(len))
            _ = EC_POINT_point2oct(ecGroup, ecPub, form, &data, len, nil)
        }
        return data
    }

    /// Decodes a peer public key against the domain parameters of `params`.
    /// The caller owns the returned key and must free it.
    public static func decodePublicKeyFromBytes(pubKeyData: [UInt8], params: OpaquePointer) -> OpaquePointer? {
        var pubKey: OpaquePointer?
        let keyType = EVP_PKEY_get_base_id(params)
        if keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX {
            let dhKey = DH_new()
            defer { DH_free(dhKey) }
            // Not freed here: ownership passes to the DH structure.
            let bn = BN_bin2bn(pubKeyData, Int32(pubKeyData.count), nil)
            DH_set0_key(dhKey, bn, nil)
            pubKey = EVP_PKEY_new()
            guard EVP_PKEY_set1_DH(pubKey, dhKey) == 1 else {
                return nil
            }
        } else {
            let ec = EVP_PKEY_get1_EC_KEY(params)
            let group = EC_KEY_get0_group(ec)
            let ecp = EC_POINT_new(group)
            let key = EC_KEY_new()
            defer {
                EC_KEY_free(ec)
                EC_POINT_free(ecp)
                EC_KEY_free(key)
            }
            guard EC_POINT_oct2point(group, ecp, pubKeyData, pubKeyData.count, nil) == 1,
                  EC_KEY_set_group(key, group) == 1,
                  EC_KEY_set_public_key(key, ecp) == 1 else {
                return nil
            }
            pubKey = EVP_PKEY_new()
            guard EVP_PKEY_set1_EC_KEY(pubKey, key) == 1 else {
                return nil
            }
        }
        return pubKey
    }

    /// Computes the PACE shared secret.
    ///
    /// The DH branch uses DH_compute_key rather than EVP_PKEY_derive because
    /// OpenSSL handles DHX keys poorly through the EVP interface. NOTE FOR
    /// WAVE 2: DH_compute_key STRIPS LEADING ZERO BYTES from the shared secret;
    /// EVP_PKEY_derive does not. Substituting one for the other changes the
    /// derived session keys roughly one time in 256, which presents as PACE
    /// failing on some cards and not others. Short-shared-secret vectors are
    /// mandatory before that migration lands.
    public static func computeSharedSecret(privateKeyPair: OpaquePointer, publicKey: OpaquePointer) -> [UInt8] {
        var secret: [UInt8]
        let keyType = EVP_PKEY_get_base_id(privateKeyPair)
        if keyType == EVP_PKEY_DH || keyType == EVP_PKEY_DHX {
            let dh = EVP_PKEY_get1_DH(privateKeyPair)
            let dhPub = EVP_PKEY_get1_DH(publicKey)
            var bn = BN_new()
            DH_get0_key(dhPub, &bn, nil)
            secret = [UInt8](repeating: 0, count: Int(DH_size(dh)))
            let len = DH_compute_key(&secret, bn, dh)
            Logger.openSSL.debug("computeSharedSecret - DH secret length \(len)")
        } else {
            let ctx = EVP_PKEY_CTX_new(privateKeyPair, nil)
            defer { EVP_PKEY_CTX_free(ctx) }
            if EVP_PKEY_derive_init(ctx) != 1 {
                Logger.openSSL.error("EVP_PKEY_derive_init: \(OpenSSLUtils.getOpenSSLError())")
            }
            if EVP_PKEY_derive_set_peer(ctx, publicKey) != 1 {
                Logger.openSSL.error("EVP_PKEY_derive_set_peer: \(OpenSSLUtils.getOpenSSLError())")
            }
            var keyLen = 0
            if EVP_PKEY_derive(ctx, nil, &keyLen) != 1 {
                Logger.openSSL.error("EVP_PKEY_derive (size): \(OpenSSLUtils.getOpenSSLError())")
            }
            secret = [UInt8](repeating: 0, count: keyLen)
            if EVP_PKEY_derive(ctx, &secret, &keyLen) != 1 {
                Logger.openSSL.error("EVP_PKEY_derive: \(OpenSSLUtils.getOpenSSLError())")
            }
        }
        return secret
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
