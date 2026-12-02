//
//  SynthesisedCertificates.swift
//  EIDKitTests
//
//  Builds X.509 certificates at run time, so the repository carries no
//  certificate bytes at all.
//
//  A committed certificate fixture would be a few hundred octets of key
//  material sitting in the working tree of a repository whose first gate scans
//  for card constants in nine spellings. There is no reason to make that gate
//  reason about random moduli. Nothing here is written to disk and nothing here
//  is fixed: the keys are freshly generated on every run and every distinguished
//  name, serial and validity window below is INVENTED. None of it came off a
//  card and none of it identifies one.
//
//  This file uses OpenSSL's certificate BUILDER, which is not the reader under
//  test. That matters: the builder produces well-formed DER by construction, so
//  when the two readers disagree the disagreement is in a reader.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
@testable import EIDKit

/// Builds certificates for the parity and hostile-input tests.
enum SynthesisedCertificates {

    /// The signature length of `holderCertificate()`'s RSA-2048 key, in octets.
    static let holderSignatureOctets = 256

    /// An RSA certificate for a simulated card to serve as the holder's, so
    /// that `"signatureLength": "auto"` has a public key to read.
    ///
    /// NEVER ONE THAT ENDS IN A ZERO OCTET. A whole-file READ BINARY trims
    /// trailing zeroes, so a certificate whose signature happened to end in one
    /// would come back shorter than it went in, about one run in 256.
    static func holderCertificate() -> [UInt8] {
        while true {
            if let der = certificate(subject: [.init("CN", "Invented Holder")]), der.last != 0 {
                return der
            }
        }
    }

    /// One distinguished name attribute: an OpenSSL type name or dotted OID,
    /// and its value.
    struct Attribute {
        let type: String
        let value: String

        init(_ type: String, _ value: String) {
            self.type = type
            self.value = value
        }
    }

    /// What key a synthesised certificate carries.
    enum KeyKind {
        case rsa2048
        /// A named elliptic curve, by its OpenSSL short name.
        case ellipticCurve(String)
    }

    /// A self-signed certificate.
    ///
    /// - Parameters:
    ///   - subject: the distinguished name, in the order the attributes should
    ///     appear in the encoding (least specific first, as X.509 encodes them).
    ///   - serial: the serial as big-endian magnitude octets.
    ///   - negativeSerial: renders the serial as a negative integer. RFC 5280
    ///     forbids it and real authorities have issued it anyway, which is why
    ///     the reader has to render it unambiguously.
    ///   - notBefore: seconds from now for the start of validity.
    ///   - notAfter: seconds from now for the end of validity.
    /// - Returns: the DER encoding, or nil when OpenSSL refused to build it.
    static func certificate(subject: [Attribute],
                            key kind: KeyKind = .rsa2048,
                            serial: [UInt8] = [0x2A],
                            negativeSerial: Bool = false,
                            notBefore: Int = -3600,
                            notAfter: Int = 3600) -> [UInt8]? {
        guard let key = makeKey(kind) else { return nil }
        defer { EVP_PKEY_free(key) }
        guard let certificate = X509_new() else { return nil }
        defer { X509_free(certificate) }

        // Version 3. The field is zero-based, so v3 is the integer 2.
        guard X509_set_version(certificate, 2) == 1 else { return nil }
        guard setSerial(certificate, serial, negative: negativeSerial) else { return nil }
        guard X509_gmtime_adj(X509_getm_notBefore(certificate), notBefore) != nil,
              X509_gmtime_adj(X509_getm_notAfter(certificate), notAfter) != nil else {
            return nil
        }
        guard let name = makeName(subject) else { return nil }
        defer { X509_NAME_free(name) }
        // Self-signed: subject and issuer are the same name, which is also what
        // lets one certificate exercise both accessors.
        guard X509_set_subject_name(certificate, name) == 1,
              X509_set_issuer_name(certificate, name) == 1,
              X509_set_pubkey(certificate, key) == 1 else {
            return nil
        }
        // The signature is never verified by either reader under test — both
        // treat it as an opaque BIT STRING — but signing is what closes the
        // structure, so it is done properly rather than stubbed.
        guard X509_sign(certificate, key, EVP_sha256()) > 0 else { return nil }
        return encode(certificate)
    }

    // MARK: - Private

    private static func makeKey(_ kind: KeyKind) -> OpaquePointer? {
        switch kind {
        case .rsa2048:
            // The explicit context form, not the `EVP_RSA_gen` convenience:
            // that is a C macro over a variadic function and neither is
            // importable into Swift.
            return rsaKeyPair(bits: 2048)
        case .ellipticCurve(let curve):
            return OpenSSLUtils.generateKeyPair(typeName: "EC", groupName: curve)
        }
    }

    private static func rsaKeyPair(bits: UInt32) -> OpaquePointer? {
        guard let ctx = EVP_PKEY_CTX_new_from_name(nil, "RSA", nil) else { return nil }
        defer { EVP_PKEY_CTX_free(ctx) }
        guard EVP_PKEY_keygen_init(ctx) == 1 else { return nil }
        var key: OpaquePointer?
        let generated = withOSSLParameters([.uint(name: "bits", value: bits)]) { parameters -> Bool in
            guard let parameters, EVP_PKEY_CTX_set_params(ctx, parameters) == 1 else { return false }
            return EVP_PKEY_generate(ctx, &key) == 1
        }
        guard generated else { return nil }
        return key
    }

    private static func setSerial(_ certificate: OpaquePointer,
                                  _ serial: [UInt8],
                                  negative: Bool) -> Bool {
        guard let bignum = BN_bin2bn(serial, Int32(serial.count), nil) else { return false }
        defer { BN_free(bignum) }
        // BN_bin2bn reads a MAGNITUDE; the sign is a separate field, which is
        // the whole reason the reader has to read it separately too.
        BN_set_negative(bignum, negative ? 1 : 0)
        guard let asn1 = BN_to_ASN1_INTEGER(bignum, nil) else { return false }
        defer { ASN1_INTEGER_free(asn1) }
        return X509_set_serialNumber(certificate, asn1) == 1
    }

    private static func makeName(_ attributes: [Attribute]) -> OpaquePointer? {
        guard let name = X509_NAME_new() else { return nil }
        for attribute in attributes {
            // MBSTRING_UTF8 so that a non-ASCII value is encoded as UTF8String
            // rather than being rejected. That is the encoding a real citizen
            // certificate uses for a name, and it is what makes the escaping
            // divergence between the two readers visible at all.
            let added = attribute.value.withCString { value -> Int32 in
                X509_NAME_add_entry_by_txt(name,
                                           attribute.type,
                                           MBSTRING_UTF8,
                                           UnsafeRawPointer(value).assumingMemoryBound(to: UInt8.self),
                                           -1,
                                           -1,
                                           0)
            }
            guard added == 1 else {
                X509_NAME_free(name)
                return nil
            }
        }
        return name
    }

    private static func encode(_ certificate: OpaquePointer) -> [UInt8]? {
        let length = i2d_X509(certificate, nil)
        guard length > 0 else { return nil }
        var der = [UInt8](repeating: 0, count: Int(length))
        let written = der.withUnsafeMutableBufferPointer { buffer -> Int32 in
            var cursor = buffer.baseAddress
            return i2d_X509(certificate, &cursor)
        }
        guard written == length else { return nil }
        return der
    }
}
