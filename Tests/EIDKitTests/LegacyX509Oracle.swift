//
//  LegacyX509Oracle.swift
//  EIDKitTests
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  THE THREE PRE-MIGRATION RENDERINGS THAT DID NOT SURVIVE, FROZEN AS A TEST
//  ORACLE.
//
//  `X509Wrapper` is gone. Most of it moved, unchanged, into
//  `OpenSSLCertificateReader`, which is now the library's only certificate
//  reader. Three renderings did NOT move, because all three were wrong, and
//  each is demonstrated here against the code that replaced it:
//
//    * `fingerprint` used `X509_digest`, which digests OpenSSL's RE-ENCODING of
//      the certificate rather than the bytes that arrived. `CardCertificate`
//      digests `derBytes` instead. For well-formed DER the two are identical
//      and `testTheFingerprintStillMatchesX509Digest` proves it rather than
//      assuming it.
//    * `serialNumber` used `String(ASN1_INTEGER_get(...), radix: 10)`.
//      `ASN1_INTEGER_get` returns a `long`. RFC 5280 §4.1.2.2 allows twenty
//      octets and the CA/Browser Forum requires at least eight of entropy, so
//      the value routinely does not fit — and the function returns -1 when it
//      does not. `testTheOldSerialRenderingReturnedMinusOne` DEMONSTRATES the
//      bug on a twenty-octet serial rather than describing it.
//    * the distinguished name was rendered with `ASN1_STRFLGS_ESC_MSB`, which
//      escapes every high-bit byte to `\XX` and turned every non-ASCII card
//      holder's name into unreadable hexadecimal.
//      `testNonASCIINamesAreNoLongerEscapedToHexadecimal` holds both renderings
//      side by side.
//
//  Do not fix anything in this file. Its bugs are the specification of what the
//  new code deliberately does differently, and the tests name each divergence.
//  NOTHING IN THE SHIPPING LIBRARY REFERENCES IT, and nothing may.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
@testable import EIDKit

/// The pre-migration renderings, verbatim.
enum LegacyX509Oracle {

    /// `X509Wrapper.fingerprint`, exactly as it was: SHA-1 over OpenSSL's
    /// re-encoding of the certificate, uppercase hex, colon separated.
    static func fingerprint(derEncoded der: [UInt8]) -> String? {
        withCertificate(der) { certificate in
            let algorithm = EVP_sha1()
            var length: UInt32 = 0
            let digest = UnsafeMutablePointer<UInt8>.allocate(capacity: Int(EVP_MAX_MD_SIZE))
            defer {
                digest.deinitialize(count: Int(EVP_MAX_MD_SIZE))
                digest.deallocate()
            }
            guard X509_digest(certificate, algorithm, digest, &length) == 1 else { return nil }
            return UnsafeMutableBufferPointer(start: digest, count: Int(length))
                .map { binToHexRep($0) }
                .joined(separator: ":")
        }
    }

    /// `X509Wrapper.serialNumber`, exactly as it was: the serial squeezed
    /// through a C `long` and printed in decimal.
    static func serialNumber(derEncoded der: [UInt8]) -> String? {
        withCertificate(der) { certificate in
            String(ASN1_INTEGER_get(X509_get_serialNumber(certificate)), radix: 10, uppercase: true)
        }
    }

    /// `X509Wrapper.subjectName`, exactly as it was — the same flags the
    /// library uses today PLUS `ASN1_STRFLGS_ESC_MSB`, which is the whole
    /// difference and the whole bug.
    static func subjectName(derEncoded der: [UInt8]) -> String? {
        withCertificate(der) { certificate in
            guard let name = X509_get_subject_name(certificate),
                  let out = BIO_new(BIO_s_mem()) else { return nil }
            defer { BIO_free(out) }
            X509_NAME_print_ex(out, name, 0, UInt(ASN1_STRFLGS_ESC_2253 |
                                                  ASN1_STRFLGS_ESC_CTRL |
                                                  ASN1_STRFLGS_ESC_MSB |
                                                  ASN1_STRFLGS_UTF8_CONVERT |
                                                  ASN1_STRFLGS_DUMP_UNKNOWN |
                                                  ASN1_STRFLGS_DUMP_DER |
                                                  XN_FLAG_SEP_COMMA_PLUS |
                                                  XN_FLAG_DN_REV |
                                                  XN_FLAG_FN_SN |
                                                  XN_FLAG_DUMP_UNKNOWN_FIELDS))
            return OpenSSLUtils.bioToString(bio: out)
        }
    }

    // MARK: - Private

    private static func withCertificate<T>(_ der: [UInt8],
                                           _ body: (OpaquePointer) -> T?) -> T? {
        let certificate: OpaquePointer? = der.withUnsafeBufferPointer { buffer in
            var cursor: UnsafePointer<UInt8>? = buffer.baseAddress
            return d2i_X509(nil, &cursor, der.count)
        }
        guard let certificate else { return nil }
        defer { X509_free(certificate) }
        return body(certificate)
    }
}
