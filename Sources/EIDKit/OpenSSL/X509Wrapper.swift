//
//  X509Wrapper.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL

/// A field of a card certificate that can be rendered for display.
public enum CertificateField: String, Sendable, CaseIterable {
    case fingerprint
    case issuerName
    case subjectName
    case serialNumber
    case signatureAlgorithm
    case publicKeyAlgorithm
    case notBefore
    case notAfter
}

/// An X.509 certificate read off a card.
///
/// Read-only. This type deliberately offers no trust-chain verification: the
/// passive-authentication surface it came from was reachable only from the
/// passport path and has been removed. Callers that need to validate a chain
/// should do so against their own trust store.
///
/// The source additionally carried a `getEIDSerialNumber()` that split the
/// subject on a hard-coded country-specific prefix, and an identity check that
/// reached into the host application's user session from inside the reader.
/// Both were removed: the prefix is card knowledge, which belongs in the
/// profile or the caller, and a library must not read its host's state.
/// Callers now match identity themselves against `subjectName`.
public final class X509Wrapper {
    public let cert: OpaquePointer

    public init?(with cert: OpaquePointer?) {
        guard let cert, let duplicated = X509_dup(cert) else { return nil }
        self.cert = duplicated
    }

    deinit {
        X509_free(cert)
    }

    /// Every readable field, for display.
    public func fields() -> [CertificateField: String] {
        var items = [CertificateField: String]()
        items[.fingerprint] = fingerprint
        items[.issuerName] = issuerName
        items[.subjectName] = subjectName
        items[.serialNumber] = serialNumber
        items[.signatureAlgorithm] = signatureAlgorithm
        items[.publicKeyAlgorithm] = publicKeyAlgorithm
        items[.notBefore] = notBefore
        items[.notAfter] = notAfter
        return items.compactMapValues { $0 }
    }

    /// The certificate in PEM form.
    public func pemString() throws -> String {
        try OpenSSLUtils.x509ToPEM(x509: cert)
    }

    public var fingerprint: String? {
        let fdig = EVP_sha1()
        var n: UInt32 = 0
        let md = UnsafeMutablePointer<UInt8>.allocate(capacity: Int(EVP_MAX_MD_SIZE))
        defer {
            md.deinitialize(count: Int(EVP_MAX_MD_SIZE))
            md.deallocate()
        }
        guard X509_digest(cert, fdig, md, &n) == 1 else { return nil }
        return UnsafeMutableBufferPointer(start: md, count: Int(n))
            .map { binToHexRep($0) }
            .joined(separator: ":")
    }

    public var notBefore: String? {
        guard let val = X509_get0_notBefore(cert) else { return nil }
        return asn1TimeToString(val)
    }

    public var notAfter: String? {
        guard let val = X509_get0_notAfter(cert) else { return nil }
        return asn1TimeToString(val)
    }

    public var serialNumber: String? {
        String(ASN1_INTEGER_get(X509_get_serialNumber(cert)), radix: 10, uppercase: true)
    }

    public var signatureAlgorithm: String? {
        let algor = X509_get0_tbs_sigalg(cert)
        return algorithmName(algor?.pointee.algorithm)
    }

    public var publicKeyAlgorithm: String? {
        let pubKey = X509_get_X509_PUBKEY(cert)
        var ptr: OpaquePointer?
        X509_PUBKEY_get0_param(&ptr, nil, nil, nil, pubKey)
        return algorithmName(ptr)
    }

    public var issuerName: String? {
        name(for: X509_get_issuer_name(cert))
    }

    public var subjectName: String? {
        name(for: X509_get_subject_name(cert))
    }

    // MARK: - Private

    private func name(for name: OpaquePointer?) -> String? {
        guard let name else { return nil }
        guard let out = BIO_new(BIO_s_mem()) else { return nil }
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

    private func algorithmName(_ algo: OpaquePointer?) -> String? {
        guard let algo else { return nil }
        let nid = OBJ_obj2nid(algo)
        guard let name = OBJ_nid2ln(nid) else { return nil }
        return String(cString: name)
    }

    private func asn1TimeToString(_ date: UnsafePointer<ASN1_TIME>) -> String? {
        guard let bio = BIO_new(BIO_s_mem()) else { return nil }
        defer { BIO_free(bio) }
        ASN1_TIME_print(bio, date)
        return OpenSSLUtils.bioToString(bio: bio)
    }
}
