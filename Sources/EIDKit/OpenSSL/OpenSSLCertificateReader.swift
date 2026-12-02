//
//  OpenSSLCertificateReader.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/X509Wrapper.swift. See NOTICE.
//
//  THE X.509 READER — the only one. It used to be `X509Wrapper`, a public class
//  holding a raw `OpaquePointer` with a `deinit` that freed it and eight
//  accessors that each returned `String?` with no way to tell "absent" from
//  "malformed".
//
//  It is no longer public and no longer holds a pointer past its own
//  initialiser. Every field is extracted once, eagerly, into a value type, and
//  the certificate is freed before that value is returned. That is what makes
//  `CardCertificate` `Sendable` with no lifetime rules for a caller to get
//  wrong.
//
//  Three defects in the original are fixed here rather than carried over, and
//  each is demonstrated against the frozen original in `LegacyX509Oracle`:
//
//    1. the serial was squeezed through a C `long` and rendered "-1" for
//       essentially every real certificate — see `serialNumber` below;
//    2. distinguished names were escaped with `ASN1_STRFLGS_ESC_MSB`, which
//       renders every non-ASCII character as `\XX` — see `name(_:)` below;
//    3. `d2i_X509` was allowed to ignore trailing bytes — see `fields(derEncoded:)`.
//
//  Why not swift-certificates: it cannot parse a Brainpool certificate at all,
//  and Brainpool is the TR-03110 default. Using it with this reader behind it
//  would have meant two renderings of a card holder's name in one library,
//  selected by which curve their key uses. The argument is in
//  CardCertificate.swift.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL

/// A certificate serial number: a magnitude and a sign, kept apart.
///
/// THEY MUST BE KEPT APART. `ASN1_INTEGER_to_BN` yields a BIGNUM that carries
/// its sign in a separate field, and `BN_bn2bin` writes the MAGNITUDE only — so
/// rendering the magnitude alone makes serial -1 and serial +1 the same string,
/// and makes serial 0 the empty string (`BN_num_bits` is 0, so there are no
/// octets at all). This is the identifier a host application shows a user, and
/// it arrives from a card nobody controls. Two distinct certificates must never
/// render the same one.
///
/// RFC 5280 §4.1.2.2 requires a positive, non-zero serial, so both cases are
/// malformed. They are RENDERED rather than rejected: real certificate
/// authorities have historically issued both, and refusing to read such a
/// certificate would take a card that works today and make it unreadable, to no
/// one's benefit.
struct CertificateSerialNumber: Hashable, Sendable {
    /// Big-endian magnitude octets, no leading zeros. Empty means zero.
    let magnitude: [UInt8]
    let isNegative: Bool

    /// Uppercase hexadecimal, most significant octet first, with a leading `-`
    /// when negative and `00` for zero.
    ///
    /// This is exactly what `openssl x509 -serial` prints — verified against it
    /// spec-cite RFC 5280 4.1.2.2 serial numbers; the magnitudes shown are invented examples of the rendering, taken from no certificate.
    /// for -1 (`-01`), 0 (`00`), 1 (`01`) and -0xD1E2 (`-D1E2`) — so a user
    /// comparing what this library shows against the reference tool sees the
    /// same string.
    var text: String {
        guard !magnitude.isEmpty else { return "00" }
        return (isNegative ? "-" : "") + binToHexRep(magnitude)
    }
}

/// The fields an X.509 certificate carries, read through OpenSSL.
///
/// A plain value: no pointer, no lifetime, no `deinit`.
struct OpenSSLCertificateFields: Hashable, Sendable {
    let subject: String
    let issuer: String
    /// The serial as a magnitude and a sign — NOT as a Swift integer.
    ///
    /// The predecessor rendered this with
    /// `String(ASN1_INTEGER_get(...), radix: 10)`. `ASN1_INTEGER_get` returns a
    /// `long` and returns **-1** for any value that does not fit in one, so
    /// every certificate with a serial above 63 bits — which RFC 5280 §4.1.2.2
    /// permits up to 20 octets, and which public CAs are required to use —
    /// displayed as "-1". `CertificateParityTests` demonstrates that on a
    /// 20-octet serial rather than asserting it.
    let serialNumber: CertificateSerialNumber
    let notBefore: Date
    let notAfter: Date
    /// OpenSSL's long name for the signature algorithm, e.g.
    /// `sha256WithRSAEncryption` or `ecdsa-with-SHA256`.
    let signatureAlgorithm: String
    /// OpenSSL's long name for the subject public key algorithm, e.g.
    /// `rsaEncryption` or `id-ecPublicKey`.
    let publicKeyAlgorithm: String
}

/// Reads certificate fields through OpenSSL's X509 accessors.
enum OpenSSLCertificateReader {

    /// Parses DER bytes and extracts every field, freeing the certificate
    /// before returning.
    ///
    /// - Throws: `CardError.malformedCertificate` when OpenSSL will not decode
    ///   the bytes, and `CardError.openSSL` when a field cannot be rendered.
    ///   Never traps: the bytes come off a card this library does not control.
    static func fields(derEncoded der: [UInt8]) throws(CardError) -> OpenSSLCertificateFields {
        guard !der.isEmpty else { throw CardError.malformedCertificate }
        // d2i_X509 walks a length-delimited buffer and is the only entry point
        // here that touches card bytes. It reports failure by returning nil for
        // truncated, over-long and structurally invalid input alike.
        //
        // THE CURSOR CHECK IS NOT OPTIONAL. `d2i_X509` decodes the FIRST
        // certificate in the buffer and does not care what follows it, so a card
        // that appends anything at all to a real certificate — padding, a second
        // structure, chosen bytes — gets a successful parse. The fields would
        // then come from the prefix while `derBytes`, and therefore `fingerprint`
        // and `pemString`, carry the whole thing. A caller who displays the
        // subject and forwards the bytes to a verifier would be looking at one
        // certificate and verifying another. Requiring the cursor to land exactly
        // at the end is what makes "these bytes are this certificate" true.
        //
        // Found by CertificateHostileInputTests.testTrailingGarbageIsRejected,
        // which failed on the first run without this.
        // Nothing is thrown from inside `withUnsafeBufferPointer`: it is
        // `rethrows`, and a `rethrows` call erases a typed error back to
        // `any Error`. The closure reports failure as nil and the throw happens
        // outside it.
        let certificate = try parse(der)
        defer { X509_free(certificate) }
        return try fields(of: certificate)
    }

    /// The signature length of the certificate's public key, or nil when the
    /// key is not a `keyType` key. See `CardCertificate.signatureLength`.
    ///
    /// `EVP_PKEY_get_bits` is the modulus length for RSA and the ORDER length
    /// for EC, which is the size each half of an ECDSA signature takes.
    static func signatureLength(derEncoded der: [UInt8], keyType: CardKeyType) throws(CardError) -> Int? {
        guard !der.isEmpty else { throw CardError.malformedCertificate }
        let certificate = try parse(der)
        defer { X509_free(certificate) }
        guard let key = X509_get0_pubkey(certificate) else { throw CardError.malformedCertificate }
        let bits = Int(EVP_PKEY_get_bits(key))
        guard bits > 0 else { throw CardError.malformedCertificate }
        let octets = (bits + 7) / 8
        let base = EVP_PKEY_get_base_id(key)
        switch keyType {
        case .rsa:
            return base == EVP_PKEY_RSA || base == EVP_PKEY_RSA_PSS ? octets : nil
        case .ec:
            return base == EVP_PKEY_EC ? 2 * octets : nil
        }
    }

    /// Decodes exactly one certificate that fills `der`; see `fields(derEncoded:)`
    /// for why the cursor must land at the end.
    private static func parse(_ der: [UInt8]) throws(CardError) -> OpaquePointer {
        let parsed: OpaquePointer? = der.withUnsafeBufferPointer { buffer -> OpaquePointer? in
            guard let start = buffer.baseAddress else { return nil }
            var cursor: UnsafePointer<UInt8>? = start
            guard let parsed = d2i_X509(nil, &cursor, der.count) else { return nil }
            guard cursor == start + der.count else {
                X509_free(parsed)
                return nil
            }
            return parsed
        }
        guard let certificate = parsed else { throw CardError.malformedCertificate }
        return certificate
    }

    // MARK: - Private

    private static func fields(of certificate: OpaquePointer) throws(CardError) -> OpenSSLCertificateFields {
        guard let subject = name(X509_get_subject_name(certificate)) else {
            throw CardError.openSSL(.unableToReadCertificateFromCard("subject name could not be rendered"))
        }
        guard let issuer = name(X509_get_issuer_name(certificate)) else {
            throw CardError.openSSL(.unableToReadCertificateFromCard("issuer name could not be rendered"))
        }
        guard let notBefore = X509_get0_notBefore(certificate).flatMap(date(from:)) else {
            throw CardError.openSSL(.unableToReadCertificateFromCard("notBefore is not a readable time"))
        }
        guard let notAfter = X509_get0_notAfter(certificate).flatMap(date(from:)) else {
            throw CardError.openSSL(.unableToReadCertificateFromCard("notAfter is not a readable time"))
        }
        return OpenSSLCertificateFields(
            subject: subject,
            issuer: issuer,
            serialNumber: serialNumber(of: certificate),
            notBefore: notBefore,
            notAfter: notAfter,
            signatureAlgorithm: signatureAlgorithm(of: certificate) ?? "",
            publicKeyAlgorithm: publicKeyAlgorithm(of: certificate) ?? ""
        )
    }

    /// The serial, as a magnitude and a sign.
    ///
    /// Through `ASN1_INTEGER_to_BN` rather than `ASN1_INTEGER_get`, which is
    /// what makes serials above 63 bits readable at all. The magnitude carries
    /// no DER sign-padding byte, which is what `openssl x509 -serial` prints.
    ///
    /// `BN_is_negative` is read SEPARATELY because `BN_bn2bin` does not encode
    /// the sign — see `CertificateSerialNumber` for why dropping it collides.
    private static func serialNumber(of certificate: OpaquePointer) -> CertificateSerialNumber {
        guard let serial = X509_get_serialNumber(certificate),
              let bignum = ASN1_INTEGER_to_BN(serial, nil) else {
            return CertificateSerialNumber(magnitude: [], isNegative: false)
        }
        defer { BN_free(bignum) }
        return CertificateSerialNumber(magnitude: OpenSSLUtils.bignumToBytes(bignum),
                                       isNegative: BN_is_negative(bignum) == 1)
    }

    private static func signatureAlgorithm(of certificate: OpaquePointer) -> String? {
        algorithmName(X509_get0_tbs_sigalg(certificate)?.pointee.algorithm)
    }

    private static func publicKeyAlgorithm(of certificate: OpaquePointer) -> String? {
        let publicKey = X509_get_X509_PUBKEY(certificate)
        var algorithm: OpaquePointer?
        X509_PUBKEY_get0_param(&algorithm, nil, nil, nil, publicKey)
        return algorithmName(algorithm)
    }

    /// Renders a distinguished name, RFC 4514 shaped: attributes most-specific
    /// first (`XN_FLAG_DN_REV`), joined by a bare comma
    /// (`XN_FLAG_SEP_COMMA_PLUS`), short type names where one exists
    /// (`XN_FLAG_FN_SN`), and separators appearing inside a value escaped
    /// (`ASN1_STRFLGS_ESC_2253`).
    ///
    /// `ASN1_STRFLGS_ESC_MSB` IS DELIBERATELY ABSENT, and its removal is a bug
    /// fix. The predecessor set it, which escapes every byte with the high bit
    /// set to `\XX` — so "Ünicode Hølder" was rendered
    /// `\C3\9Cnicode H\C3\B8lder`. On a national eID whose holders' names are
    /// Cyrillic that is EVERY name, shown to its owner as unreadable
    /// hexadecimal. With `ASN1_STRFLGS_UTF8_CONVERT` still set the output is
    /// UTF-8, which is what the certificate actually contains.
    ///
    /// `XN_FLAG_FN_SN` falls back to the LONG name for attribute types that have
    /// no short one, so the eIDAS types `organizationIdentifier` (2.5.4.97) and
    /// `serialNumber` (2.5.4.5) are named rather than printed as dotted object
    /// identifiers. `testEIDASAttributeTypesAreNamedNotNumbered` holds that.
    private static func name(_ name: OpaquePointer?) -> String? {
        guard let name, let out = BIO_new(BIO_s_mem()) else { return nil }
        defer { BIO_free(out) }
        X509_NAME_print_ex(out, name, 0, UInt(ASN1_STRFLGS_ESC_2253 |
                                              ASN1_STRFLGS_ESC_CTRL |
                                              ASN1_STRFLGS_UTF8_CONVERT |
                                              ASN1_STRFLGS_DUMP_UNKNOWN |
                                              ASN1_STRFLGS_DUMP_DER |
                                              XN_FLAG_SEP_COMMA_PLUS |
                                              XN_FLAG_DN_REV |
                                              XN_FLAG_FN_SN |
                                              XN_FLAG_DUMP_UNKNOWN_FIELDS))
        return OpenSSLUtils.bioToString(bio: out)
    }

    private static func algorithmName(_ algorithm: OpaquePointer?) -> String? {
        guard let algorithm else { return nil }
        guard let name = OBJ_nid2ln(OBJ_obj2nid(algorithm)) else { return nil }
        return String(cString: name)
    }

    /// An `ASN1_TIME` as a `Date`.
    ///
    /// Through `ASN1_TIME_to_tm`, which decodes the field. The predecessor
    /// printed it with `ASN1_TIME_print` and handed the caller the resulting
    /// spec-cite RFC 5280 4.1.2.5 UTCTime; the timestamp is an example of OpenSSL's rendering, not a value read from a card.
    /// English text — `"Sep  1 19:46:31 2026 GMT"` — which no caller could
    /// compare, sort or localise. `timegm` and not `mktime`: an X.509 time is
    /// UTC, and reading it in the device's local zone would shift every
    /// certificate's validity window by the offset of wherever the phone is.
    /// `timegm`'s return value is NOT checked against -1, deliberately.
    /// -1 is a perfectly legitimate instant — 1969-12-31T23:59:59Z — so treating
    /// it as failure would reject a valid certificate for the value of one
    /// second. Validation is `ASN1_TIME_to_tm`'s job and has already happened
    /// on the line above: if it returned 1 the fields are a well-formed UTC or
    /// generalised time, and `timegm` is then a total function on them.
    private static func date(from time: UnsafePointer<ASN1_TIME>) -> Date? {
        var components = tm()
        guard ASN1_TIME_to_tm(time, &components) == 1 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(timegm(&components)))
    }
}
