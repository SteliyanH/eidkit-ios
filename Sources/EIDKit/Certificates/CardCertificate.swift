//
//  CardCertificate.swift
//  EIDKit
//
//  Descended from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/X509Wrapper.swift. See NOTICE.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import SwiftASN1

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
/// A VALUE. The predecessor, `X509Wrapper`, was a class that published a raw
/// `OpaquePointer`, freed it in `deinit`, and answered every field with
/// `String?` — so a caller could not tell "this certificate has no such field"
/// from "OpenSSL could not render it", and could not move one across a
/// concurrency boundary at all. Every field here is extracted once, at
/// initialisation, and the type is `Sendable` with no lifetime rules attached.
///
/// Read-only. This type deliberately offers no trust-chain verification: the
/// passive-authentication surface it came from was reachable only from the
/// passport path and has been removed. Callers that need to validate a chain
/// should do so against their own trust store, from `derBytes`.
///
/// It also offers **no** country- or issuer-specific accessor. The predecessor
/// had one that split the subject on a hard-coded national prefix, and an
/// identity check that read the host application's user session from inside the
/// reader. Both are gone: the prefix is card knowledge, which belongs in the
/// profile or the caller, and a library must not read its host's state. Callers
/// match identity themselves against `subjectName`.
///
/// ## ONE READER, ONE RENDERING
///
/// Certificates are read through OpenSSL, and only OpenSSL. apple/swift-certificates
/// was evaluated for this and rejected on a measured fact:
/// `Certificate(derEncoded:)` decodes the subject public key EAGERLY, inside
/// `TBSCertificate.init(derEncoded:)`, and throws
/// `CertificateError.unsupportedPublicKeyAlgorithm` for any key that is not
/// P-256, P-384, P-521, RSA or Ed25519. Against a `brainpoolP256r1`
/// certificate it throws and NOT ONE field is readable — not the subject, not
/// the validity, not the serial. BSI TR-03110 makes Brainpool the default
/// domain parameter family for eID, so on the cards this library is actually
/// for, that library reads nothing.
///
/// It could have been used with OpenSSL behind it as a fallback. It is not, and
/// the reason is a matter of principle rather than of effort: two readers render
/// a distinguished name differently, so a card holder's name would have been
/// displayed one way or another depending on which curve their key happened to
/// use. This library exists BECAUSE two implementations of the same protocol
/// diverged. Shipping two renderings inside one library is that same mistake at
/// a smaller scale.
///
/// swift-certificates remains a TEST dependency, because an independent
/// implementation disagreeing with this one is exactly the signal that found
/// three real bugs here — the serial number, the name encoding and the trailing
/// bytes. `CertificateParityTests` runs it as an oracle over every certificate
/// it can parse, and asserts its Brainpool refusal so that a release fixing it
/// would be noticed. Nothing in the shipped library links against it.
public struct CardCertificate: Hashable, Sendable {

    /// The certificate exactly as it came off the card.
    public let derBytes: [UInt8]
    /// The subject, most-specific attribute first, comma separated.
    public let subjectName: String
    /// The issuer, most-specific attribute first, comma separated.
    public let issuerName: String
    /// The serial as uppercase hexadecimal, most significant octet first.
    ///
    /// This is what `openssl x509 -serial` prints. It is NOT what the
    /// predecessor printed — see the note on the property's derivation in
    /// `OpenSSLCertificateFields.serialNumber`.
    public let serialNumber: String
    /// The first instant at which the certificate is valid, in UTC.
    public let notBefore: Date
    /// The last instant at which the certificate is valid, in UTC.
    public let notAfter: Date
    /// OpenSSL's long name for the signature algorithm.
    public let signatureAlgorithm: String
    /// OpenSSL's long name for the subject public key algorithm.
    public let publicKeyAlgorithm: String

    /// The SHA-1 digest of `derBytes`, uppercase hexadecimal, colon separated.
    ///
    /// Computed over the bytes AS RECEIVED, with no parser in the path at all,
    /// which is why it is available even for a certificate neither parser
    /// accepts. The predecessor called `X509_digest`, which digests OpenSSL's
    /// re-encoding of the certificate rather than the input; for well-formed DER
    /// the two are the same bytes, and `CertificateParityTests` checks that
    /// rather than assuming it.
    ///
    /// SHA-1 is not a security claim here. It is the fingerprint format every
    /// certificate viewer shows and is used for display and comparison only.
    public var fingerprint: String {
        calcSHA1Hash(derBytes).map { binToHexRep($0) }.joined(separator: ":")
    }

    /// The certificate in PEM form.
    ///
    /// Through swift-asn1's `PEMDocument`, not OpenSSL's `PEM_write_bio_X509`.
    /// PEM is base64 with a header, a footer and a line length; it needs no
    /// certificate parser, and routing it through one meant a certificate that
    /// OpenSSL declined to parse could not even be exported for someone else to
    /// look at.
    public var pemString: String {
        PEMDocument(type: "CERTIFICATE", derBytes: derBytes).pemString
    }

    /// Every readable field, for display.
    public func fields() -> [CertificateField: String] {
        [
            .fingerprint: fingerprint,
            .issuerName: issuerName,
            .subjectName: subjectName,
            .serialNumber: serialNumber,
            .signatureAlgorithm: signatureAlgorithm,
            .publicKeyAlgorithm: publicKeyAlgorithm,
            .notBefore: Self.display(notBefore),
            .notAfter: Self.display(notAfter)
        ]
    }

    // MARK: - Parsing

    /// Parses the DER bytes of a certificate read off a card.
    ///
    /// - Throws: `CardError.malformedCertificate` when neither parser can
    ///   decode the bytes. Card bytes are hostile input by definition — the card
    ///   is not under this library's control and the link to it is not either —
    ///   so truncation, absurd lengths, unknown algorithms and outright garbage
    ///   all leave here as a typed error and never as a trap.
    public init(derEncoded der: [UInt8]) throws(CardError) {
        let fields = try OpenSSLCertificateReader.fields(derEncoded: der)
        self.derBytes = der
        self.subjectName = fields.subject
        self.issuerName = fields.issuer
        self.serialNumber = fields.serialNumber.text
        self.notBefore = fields.notBefore
        self.notAfter = fields.notAfter
        self.signatureAlgorithm = fields.signatureAlgorithm
        self.publicKeyAlgorithm = fields.publicKeyAlgorithm
    }

    /// The length, in octets, of a signature made with the key this
    /// certificate carries, or nil when that key is not a `keyType` key.
    ///
    /// RSA: the modulus, rounded up to whole octets. EC: twice the curve
    /// order, rounded up — the plain `r || s` form a card returns from
    /// PERFORM SECURITY OPERATION. Both are the key's own size, so a card
    /// generation that moves to a larger key needs no profile change.
    ///
    /// - Throws: `CardError.malformedCertificate` when the certificate or its
    ///   public key cannot be read.
    static func signatureLength(derEncoded der: [UInt8], keyType: CardKeyType) throws(CardError) -> Int? {
        try OpenSSLCertificateReader.signatureLength(derEncoded: der, keyType: keyType)
    }

    /// Parses a PEM-encoded certificate.
    ///
    /// - Throws: `CardError.malformedCertificate` when the document is not a
    ///   single PEM `CERTIFICATE` block, or when its payload is not a
    ///   certificate.
    public init(pemEncoded pem: String) throws(CardError) {
        guard let document = try? PEMDocument(pemString: pem), document.discriminator == "CERTIFICATE" else {
            throw CardError.malformedCertificate
        }
        try self.init(derEncoded: document.derBytes)
    }

    // MARK: - Private

    /// Renders a validity instant for `fields()`.
    ///
    /// ISO 8601 in UTC, deliberately: `fields()` produces text for a host to
    /// show, and a library that does not own the user's language must not
    /// invent a localised date format on their behalf. A host that wants one
    /// formats `notBefore` and `notAfter` itself.
    ///
    /// The formatter is built per call rather than cached in a `static let`.
    /// `ISO8601DateFormatter` is a mutable class and is not `Sendable`, so a
    /// shared instance would be exactly the kind of unsynchronised global the
    /// Swift 6 language mode exists to reject. This is display formatting on a
    /// certificate a user is looking at; it is not on any hot path.
    private static func display(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }
}
