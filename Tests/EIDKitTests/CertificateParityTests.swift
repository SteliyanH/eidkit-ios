//
//  CertificateParityTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import X509
@testable import EIDKit

/// Cross-checks the library's OpenSSL certificate reader against an independent
/// implementation, and pins the three defects the comparison found.
///
/// **The direction of authority.** The library reads certificates through
/// OpenSSL and nothing else. apple/swift-certificates is a TEST dependency and
/// appears here as an ORACLE: a second implementation, written by other people,
/// reading the same bytes. Where the two agree, the field is not merely tested
/// but corroborated. Where they disagree, one of them is wrong and the
/// disagreement is what has to be explained — which is exactly how the serial
/// number, the name encoding and the trailing-bytes defects were found.
///
/// It is not the shipped reader, and `testSwiftCertificatesCannotReadABrainpoolCertificate`
/// is the reason why, stated as an executable claim rather than a comment.
///
/// This is the arrangement `CardAccessParityTests` established for
/// EF.CardAccess: a migration proven once at the moment it was made is a
/// migration nobody can re-check.
///
/// SYNTHESISED INPUTS, all of them. `SynthesisedCertificates` builds every
/// certificate here at run time from a freshly generated key; the repository
/// carries no certificate bytes. Every distinguished name, serial and validity
/// window is invented.
final class CertificateParityTests: XCTestCase {

    // MARK: - Vocabulary

    private typealias Attribute = SynthesisedCertificates.Attribute

    /// An ordinary citizen-certificate distinguished name, ASCII only, using
    /// attribute types both implementations have a short name for.
    private let plainName = [
        Attribute("C", "ZZ"),
        Attribute("O", "Example Issuing Authority"),
        Attribute("OU", "Example Certification Unit"),
        Attribute("CN", "Test Holder")
    ]

    /// The key kinds the oracle can read. Brainpool is deliberately absent —
    /// see the refusal test below.
    private let oracleReadableKeys: [(String, SynthesisedCertificates.KeyKind)] = [
        ("RSA 2048", .rsa2048),
        ("NIST P-256", .ellipticCurve("prime256v1")),
        ("NIST P-384", .ellipticCurve("secp384r1"))
    ]

    private func synthesise(_ subject: [Attribute],
                            key: SynthesisedCertificates.KeyKind = .rsa2048,
                            serial: [UInt8] = [0x2A],
                            negative: Bool = false,
                            file: StaticString = #filePath,
                            line: UInt = #line) throws -> [UInt8] {
        try XCTUnwrap(SynthesisedCertificates.certificate(subject: subject,
                                                          key: key,
                                                          serial: serial,
                                                          negativeSerial: negative),
                      "the synthesiser could not build a certificate",
                      file: file, line: line)
    }

    // MARK: - Corroboration against the oracle

    /// Every field the oracle can also produce, compared against it, on every
    /// key kind the oracle can read.
    func testEveryFieldMatchesTheIndependentOracle() throws {
        for (label, key) in oracleReadableKeys {
            let der = try synthesise(plainName, key: key, serial: [0x01, 0x02, 0x03, 0x04])
            let certificate = try CardCertificate(derEncoded: der)
            let oracle = try Certificate(derEncoded: der)

            XCTAssertEqual(certificate.subjectName, String(describing: oracle.subject),
                           "subject differs from the oracle for \(label)")
            XCTAssertEqual(certificate.issuerName, String(describing: oracle.issuer),
                           "issuer differs from the oracle for \(label)")
            XCTAssertEqual(certificate.serialNumber, binToHexRep(Array(oracle.serialNumber.bytes)),
                           "serial differs from the oracle for \(label)")
            XCTAssertEqual(certificate.notBefore, oracle.notValidBefore,
                           "notBefore differs from the oracle for \(label)")
            XCTAssertEqual(certificate.notAfter, oracle.notValidAfter,
                           "notAfter differs from the oracle for \(label)")
        }
    }

    /// The serial is read as octets, not as a machine integer, so its width does
    /// not matter.
    ///
    /// The widths below bracket the interesting boundaries: one octet, eight
    /// octets with the high bit clear (the last width a C `long` holds), eight
    /// with it set, and the twenty RFC 5280 §4.1.2.2 permits. The high-bit cases
    /// carry a DER sign-padding octet in the encoding; the reader must report
    /// the MAGNITUDE, without that octet, which is what `openssl x509 -serial`
    /// prints and what the oracle holds.
    func testSerialsOfEveryWidthAgree() throws {
        let serials: [(String, [UInt8])] = [
            ("one octet", [0x2A]),
            ("eight octets, high bit clear", [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
            ("eight octets, high bit set", [0xD1, 0xE2, 0xF3, 0xA4, 0xB5, 0xC6, 0xD7, 0xE8]),
            ("nine octets, high bit set", [0xD1, 0xE2, 0xF3, 0xA4, 0xB5, 0xC6, 0xD7, 0xE8, 0xF9]),
            ("twenty octets", [0x5A, 0x6B, 0x7C, 0x8D, 0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D,
                               0x5E, 0x6F, 0x70, 0x81, 0x92, 0x93, 0xA4, 0xB5, 0xC6, 0xD7])
        ]
        for (label, serial) in serials {
            let der = try synthesise(plainName, key: .ellipticCurve("prime256v1"), serial: serial)
            let certificate = try CardCertificate(derEncoded: der)
            let oracle = try Certificate(derEncoded: der)
            XCTAssertEqual(certificate.serialNumber, binToHexRep(serial),
                           "the reader lost octets of a \(label) serial")
            XCTAssertEqual(certificate.serialNumber, binToHexRep(Array(oracle.serialNumber.bytes)),
                           "the oracle disagrees about a \(label) serial")
        }
    }

    /// Validity is an instant, and both implementations land on the same one.
    func testValidityIsAnInstantAndTheOracleAgrees() throws {
        let der = try synthesise(plainName)
        let certificate = try CardCertificate(derEncoded: der)
        let oracle = try Certificate(derEncoded: der)

        XCTAssertEqual(certificate.notBefore.timeIntervalSince1970,
                       oracle.notValidBefore.timeIntervalSince1970, accuracy: 0.5)
        XCTAssertEqual(certificate.notAfter.timeIntervalSince1970,
                       oracle.notValidAfter.timeIntervalSince1970, accuracy: 0.5)
        // The synthesiser asked for now-3600 to now+3600.
        XCTAssertEqual(certificate.notAfter.timeIntervalSince(certificate.notBefore), 7200,
                       accuracy: 2, "the validity window is not the one that was requested")
        // And the rendering in `fields()` is unambiguous UTC, not a locale.
        let rendered = try XCTUnwrap(certificate.fields()[.notBefore])
        XCTAssertTrue(rendered.hasSuffix("Z"), "expected an ISO 8601 UTC instant, got \(rendered)")
    }

    /// The fingerprint is computed over the received bytes with no parser in the
    /// path at all. For well-formed DER that must equal what `X509_digest`
    /// produced from OpenSSL's re-encoding.
    func testTheFingerprintStillMatchesX509Digest() throws {
        for (label, key) in oracleReadableKeys {
            let der = try synthesise(plainName, key: key)
            let certificate = try CardCertificate(derEncoded: der)
            XCTAssertEqual(certificate.fingerprint,
                           LegacyX509Oracle.fingerprint(derEncoded: der),
                           "fingerprint differs from X509_digest for \(label)")
        }
    }

    /// PEM is built by swift-asn1 rather than by `PEM_write_bio_X509`.
    /// Re-reading it must give back exactly the bytes that went in.
    func testPEMRoundTripsToTheSameCertificate() throws {
        let der = try synthesise(plainName)
        let certificate = try CardCertificate(derEncoded: der)
        let reread = try CardCertificate(pemEncoded: certificate.pemString)
        XCTAssertEqual(reread.derBytes, der, "PEM encoding did not round-trip")
        XCTAssertEqual(reread.fields(), certificate.fields(), "PEM round-trip changed a field")
    }

    // MARK: - Why the oracle is only an oracle

    /// THE REASON swift-certificates IS A TEST DEPENDENCY AND NOT THE READER.
    ///
    /// `Certificate(derEncoded:)` builds `Certificate.PublicKey` eagerly inside
    /// `TBSCertificate.init(derEncoded:)`, so an unsupported key algorithm fails
    /// the WHOLE decode: no subject, no validity, no serial. BSI TR-03110 makes
    /// Brainpool the default domain parameter family for eID, so on the cards
    /// this library is actually for, that library reads nothing.
    ///
    /// If a future release fixes this, this test fails, and that is the point of
    /// it — the decision should be revisited when its premise changes.
    func testSwiftCertificatesCannotReadABrainpoolCertificate() throws {
        for curve in ["brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"] {
            let der = try synthesise(plainName, key: .ellipticCurve(curve))
            XCTAssertThrowsError(try Certificate(derEncoded: der),
                                 "swift-certificates now parses \(curve) — revisit the decision " +
                                 "recorded in CardCertificate.swift and docs/API-NAMES.md") { error in
                XCTAssertTrue(error is CertificateError,
                              "expected a CertificateError for \(curve), got \(error)")
            }
        }
    }

    /// And the library reads one perfectly well, because it never depended on
    /// that implementation.
    func testABrainpoolCertificateIsFullyReadable() throws {
        for curve in ["brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"] {
            let der = try synthesise(plainName, key: .ellipticCurve(curve), serial: [0xAB, 0xCD])
            let certificate = try CardCertificate(derEncoded: der)

            XCTAssertEqual(certificate.subjectName, "CN=Test Holder,OU=Example Certification Unit," +
                           "O=Example Issuing Authority,C=ZZ")
            XCTAssertEqual(certificate.issuerName, certificate.subjectName)
            XCTAssertEqual(certificate.serialNumber, "ABCD")
            XCTAssertEqual(certificate.publicKeyAlgorithm, "id-ecPublicKey")
            XCTAssertEqual(certificate.signatureAlgorithm, "ecdsa-with-SHA256")
            XCTAssertLessThan(certificate.notBefore, certificate.notAfter)
            // Every display field is populated: a citizen holding a Brainpool
            // card sees the same eight rows as anyone else.
            let fields = certificate.fields()
            for field in CertificateField.allCases {
                XCTAssertFalse(fields[field]?.isEmpty ?? true, "\(field) is empty for \(curve)")
            }
        }
    }

    /// One reader means one rendering. A Brainpool certificate and a NIST one
    /// with the same distinguished name must produce the SAME string.
    ///
    /// This is the property that a swift-certificates-plus-OpenSSL-fallback
    /// design could not have: the two render names differently, so a card
    /// holder's name would have been displayed one way or another depending on
    /// which curve their key happened to use.
    func testTheRenderingDoesNotDependOnTheKeyAlgorithm() throws {
        let name = [
            Attribute("C", "ZZ"),
            Attribute("O", "Example Issuing Authority"),
            Attribute("2.5.4.97", "VATZZ-999"),
            Attribute("CN", "Ünicode Hølder")
        ]
        var renderings = Set<String>()
        for curve in ["prime256v1", "brainpoolP256r1", "secp384r1", "brainpoolP512r1"] {
            let der = try synthesise(name, key: .ellipticCurve(curve))
            renderings.insert(try CardCertificate(derEncoded: der).subjectName)
        }
        let rsa = try synthesise(name, key: .rsa2048)
        renderings.insert(try CardCertificate(derEncoded: rsa).subjectName)

        XCTAssertEqual(renderings.count, 1,
                       "the same distinguished name rendered \(renderings.count) different ways " +
                       "depending on the key algorithm: \(renderings.sorted())")
    }

    // MARK: - The three fixed defects

    /// DEFECT 1, FIXED. The old rendering escaped every non-ASCII octet to `\XX`.
    ///
    /// `ASN1_STRFLGS_ESC_MSB` turns "Ünicode Hølder" into
    /// `\C3\9Cnicode H\C3\B8lder`. On a national eID whose holders' names are
    /// Cyrillic, that is EVERY name, shown to its owner as unreadable
    /// hexadecimal. The flag is gone; `LegacyX509Oracle` keeps the old
    /// rendering so both are visible side by side.
    func testNonASCIINamesAreNoLongerEscapedToHexadecimal() throws {
        let der = try synthesise([
            Attribute("C", "ZZ"),
            Attribute("O", "Example Issuing Authority"),
            Attribute("CN", "Ünicode Hølder")
        ])
        let certificate = try CardCertificate(derEncoded: der)

        XCTAssertEqual(certificate.subjectName,
                       "CN=Ünicode Hølder,O=Example Issuing Authority,C=ZZ")
        XCTAssertEqual(LegacyX509Oracle.subjectName(derEncoded: der),
                       "CN=\\C3\\9Cnicode H\\C3\\B8lder,O=Example Issuing Authority,C=ZZ",
                       "the defect this fix removes is not reproducing")
    }

    /// DEFECT 2, FIXED. The old serial rendering returned "-1" for any serial
    /// above 63 bits.
    ///
    /// `ASN1_INTEGER_get` returns a C `long`. RFC 5280 §4.1.2.2 permits twenty
    /// octets and public CAs are required to use at least eight of entropy, so
    /// this was not an edge case — it was the normal case. The old path showed
    /// the user "-1" as the serial number of their own certificate.
    func testTheOldSerialRenderingReturnedMinusOne() throws {
        let twentyOctets: [UInt8] = [0x5A, 0x6B, 0x7C, 0x8D, 0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D,
                                     0x5E, 0x6F, 0x70, 0x81, 0x92, 0x93, 0xA4, 0xB5, 0xC6, 0xD7]
        let der = try synthesise(plainName, serial: twentyOctets)

        XCTAssertEqual(LegacyX509Oracle.serialNumber(derEncoded: der), "-1",
                       "the defect this fix removes is not reproducing")
        let certificate = try CardCertificate(derEncoded: der)
        XCTAssertEqual(certificate.serialNumber, "5A6B7C8D9E0F1A2B3C4D5E6F70819293A4B5C6D7")
    }

    // Defect 3, trailing bytes after a complete certificate, is held by
    // CertificateHostileInputTests.testTrailingGarbageIsRejected.

    // MARK: - Serial numbers must be unambiguous

    /// THE COLLISION. Serial -1 and serial +1 are different certificates and
    /// must not render the same string.
    ///
    /// `ASN1_INTEGER_to_BN` yields a BIGNUM whose sign is a separate field, and
    /// `BN_bn2bin` writes the magnitude only — so a reader that ignores the sign
    /// renders both as "01". This is the identifier a host shows a user as
    /// identity, and it comes off a card nobody controls.
    func testSerialsOfOppositeSignDoNotCollide() throws {
        let positive = try CardCertificate(
            derEncoded: try synthesise(plainName, serial: [0x01], negative: false))
        let negative = try CardCertificate(
            derEncoded: try synthesise(plainName, serial: [0x01], negative: true))

        XCTAssertEqual(positive.serialNumber, "01")
        XCTAssertEqual(negative.serialNumber, "-01")
        XCTAssertNotEqual(positive.serialNumber, negative.serialNumber,
                          "serial +1 and serial -1 render identically")
    }

    /// A zero serial must render as something, not as the empty string.
    ///
    /// `BN_num_bits` is 0 for zero, so the magnitude has no octets at all and a
    /// naive renderer produces "". RFC 5280 forbids a zero serial; this reads it
    /// anyway rather than refusing a card that would otherwise work.
    func testAZeroSerialRendersAsZeroAndNotAsNothing() throws {
        let certificate = try CardCertificate(derEncoded: try synthesise(plainName, serial: [0x00]))
        XCTAssertEqual(certificate.serialNumber, "00")
        XCTAssertFalse(certificate.serialNumber.isEmpty)
        XCTAssertEqual(certificate.fields()[.serialNumber], "00")
    }

    /// Every serial in a set of distinct values renders to a distinct string.
    ///
    /// Stated as the property rather than as a list of cases, because the
    /// property is what matters: no two distinct serials may collide.
    func testDistinctSerialsRenderDistinctly() throws {
        let cases: [([UInt8], Bool)] = [
            ([0x00], false),
            ([0x01], false), ([0x01], true),
            ([0x2A], false), ([0x2A], true),
            ([0xD1, 0xE2], false), ([0xD1, 0xE2], true),
            ([0x5A, 0x6B, 0x7C, 0x8D, 0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D,
              0x5E, 0x6F, 0x70, 0x81, 0x92, 0x93, 0xA4, 0xB5, 0xC6, 0xD7], false)
        ]
        var rendered: [String: String] = [:]
        for (magnitude, negative) in cases {
            let label = "\(negative ? "-" : "+")\(binToHexRep(magnitude))"
            let der = try synthesise(plainName, serial: magnitude, negative: negative)
            let text = try CardCertificate(derEncoded: der).serialNumber
            if let clash = rendered[text] {
                XCTFail("serial \(label) and serial \(clash) both render as \"\(text)\"")
            }
            rendered[text] = label
        }
        XCTAssertEqual(rendered.count, cases.count)
    }

    /// The rendering matches `openssl x509 -serial`, which is the tool a user
    /// would check it against.
    func testTheSerialRenderingMatchesTheReferenceTool() throws {
        let expectations: [([UInt8], Bool, String)] = [
            ([0x01], false, "01"),
            ([0x01], true, "-01"),
            ([0x00], false, "00"),
            ([0xD1, 0xE2], true, "-D1E2")
        ]
        for (magnitude, negative, expected) in expectations {
            let der = try synthesise(plainName, serial: magnitude, negative: negative)
            XCTAssertEqual(try CardCertificate(derEncoded: der).serialNumber, expected)
        }
    }

    // MARK: - Name rendering

    /// eIDAS attribute types are NAMED, not printed as dotted object
    /// identifiers.
    ///
    /// `organizationIdentifier` (2.5.4.97) and `serialNumber` (2.5.4.5) both
    /// appear in citizen certificates, and neither has a short name — so
    /// `XN_FLAG_FN_SN` falls back to the long one, which is what a reader wants
    /// to see. The oracle prints `2.5.4.97=` for these, because it names only
    /// nine attribute types; that is a regression this library does NOT have and
    /// must not acquire, which is why it is asserted rather than assumed.
    func testEIDASAttributeTypesAreNamedNotNumbered() throws {
        let der = try synthesise([
            Attribute("C", "ZZ"),
            Attribute("2.5.4.97", "VATZZ-999"),
            Attribute("2.5.4.5", "PNOZZ-12345"),
            Attribute("CN", "Test Holder")
        ])
        let certificate = try CardCertificate(derEncoded: der)

        XCTAssertEqual(certificate.subjectName,
                       "CN=Test Holder,serialNumber=PNOZZ-12345,organizationIdentifier=VATZZ-999,C=ZZ")
        XCTAssertFalse(certificate.subjectName.contains("2.5.4."),
                       "an attribute type came out as a dotted OID: \(certificate.subjectName)")
    }

    /// The nine attribute types the oracle also names, plus comma escaping,
    /// render identically in both implementations.
    func testCommonAttributeTypesAndEscapingMatchTheOracle() throws {
        let der = try synthesise([
            Attribute("C", "ZZ"),
            Attribute("ST", "Example Province"),
            Attribute("L", "Example City"),
            Attribute("O", "Comma, Incorporated"),
            Attribute("OU", "Example Certification Unit"),
            Attribute("CN", "Test Holder")
        ])
        let certificate = try CardCertificate(derEncoded: der)
        let oracle = try Certificate(derEncoded: der)

        XCTAssertEqual(certificate.subjectName, String(describing: oracle.subject))
        XCTAssertTrue(certificate.subjectName.contains("O=Comma\\, Incorporated"),
                      "the comma should be escaped, not dropped: \(certificate.subjectName)")
    }
}
