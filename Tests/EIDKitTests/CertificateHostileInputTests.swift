//
//  CertificateHostileInputTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Certificates arrive from a card this library does not control, over a link it
/// does not control either. Every input below must leave `CardCertificate` as a
/// typed `CardError` and never as a trap.
///
/// The shape of this file follows `CardAccessHostileInputTests`: the point is
/// not that each individual case is likely, it is that the parser has no path
/// that indexes, unwraps or allocates on the strength of a length a card
/// supplied.
///
/// One reader, so one place for this to go wrong — and `swift-asn1`'s PEM
/// decoder is the only other thing in the path. Nothing outside this library's
/// taxonomy may reach a caller: an `ASN1Error` escaping from the PEM initialiser
/// would be as much a defect as a crash.
final class CertificateHostileInputTests: XCTestCase {

    private func assertRejected(_ bytes: [UInt8],
                                _ description: String,
                                file: StaticString = #filePath,
                                line: UInt = #line) {
        XCTAssertThrowsError(try CardCertificate(derEncoded: bytes),
                             "\(description) was accepted as a certificate",
                             file: file, line: line) { error in
            XCTAssertTrue(error is CardError,
                          "\(description) threw \(type(of: error)), which is not in the taxonomy",
                          file: file, line: line)
        }
    }

    // MARK: - Nothing, and nearly nothing

    func testEmptyInputIsRejected() {
        assertRejected([], "an empty certificate")
    }

    func testASingleTagByteIsRejected() {
        assertRejected([0x30], "a bare SEQUENCE tag with no length")
    }

    func testALengthWithNoContentIsRejected() {
        assertRejected([0x30, 0x82], "a two-octet length prefix with no length")
    }

    // MARK: - Lengths that lie

    /// A four-octet length claiming two gigabytes, in nine bytes of input.
    ///
    /// This is the case that matters most: a parser that trusts the length
    /// allocates or reads two gigabytes on the strength of four octets a card
    /// chose.
    func testAnAbsurdLengthIsRejectedWithoutAllocating() {
        assertRejected([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x02, 0x01, 0x01],
                       "a SEQUENCE claiming 2 GiB of content")
    }

    func testALengthLongerThanTheBufferIsRejected() {
        assertRejected([0x30, 0x7F] + [UInt8](repeating: 0x00, count: 4),
                       "a SEQUENCE claiming more content than was supplied")
    }

    func testAnIndefiniteLengthIsRejected() {
        // BER permits it; DER does not, and a certificate is DER.
        assertRejected([0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00],
                       "an indefinite-length SEQUENCE")
    }

    // MARK: - Structure that is not a certificate

    func testAnIntegerIsNotACertificate() {
        assertRejected([0x02, 0x01, 0x01], "a bare INTEGER")
    }

    func testAnEmptySequenceIsNotACertificate() {
        assertRejected([0x30, 0x00], "an empty SEQUENCE")
    }

    func testAllZeroesIsRejected() {
        assertRejected([UInt8](repeating: 0x00, count: 512), "512 zero octets")
    }

    func testAllOnesIsRejected() {
        assertRejected([UInt8](repeating: 0xFF, count: 512), "512 octets of 0xFF")
    }

    // MARK: - Damage to a certificate that was valid

    private func validCertificate(file: StaticString = #filePath, line: UInt = #line) throws -> [UInt8] {
        try XCTUnwrap(SynthesisedCertificates.certificate(subject: [
            SynthesisedCertificates.Attribute("C", "ZZ"),
            SynthesisedCertificates.Attribute("CN", "Test Holder")
        ], key: .ellipticCurve("prime256v1")), file: file, line: line)
    }

    /// Truncation at every eighth of the way through a real certificate.
    ///
    /// One of these lands mid-length, one mid-tag, one mid-content. None may
    /// crash.
    func testTruncationAtEveryDepthIsRejected() throws {
        let der = try validCertificate()
        for divisor in 1...8 {
            let cut = der.count * divisor / 9
            assertRejected(Array(der.prefix(cut)), "a certificate truncated to \(cut) of \(der.count) octets")
        }
    }

    /// Trailing bytes after a complete certificate.
    ///
    /// A card that appends padding, or a read that over-runs the file, produces
    /// exactly this. It must not be silently accepted, because the bytes the
    /// caller then fingerprints are not the bytes that were verified.
    func testTrailingGarbageIsRejected() throws {
        let der = try validCertificate()
        assertRejected(der + [0xAA, 0xBB, 0xCC], "a certificate with three trailing octets")
    }

    /// Every single-octet corruption of the first thirty-two octets — the
    /// version, serial and algorithm identifier, where the structure is densest.
    ///
    /// This does NOT assert that each one is rejected: flipping a bit inside a
    /// serial number produces a different but perfectly valid certificate. It
    /// asserts that each one either parses or throws a `CardError`, and never
    /// does anything else.
    func testSingleOctetCorruptionNeverTraps() throws {
        let der = try validCertificate()
        for index in 0..<min(32, der.count) {
            var damaged = der
            damaged[index] ^= 0xFF
            do {
                _ = try CardCertificate(derEncoded: damaged)
            } catch let error as CardError {
                XCTAssertNotNil(error.errorDescription, "octet \(index) produced an undescribable error")
            } catch {
                XCTFail("octet \(index) threw \(type(of: error)), which is not in the taxonomy")
            }
        }
    }

    // MARK: - Unknown algorithms

    /// An unusual key algorithm is a reason to stop decoding the KEY, never a
    /// reason to stop reading the certificate.
    ///
    /// Brainpool is the case that matters, because it is the TR-03110 default,
    /// but the requirement is general — `secp256k1` is here because it is a
    /// perfectly valid curve that no eID uses, and the reader must not care.
    func testAnUnusualKeyAlgorithmDoesNotPreventReadingTheCertificate() throws {
        for curve in ["brainpoolP256r1", "brainpoolP320r1", "secp256k1"] {
            let der = try XCTUnwrap(SynthesisedCertificates.certificate(subject: [
                SynthesisedCertificates.Attribute("C", "ZZ"),
                SynthesisedCertificates.Attribute("CN", "Test Holder")
            ], key: .ellipticCurve(curve)), "could not synthesise a \(curve) certificate")

            let certificate = try CardCertificate(derEncoded: der)
            XCTAssertEqual(certificate.subjectName, "CN=Test Holder,C=ZZ")
            XCTAssertEqual(certificate.publicKeyAlgorithm, "id-ecPublicKey")
        }
    }

    // MARK: - PEM

    func testMalformedPEMIsRejected() {
        let cases: [(String, String)] = [
            ("empty", ""),
            ("no armour", "just some text"),
            ("header only", "-----BEGIN CERTIFICATE-----"),
            ("unterminated", "-----BEGIN CERTIFICATE-----\nMIIB\n"),
            ("not base64", "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----"),
            ("wrong discriminator", "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----")
        ]
        for (description, pem) in cases {
            XCTAssertThrowsError(try CardCertificate(pemEncoded: pem),
                                 "\(description) was accepted as PEM") { error in
                XCTAssertEqual(error as? CardError, .malformedCertificate,
                               "\(description) threw \(error) instead of malformedCertificate")
            }
        }
    }

    /// A PEM document that IS well formed but whose payload is not a
    /// certificate.
    func testWellFormedPEMCarryingRubbishIsRejected() {
        let pem = """
        -----BEGIN CERTIFICATE-----
        AgEB
        -----END CERTIFICATE-----
        """
        XCTAssertThrowsError(try CardCertificate(pemEncoded: pem)) { error in
            XCTAssertEqual(error as? CardError, .malformedCertificate)
        }
    }
}
