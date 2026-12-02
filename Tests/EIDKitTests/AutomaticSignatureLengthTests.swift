//
//  AutomaticSignatureLengthTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// `"signatureLength": "auto"` — the length a key slot signs at, read from the
/// certificate the operation has already read, instead of a number the profile
/// author had to guess. Mirrors `AutomaticSignatureLengthTest` on the Android
/// twin.
///
/// WHY IT EXISTS. On the first real card the profile asked for more octets than
/// the card's key produces, the card answered with a warning instead of
/// success, and signing failed. The card's own certificate already carried the
/// right answer.
///
/// Every key here is generated and every name invented.
@Suite("A key slot can read its signature length off the certificate")
struct AutomaticSignatureLengthTests {

    // MARK: - Reading the length off a certificate

    @Test
    func anRSACertificateSignsAtItsModulusLength() throws {
        let der = try certificate(.rsa2048)
        #expect(try CardCertificate.signatureLength(derEncoded: der, keyType: .rsa) == 256)
    }

    @Test
    func anECCertificateSignsAtTwiceItsCurveOrder() throws {
        #expect(try CardCertificate.signatureLength(derEncoded: certificate(.ellipticCurve("brainpoolP256r1")),
                                                    keyType: .ec) == 64)
        #expect(try CardCertificate.signatureLength(derEncoded: certificate(.ellipticCurve("secp384r1")),
                                                    keyType: .ec) == 96)
    }

    @Test
    func aKeyOfTheOtherKindHasNoLength() throws {
        #expect(try CardCertificate.signatureLength(derEncoded: certificate(.rsa2048), keyType: .ec) == nil)
        #expect(try CardCertificate.signatureLength(derEncoded: certificate(.ellipticCurve("brainpoolP256r1")),
                                                    keyType: .rsa) == nil)
    }

    @Test
    func anUnreadableCertificateIsATypedError() {
        #expect(throws: CardError.malformedCertificate) {
            try CardCertificate.signatureLength(derEncoded: Array(0..<8), keyType: .rsa)
        }
    }

    // MARK: - The profile's side

    @Test
    func autoLoadsAsALengthToReadLater() throws {
        let slot = try #require(try Fixtures.profile(automaticRSA).key(named: "signing").slot(for: .rsa))
        #expect(slot.signatureLength == nil, "auto is carried as no fixed length")
    }

    @Test
    func anyOtherWordIsRefusedAtLoad() {
        let json = Fixtures.mutating(Fixtures.exampleCard, replace: Self.fixedRSA, with: "\"signatureLength\": \"max\"")
        do {
            _ = try Fixtures.profile(json)
            Issue.record("expected the load to refuse a word other than auto")
        } catch ProfileError.invalidValue(let path, _) {
            #expect(path.hasSuffix("signatureLength"))
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }

    @Test
    func theLengthIsReadFromTheCertificateInTheContext() throws {
        let context = OperationContext(keyType: .rsa,
                                       values: [ContextKey.certificate: .bytes(try certificate(.rsa2048))])
        #expect(try interpreter(automaticRSA).resolveInt(Self.signatureLength, context: context) == 256)
    }

    @Test
    func withNoCertificateReadYetAutoRefusesRatherThanGuesses() throws {
        do {
            _ = try interpreter(automaticRSA).resolveInt(Self.signatureLength, context: OperationContext(keyType: .rsa))
            Issue.record("expected a refusal")
        } catch ProfileError.invalidValue(_, let reason) {
            #expect(reason.contains(ContextKey.certificate), "the message says what is missing")
        }
    }

    @Test
    func aCertificateForTheOtherKeyTypeIsRefused() throws {
        let automaticEC = Fixtures.mutating(Fixtures.exampleCard, replace: Self.fixedEC,
                                            with: "\"signatureLength\": \"auto\"")
        let context = OperationContext(keyType: .ec,
                                       values: [ContextKey.certificate: .bytes(try certificate(.rsa2048))])
        #expect(throws: ProfileError.self) {
            try interpreter(automaticEC).resolveInt(Self.signatureLength, context: context)
        }
    }

    @Test
    func aFixedLengthIsStillUsedAsWritten() throws {
        let context = OperationContext(keyType: .rsa)
        #expect(try interpreter(Fixtures.exampleCard).resolveInt(Self.signatureLength, context: context) == 512)
    }

    // MARK: - Helpers

    private static let fixedRSA = "\"signatureLength\": 512"
    private static let fixedEC = "\"signatureLength\": 256"
    private static let signatureLength = ProfileValue.reference("keys.signing.signatureLength")

    private var automaticRSA: String {
        Fixtures.mutating(Fixtures.exampleCard, replace: Self.fixedRSA, with: "\"signatureLength\": \"auto\"")
    }

    private func interpreter(_ json: String) throws -> StepInterpreter {
        let session = CardSession(profile: try Fixtures.profile(json),
                                  chain: CardTransportChain(raw: ScriptedCardTransport(script: []),
                                                            recording: false,
                                                            logging: false))
        return StepInterpreter(session: session)
    }

    private func certificate(_ key: SynthesisedCertificates.KeyKind) throws -> [UInt8] {
        try #require(SynthesisedCertificates.certificate(subject: [.init("CN", "Invented Holder")], key: key))
    }
}
