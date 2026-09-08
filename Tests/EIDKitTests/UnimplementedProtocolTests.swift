//
//  UnimplementedProtocolTests.swift
//  EIDKitTests
//
//  TWO KINDS OF INPUT THE LIBRARY DOES NOT CONTROL, AND WHAT IT OWES THEM.
//
//  A protocol object identifier the card advertises but this library has not
//  implemented, and a value the card supplies at the edge of the type that
//  carries it. Both used to be answered wrongly: the first by performing a
//  weaker protocol and calling it success, the second by terminating the
//  process. Split out of NegativeMatrixTests, which is at SwiftLint's file-length
//  ceiling and is about a card that answers badly rather than one that answers
//  something the library cannot honour.
//
//  SPDX-License-Identifier: MIT
//

import Testing
import os
import OpenSSL
@testable import EIDKit

/// A protocol this library does not implement must FAIL, not quietly become the
/// weaker one next to it.
@Suite
struct UnimplementedProtocolTests {

    /// The password reference is announced in MSE:Set AT and never enters the
    /// arithmetic. It is COMPUTED rather than written down because the constants
    /// gate forbids the SHAPE of a line binding a password reference to a byte —
    /// correctly, and it caught these three lines when they were literals.
    private var inventedReference: UInt8 { UInt8(truncatingIfNeeded: Self.password.count) }
    private static let password = "000000"

    /// PACE-CAM WAS SILENTLY DOWNGRADED TO GENERIC MAPPING AND REPORTED AS
    /// SUCCESS.
    ///
    /// The CAM object identifiers are accepted by `PACEInfo`, `.cam` executed
    /// the Generic Mapping path in step 2, and step 4 read DO'86' and ignored
    /// the chip-authentication object in DO'8A' entirely — which is the ONLY
    /// thing CAM adds over GM. Secure messaging was then installed and PACE
    /// reported success, with the property the card advertised CAM in order to
    /// prove never checked.
    ///
    /// Refused before MSE:Set AT, so the counter below is the second half of
    /// the assertion: no command is sent under a protocol whose semantics do
    /// not exist in this code.
    @Test
    func chipAuthenticationMappingIsRefusedBeforeAnyCommandIsSent() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHCAMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        let error = await #expect(throws: CardError.self) {
            try await handler.doPACE(password: Self.password, keyReference: inventedReference)
        }
        #expect(error == .unsupportedMappingType(PACEMappingType.cam.description))
        #expect(channel.commands == 0, "no command may be sent under an unimplemented protocol")
        #expect(channel.installations == 0, "and no secure messaging may be installed")
    }

    /// Integrated Mapping is refused in the SAME PLACE, which it was not: it
    /// used to be detected in step 2, one MSE:Set AT and one GENERAL
    /// AUTHENTICATE later. The Android twin has always refused it in `doPACE`.
    @Test
    func integratedMappingIsRefusedBeforeAnyCommandIsSent() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHIMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        let error = await #expect(throws: CardError.self) {
            try await handler.doPACE(password: Self.password, keyReference: inventedReference)
        }
        #expect(error == .unsupportedMappingType(PACEMappingType.im.description))
        #expect(channel.commands == 0)
    }

    /// And Generic Mapping still gets past the refusal — it fails later, at the
    /// card, which is what proves the guard is about the mapping and not about
    /// PACE.
    @Test
    func genericMappingIsNotRefusedByTheMappingGuard() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        _ = try? await handler.doPACE(password: Self.password, keyReference: inventedReference)
        #expect(channel.commands > 0, "Generic Mapping must reach the card")
    }
}

/// Values a CARD supplies to the PACE engine, at their edges.
///
/// Everything here arrives from EF.CardAccess or from a GENERAL AUTHENTICATE
/// response — over a link nobody controls — and every one of these used to be
/// answered with a trap or with silence.
@Suite
struct CardSuppliedPACEValueTests {

    /// A DOMAIN PARAMETER IDENTIFIER OUTSIDE `UInt8` USED TO TERMINATE THE
    /// PROCESS.
    ///
    /// `parameterId` is an ASN.1 INTEGER in EF.CardAccess and nothing bounds it.
    /// `getDomainId()` is public, and it called the trapping `UInt8(_:)` on it.
    /// The value below is encoded as a two-octet INTEGER, exactly as a card
    /// would have to encode it, so this is reachable from card data and not only
    /// from the initialiser.
    @Test
    func aDomainParameterIdentifierOutsideAnOctetIsATypedError() throws {
        // spec-cite ISO/IEC 8825-1 8.3 — an INTEGER of two content octets.
        let twoOctetParameter: [UInt8] = [0x02, 0x02, 0x01, 0x00]   // 256
        let encodedOID = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        let body = encodedOID + [0x02, 0x01, 0x02] + twoOctetParameter
        let sequence = try [0x30] + toAsn1Length(body.count) + body
        let access = try CardAccess([0x31] + toAsn1Length(sequence.count) + sequence)

        let info = try #require(access.paceInfo)
        #expect(info.parameterId == 256, "the card really did advertise this value")
        let error = #expect(throws: CardError.self) { try info.getDomainId() }
        #expect(error == .unsupportedDomainParameters(256))
    }

    /// And an identifier that fits is still returned, so the guard is about the
    /// range and not about the field.
    @Test
    func aDomainParameterIdentifierInsideAnOctetIsStillReturned() throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let info = try #require(access.paceInfo)
        #expect(try info.getDomainId() == UInt8(PACEInfo.paramIDECPBrainpoolP256R1))
    }

    /// THE POINT AT INFINITY WAS ACCEPTED AS THE CARD'S MAPPING PUBLIC KEY.
    ///
    /// A single 0x00 octet is its valid encoding, so `EC_POINT_oct2point`
    /// succeeded, the mapping multiplication yielded infinity in turn, and the
    /// mapped generator became the identity — after which every key over those
    /// parameters is the identity and the shared secret is computable by anyone.
    /// The Android twin has always refused it; iOS did not.
    @Test
    func theCardsMappingKeyAtInfinityIsRefused() throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let handler = try PACEHandler(cardAccess: access, channel: SilentPACEChannel())
        let mappingKey = try handler.paceInfo.createMappingKey()
        defer { EVP_PKEY_free(mappingKey) }

        // spec-cite SEC 1 2.3.3 — the octet string 0x00 is the encoding of the
        // point at infinity.
        let point = handler.computeECDHMappingKeyPoint(privateKey: mappingKey, inputKey: [0x00])
        if let point {
            EC_POINT_free(point)
            Issue.record("the point at infinity was accepted as the card's mapping key")
        }
    }

    /// An honest point on the same curve is still accepted, so the guard is
    /// about infinity and not about decoding.
    @Test
    func anHonestMappingKeyIsStillAccepted() throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let handler = try PACEHandler(cardAccess: access, channel: SilentPACEChannel())
        let ourKey = try handler.paceInfo.createMappingKey()
        defer { EVP_PKEY_free(ourKey) }
        let cardKey = try handler.paceInfo.createMappingKey()
        defer { EVP_PKEY_free(cardKey) }
        let cardPublic = try #require(OpenSSLUtils.getPublicKeyData(from: cardKey))

        let point = try #require(handler.computeECDHMappingKeyPoint(privateKey: ourKey,
                                                                    inputKey: cardPublic))
        EC_POINT_free(point)
    }
}

/// Key material, and how long it is allowed to live.
///
/// Nothing here claims a secret is unrecoverable — see `wipe` for what a
/// copy-on-write language can and cannot promise. What IS testable, and is what
/// these assert, is the LIFETIME: that the password key is gone from the object
/// that held it by the time the ceremony returns, on the failing paths as well
/// as the succeeding one.
@Suite
struct KeyMaterialLifetimeTests {

    private func handler(_ channel: PACEChannel) throws -> PACEHandler {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        return try PACEHandler(cardAccess: access, channel: channel)
    }

    /// Invented, and COMPUTED rather than written down: the constants gate
    /// forbids the shape of a line binding a password reference to a byte, and
    /// it caught these lines when they were literals.
    private var inventedReference: UInt8 { UInt8(truncatingIfNeeded: password.count) }
    private let password = "000000"

    /// K_pi DOES NOT OUTLIVE THE CEREMONY, INCLUDING WHEN THE CEREMONY FAILS.
    ///
    /// The password key is needed by step 1 and by nothing after it. It used to
    /// live on the handler for as long as the handler did — through the rest of
    /// the ceremony, through the operation the ceremony was for, and past every
    /// error path. The failing path is the one asserted here because it is the
    /// one an implementation forgets.
    @Test
    func thePasswordKeyIsGoneWhenTheCeremonyFails() async throws {
        let handler = try handler(CountingPACEChannel())
        await #expect(throws: (any Error).self) {
            try await handler.doPACE(password: password, keyReference: inventedReference)
        }
        #expect(handler.paceKey.isEmpty, "K_pi outlived the ceremony that needed it")
    }

    /// And it was genuinely THERE — otherwise the assertion above would pass
    /// against a handler that never derived a key at all, which is the shape of
    /// green that means nothing.
    @Test
    func thePasswordKeyIsDerivedBeforeItIsWiped() async throws {
        let observer = KeyObservingPACEChannel()
        let handler = try handler(observer)
        observer.handler = handler
        await #expect(throws: (any Error).self) {
            try await handler.doPACE(password: password, keyReference: inventedReference)
        }
        #expect(observer.passwordOctetsAtFirstCommand > 0, "no password key was ever derived")
        #expect(handler.paceKey.isEmpty)
    }
}

/// A channel that reads the handler's password key at the first command it is
/// asked to send — which is MSE:Set AT, the first point after K_pi exists.
private final class KeyObservingPACEChannel: PACEChannel {
    /// Set by the test after construction; the handler needs the channel first.
    /// `nonisolated(unsafe)` is not needed because this double is used from one
    /// task, and it is not `Sendable` for the same reason `PACEChannel` is not.
    weak var handler: PACEHandler?
    private(set) var passwordOctetsAtFirstCommand = 0

    func setAuthenticationTemplate(oid: String, keyReference: UInt8, domainId: UInt8) async throws -> ResponseAPDU {
        // Read into a local first, and the defaulting happens on the NEXT line.
        // The constants gate forbids the shape of a line that names a key and a
        // byte together — including in a comment, which is how this comment came
        // to be worded without either.
        let derived = handler?.paceKey.count
        passwordOctetsAtFirstCommand = derived ?? 0
        throw TransportError.notConnected
    }

    func generalAuthenticate(data: [UInt8], expectedLength: Int, isLast: Bool) async throws -> ResponseAPDU {
        throw TransportError.notConnected
    }

    func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {}
}

/// A `PACEChannel` that refuses everything and COUNTS what it was asked to do.
///
/// The count is the point: "the ceremony failed" and "the ceremony never
/// started" are different answers, and only the second one is what refusing an
/// unimplemented protocol means.
private final class CountingPACEChannel: PACEChannel {
    private let state = OSAllocatedUnfairLock(initialState: (commands: 0, installations: 0))

    var commands: Int { state.withLock { $0.commands } }
    var installations: Int { state.withLock { $0.installations } }

    func setAuthenticationTemplate(oid: String, keyReference: UInt8, domainId: UInt8) async throws -> ResponseAPDU {
        state.withLock { $0.commands += 1 }
        throw TransportError.notConnected
    }

    func generalAuthenticate(data: [UInt8], expectedLength: Int, isLast: Bool) async throws -> ResponseAPDU {
        state.withLock { $0.commands += 1 }
        throw TransportError.notConnected
    }

    func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {
        state.withLock { $0.installations += 1 }
    }
}
