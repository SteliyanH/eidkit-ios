//
//  WholeFileReadTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

// MARK: - A whole-file read and the card's padding

/// Mirrors the whole-file cases in `CardSessionTest` on the Android twin.
@Suite("A whole-file read cuts a BER object at its own length")
struct WholeFileReadTests {

    /// spec-cite ISO/IEC 8825-1 8.1.2 — the universal SEQUENCE tag, the shape
    /// a certificate file has. It belongs to the encoding and to no card.
    private static let sequenceTag: UInt8 = 0x30

    private func structure(_ payload: [UInt8]) throws -> [UInt8] {
        [Self.sequenceTag] + (try toAsn1Length(payload.count)) + payload
    }

    private func readWholeFile(answering data: [UInt8]) async throws -> [UInt8] {
        let raw = ScriptedCardTransport(script: [.init(response: success(data))])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        return try await session.readBinaryWholeFile()
    }

    /// WATCHED TO FAIL BEFORE THE FIX. An object whose last octet is zero
    /// keeps it: trimming every trailing zero took it off, and a certificate
    /// whose signature ended in one stopped parsing.
    @Test
    func anObjectThatEndsInAZeroOctetKeepsIt() async throws {
        let object = try structure(syntheticFileContents(size: 40) + [0])
        #expect(try await readWholeFile(answering: object + [UInt8](repeating: 0, count: 16)) == object)
    }

    @Test
    func anObjectWithMoreAfterItOnlyLosesTheZeroes() async throws {
        let object = try structure(syntheticFileContents(size: 40))
        let trailer = syntheticFileContents(size: 3)
        let answer = object + trailer + [UInt8](repeating: 0, count: 16)
        #expect(try await readWholeFile(answering: answer) == object + trailer)
    }

    /// A one-octet file is that octet, not an empty object whose length is padding.
    @Test
    func oneOctetIsThatOctet() async throws {
        let octet = syntheticFileContents(size: 1)
        #expect(try await readWholeFile(answering: octet + [UInt8](repeating: 0, count: 16)) == octet)
    }

    @Test
    func onlyPaddingIsAnEmptyFile() async throws {
        #expect(try await readWholeFile(answering: [UInt8](repeating: 0, count: 16)).isEmpty)
    }
}
