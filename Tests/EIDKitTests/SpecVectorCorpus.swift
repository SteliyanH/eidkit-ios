//
//  SpecVectorCorpus.swift
//  EIDKitTests
//
//  THE ORACLE. Loads Fixtures/spec-known-answer-vectors.json and enforces the
//  one rule that makes it an oracle rather than a mirror: every vector names
//  the document, the clause and the worked example it came from, or names the
//  independent implementation that computed it and the clause that computation
//  implements.
//
//  WHY THIS EXISTS AND WHY IT WAS BUILT BEFORE ANYTHING WAS REWRITTEN.
//  The crypto core is to be reimplemented from the published standards. Writing
//  the replacement and its expectations at the same time is how a wrong check
//  and wrong code come to agree — both look green and neither is right. So the
//  vectors were derived from the specifications FIRST, cross-checked against a
//  second independent implementation, and only then run against the code that
//  exists. The working implementation is a check on the vectors; the vectors
//  are not a description of the implementation.
//
//  NOT ONE VALUE IN THE FIXTURE WAS TAKEN FROM THIS LIBRARY'S OUTPUT. Every
//  entry is either printed in a public standard or computed by BouncyCastle,
//  and the two agree wherever both exist. A vector that had been adjusted until
//  the implementation passed would be worth nothing, and the fixture records
//  provenance per entry so that claim can be audited rather than trusted.
//
//  NO CARD ANYWHERE. Every octet here is from ICAO Doc 9303, BSI TR-03110,
//  RFC 4493, RFC 5639, FIPS 186-4 or NIST SP 800-38A/B. They are the same for
//  every document and every card in the world.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

/// A single field of a vector: text, hexadecimal or an integer.
enum SpecScalar: Decodable, Equatable {
    case text(String)
    case number(Int)

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let value = try? container.decode(Int.self) {
            self = .number(value)
            return
        }
        self = .text(try container.decode(String.self))
    }
}

/// The publication a vector is traceable to.
struct SpecDocument: Decodable, Sendable {
    let title: String
    let edition: String
}

/// Where a vector's expected value came from.
enum SpecProvenance: String, Decodable, Sendable {
    /// Printed in the standard.
    case published
    /// Computed by BouncyCastle; the standard defines the procedure but
    /// tabulates no answer for these inputs.
    case bouncycastle
    /// Printed in the standard AND independently reproduced by BouncyCastle.
    case publishedAndBouncyCastle = "published+bouncycastle"

    var isPublished: Bool { self != .bouncycastle }
    var isIndependentlyComputed: Bool { self != .published }
}

struct SpecVector: Decodable, Sendable {
    let vectorName: String
    let group: String
    let document: String
    let clause: String
    let example: String
    let provenance: SpecProvenance
    let citationStatus: String
    let inputs: [String: SpecScalar]
    let expected: [String: SpecScalar]
    let generator: [String: String]?
    let note: String?

    // MARK: Field access
    //
    // These trap rather than return an optional, deliberately. A missing field
    // is a broken fixture, and a test that silently skips a broken fixture is
    // the failure mode this whole corpus exists to prevent.

    private func scalar(_ field: String, _ map: [String: SpecScalar]) -> SpecScalar {
        guard let value = map[field] else {
            preconditionFailure("vector \(vectorName) has no field '\(field)'")
        }
        return value
    }

    private func string(_ field: String, _ map: [String: SpecScalar]) -> String {
        guard case .text(let value) = scalar(field, map) else {
            preconditionFailure("field '\(field)' of \(vectorName) is not text")
        }
        return value
    }

    /// A hexadecimal input field, decoded.
    func inputBytes(_ field: String) -> [UInt8] { hexToBytes(string(field, inputs)) }
    /// A hexadecimal expectation, decoded.
    func expectedBytes(_ field: String) -> [UInt8] { hexToBytes(string(field, expected)) }
    /// A hexadecimal expectation, left as the uppercase string the fixture holds.
    func expectedHex(_ field: String) -> String { string(field, expected) }
    func inputText(_ field: String) -> String { string(field, inputs) }
    func expectedText(_ field: String) -> String { string(field, expected) }

    func inputNumber(_ field: String) -> Int {
        guard case .number(let value) = scalar(field, inputs) else {
            preconditionFailure("field '\(field)' of \(vectorName) is not a number")
        }
        return value
    }

    func hasInput(_ field: String) -> Bool { inputs[field] != nil }

    /// What a failing assertion should print: enough to find the value in the
    /// document without opening the fixture.
    var citation: String {
        "\(vectorName) [\(document) \(clause) — \(example); \(provenance.rawValue)]"
    }
}

struct SpecCorpus: Decodable, Sendable {
    let corpusVersion: Int
    let purpose: String
    let documents: [String: SpecDocument]
    let vectors: [SpecVector]

    enum LoadFailure: Error, CustomStringConvertible {
        case notInBundle
        var description: String {
            "spec-known-answer-vectors.json is not in the test bundle"
        }
    }

    static func load() throws -> SpecCorpus {
        guard let url = Bundle.module.url(forResource: "spec-known-answer-vectors",
                                          withExtension: "json",
                                          subdirectory: "Fixtures")
                ?? Bundle.module.url(forResource: "spec-known-answer-vectors",
                                     withExtension: "json") else {
            throw LoadFailure.notInBundle
        }
        return try JSONDecoder().decode(SpecCorpus.self, from: Data(contentsOf: url))
    }

    func vectors(in group: String) -> [SpecVector] { vectors.filter { $0.group == group } }

    func vector(named name: String) -> SpecVector {
        guard let found = vectors.first(where: { $0.vectorName == name }) else {
            preconditionFailure("no vector named '\(name)' in the corpus")
        }
        return found
    }
}

/// THE CITABILITY RULE, MECHANISED.
///
/// The council's rule for this corpus is that a vector whose clause cannot be
/// named does not go in. A rule nobody checks is a rule nobody keeps, so it is
/// checked here: a vector with an empty citation, or one naming a document the
/// fixture does not describe, fails the suite.
@Suite("The known-answer corpus is traceable")
struct SpecVectorCorpusTests {

    private let corpus: SpecCorpus

    init() throws { corpus = try SpecCorpus.load() }

    @Test
    func everyVectorNamesADocumentAClauseAndAnExample() {
        for vector in corpus.vectors {
            #expect(!vector.document.isEmpty, "\(vector.vectorName) names no document")
            #expect(!vector.clause.isEmpty, "\(vector.vectorName) names no clause")
            #expect(!vector.example.isEmpty, "\(vector.vectorName) names no example")
            #expect(corpus.documents[vector.document] != nil,
                    "\(vector.vectorName) cites '\(vector.document)', which the corpus does not describe")
        }
    }

    /// A vector nobody published must say which implementation produced it and
    /// through which call. "Computed by the code under test" is the one
    /// provenance that can never appear, and the way to keep it from appearing
    /// is to require a named external generator for every unpublished entry.
    @Test
    func everyUnpublishedVectorNamesItsGenerator() {
        for vector in corpus.vectors where vector.provenance.isIndependentlyComputed {
            let generator = vector.generator
            #expect(generator?["tool"] == "BouncyCastle", "\(vector.citation) names no generator tool")
            #expect(generator?["version"]?.isEmpty == false, "\(vector.citation) names no generator version")
            #expect(generator?["api"]?.isEmpty == false, "\(vector.citation) names no generator call")
        }
    }

    @Test
    func everyDocumentNamesItsEdition() {
        for (key, document) in corpus.documents {
            #expect(!document.title.isEmpty, "document '\(key)' has no title")
            #expect(!document.edition.isEmpty, "document '\(key)' has no edition")
        }
    }

    /// Vector names are how a failure is traced back to a clause. Two vectors
    /// with one name makes that impossible.
    @Test
    func vectorNamesAreUnique() {
        let names = corpus.vectors.map(\.vectorName)
        #expect(Set(names).count == names.count, "the corpus contains duplicate vector names")
    }

    /// A floor, in the same spirit as the gates' own floors. A corpus that
    /// silently shrinks — a fixture that failed to copy, a decode that dropped
    /// entries — reads exactly like a corpus that passed.
    @Test
    func theCorpusHasNotShrunk() {
        #expect(corpus.vectors.count >= 94,
                "the corpus holds \(corpus.vectors.count) vectors; it held 94 when this floor was written")
        for group in ["aesCmac", "aesMode", "keyDerivation", "paceGenericMapping",
                      "paceKeyAgreement", "paceAuthenticationToken", "paceNonce",
                      "secureMessaging3DES", "secureMessagingAES", "sendSequenceCounter",
                      "curveParameters"] {
            #expect(!corpus.vectors(in: group).isEmpty, "group '\(group)' is empty")
        }
    }
}
