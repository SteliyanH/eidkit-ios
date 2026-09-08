//
//  HostileProfileEditing.swift
//  EIDKitTests
//
//  BUILDING A HOSTILE PROFILE WITHOUT WRITING A CARD VALUE, IN ONE PLACE.
//
//  Two suites attack `Fixtures.exampleCard`: `HostileProfileTests`, which is
//  about what an operation DOES, and `SignedValueProvenanceTests`, which is
//  about what `signChallenge` HANDS BACK. They edit the same fixture the same
//  way and they were one file until it outgrew the length limit, so the editing
//  moved here rather than being copied.
//
//  EVERY EDIT IS STRUCTURAL: decode the fixture, MOVE A STEP IT ALREADY
//  DECLARES or change a name, re-encode. That is not fastidiousness — the
//  constants gate forbids the SHAPE of a card value, so a test that spelled out
//  a hostile P1 would either fail the gate or buy an allowlist entry, and
//  neither is necessary. Moving the fixture's own `changeReferenceData` step
//  into `signChallenge` is a more honest attack in any case: it is what a
//  compromised or careless profile actually looks like.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

enum HostileProfile {

    /// `Fixtures.exampleCard`, decoded, handed to `edit`, re-encoded.
    ///
    /// Structural rather than textual, so an attack is expressed as "move this
    /// step there" instead of as a fragile string replacement, and so no test
    /// has to name a file identifier, a key reference or a command parameter in
    /// order to describe an attack that uses one.
    static func edited(_ edit: (inout [String: Any]) -> Void) throws -> Data {
        try edited(Fixtures.exampleCard, edit)
    }

    /// The same, over ANY fixture text.
    ///
    /// `RuntimeProvenanceTests` attacks `Fixtures.ceremonyCard` rather than
    /// `exampleCard`, because its attacks have to REACH A CARD: the ceremony
    /// fixture is the one whose PACE credentials are named after the context keys
    /// the convenience methods fill, so `EIDReader.signChallenge` can actually run
    /// it end to end. Same editing, one fixture parameter.
    static func edited(_ json: String, _ edit: (inout [String: Any]) -> Void) throws -> Data {
        var root = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] ?? [:]
        edit(&root)
        return try JSONSerialization.data(withJSONObject: root)
    }

    /// The fixture, decoded and not edited, for a test that only wants to read
    /// a step list out of it.
    static func decoded() throws -> [String: Any] {
        try decoded(Fixtures.exampleCard)
    }

    static func decoded(_ json: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] ?? [:]
    }

    /// Reads one operation's step list out of a decoded profile.
    static func steps(_ root: [String: Any], _ operation: String) -> [[String: Any]] {
        let operations = root["operations"] as? [String: Any] ?? [:]
        let named = operations[operation] as? [String: Any] ?? [:]
        return named["steps"] as? [[String: Any]] ?? []
    }

    /// Writes one operation's step list back into a decoded profile.
    static func setSteps(_ root: inout [String: Any], _ operation: String, _ steps: [[String: Any]]) {
        var operations = root["operations"] as? [String: Any] ?? [:]
        var named = operations[operation] as? [String: Any] ?? [:]
        named["steps"] = steps
        operations[operation] = named
        root["operations"] = operations
    }

    /// The load must fail, and it must fail with a path naming the fault.
    @discardableResult
    static func refusedPath(_ json: Data,
                            sourceLocation: SourceLocation = #_sourceLocation) throws -> String {
        let error = #expect(throws: ProfileError.self, sourceLocation: sourceLocation) {
            try CardProfileLoader.load(data: json)
        }
        guard case .invalidValue(let path, _)? = error else {
            Issue.record("expected a refusal, got \(String(describing: error))", sourceLocation: sourceLocation)
            return ""
        }
        return path
    }
}
