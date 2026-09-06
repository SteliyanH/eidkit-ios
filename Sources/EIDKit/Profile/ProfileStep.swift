//
//  ProfileStep.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A value a step supplies to the card: either a literal or a `$` reference.
///
/// There is no expression language here and there will not be one. A reference
/// is a name, optionally dotted, and is looked up. If a step needs arithmetic
/// or a branch, it names a registered native operation instead — the same line
/// Open eCard's CardInfo files draw, and the line every project that tried a
/// general card DSL eventually failed to hold.
public enum ProfileValue: Hashable, Sendable {
    case literal([UInt8])
    case integer(Int)
    case reference(String)

    init(cursor: JSONCursor) throws(ProfileError) {
        if let int = cursor.value.intValue {
            self = .integer(int)
            return
        }
        let text = try cursor.string()
        if text.hasPrefix("$") {
            let name = String(text.dropFirst())
            guard !name.isEmpty else {
                throw ProfileError.invalidValue(path: cursor.path, reason: "empty variable reference")
            }
            self = .reference(name)
            return
        }
        self = .literal(try cursor.hexBytes())
    }
}

/// The step vocabulary. Seven card operations plus an escape into code.
///
/// Nothing else will be added. Every addition that would need the interpreter
/// to grow a loop or an expression evaluator belongs in a native operation.
public enum ProfileStepKind: String, Hashable, Sendable, CaseIterable {
    case select
    case readBinary
    case mse
    case generalAuthenticate
    case verify
    case changeReferenceData
    case pso
    /// Dispatch to a native operation registered by name.
    case native
}

/// One step of an operation.
public struct ProfileStep: Hashable, Sendable {
    public let kind: ProfileStepKind

    /// `select`, `readBinary` — the profile file to act on.
    public let file: String?
    /// `readBinary` — read the whole file in one extended-length command
    /// rather than in chunks.
    public let readWholeFile: Bool
    /// `readBinary` — the context key to store the bytes under.
    public let into: String?

    /// `mse`, `changeReferenceData`, `pso` — the command parameters.
    public let p1: UInt8?
    public let p2: UInt8?
    /// `mse` — the key reference to place in the control reference template.
    public let keyReference: ProfileValue?
    /// `pso`, `changeReferenceData`, `generalAuthenticate` — the command body.
    public let data: ProfileValue?
    /// `pso`, `readBinary` — the expected response length.
    public let le: ProfileValue?
    /// `verify` — the credential to verify against.
    public let credential: String?
    /// `native` — the registered operation to run.
    public let native: String?

    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// Status words to accept as success in addition to `9000`.
    public let expectSw: [StatusWordPattern]
    /// Step-local status word meanings, consulted before the profile table.
    public let onSw: [(StatusWordPattern, StatusWordMapping)]

    public static func == (lhs: ProfileStep, rhs: ProfileStep) -> Bool {
        lhs.kind == rhs.kind && lhs.file == rhs.file && lhs.readWholeFile == rhs.readWholeFile
            && lhs.into == rhs.into && lhs.p1 == rhs.p1 && lhs.p2 == rhs.p2
            && lhs.keyReference == rhs.keyReference && lhs.data == rhs.data && lhs.le == rhs.le
            && lhs.credential == rhs.credential && lhs.native == rhs.native
            && lhs.expectSw == rhs.expectSw
            && lhs.onSw.map(\.0) == rhs.onSw.map(\.0)
            && lhs.onSw.map(\.1) == rhs.onSw.map(\.1)
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(kind)
        hasher.combine(file)
        hasher.combine(into)
        hasher.combine(native)
    }
}
