//
//  ProfileError.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Everything that can be wrong with a card profile.
///
/// The loader is strict on purpose: a malformed profile must never reach the
/// card. Every case below except `undefinedOperation` and
/// `requiredCapabilityMissing` is raised at load time.
public enum ProfileError: Error, Hashable, Sendable {
    /// The file was not valid JSON.
    case notValidJSON(String)
    /// A required field is absent.
    case missingRequiredField(path: String)
    /// A field carries the wrong JSON type.
    case wrongType(path: String, expected: String)
    /// A field the schema does not define is present. Unknown fields are a hard
    /// failure, not a warning: a profile with a misspelled key is a profile
    /// whose author believes something is configured that is not.
    case unknownField(path: String)
    /// A field's value is outside the set the schema allows.
    case invalidValue(path: String, reason: String)
    /// The profile declares a schema version this build does not support.
    case unsupportedSchemaVersion(found: String, supported: String)
    /// A step, file group or operation refers to a name nothing defines.
    case danglingReference(path: String, name: String)
    /// A variable reference could not be resolved when the step ran.
    case unresolvedVariable(String)

    /// The named operation is not present in this profile.
    ///
    /// Raised at use, not at load, and deliberately so: a profile that declares
    /// no operations is well formed. It simply cannot do anything, which is
    /// exactly what the shipped template is.
    case undefinedOperation(String)
    /// A capability the host declared it needs is absent from the profile.
    case requiredCapabilityMissing(String)
    /// A step named a native operation that is not registered.
    case unregisteredNativeOperation(String)
    /// A caller supplied a `PreWriteCheck` for an operation in which every step
    /// is one this library can promise leaves the card as it found it, so the
    /// check could never have run.
    ///
    /// Raised BEFORE the connection is taken. A check that silently never fires
    /// is worse than no check at all: the caller believes it aborted the write
    /// that never happened, and would believe it just as firmly about a write
    /// that did. Naming the operation is the whole of the diagnosis.
    case noWriteStepToGuard(operation: String)
    /// A VALUE AN OPERATION WAS ABOUT TO HAND BACK DID NOT COME FROM WHERE THIS
    /// LIBRARY SAYS IT COMES FROM.
    ///
    /// Raised at the RETURN BOUNDARY, out of what actually ran, rather than
    /// predicted from the step list at load. `CardProfileLoader` refuses the half
    /// of this property that is decidable from a profile — earlier, more cheaply,
    /// and without reaching a card — and this is the half that is only a fact
    /// once the interpreter has run. Neither replaces the other; see
    /// `ValueProvenance`.
    ///
    /// `required` and `found` are SHAPES, not octets: "the card's answer to a
    /// 'pso' carrying this library's digest of the caller's challenge" against
    /// "read out of a card file". Nothing here can carry a card value, because a
    /// provenance summary names origins and never contents.
    case unprovenReturnValue(key: String, required: String, found: String)
    /// A step produced a status word the operation did not expect.
    case unexpectedStatusWord(operation: String, step: Int, statusWord: StatusWord)
}

extension ProfileError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notValidJSON(let reason):
            return "The card profile is not valid JSON: \(reason)."
        case .missingRequiredField(let path):
            return "The card profile is missing the required field '\(path)'."
        case .wrongType(let path, let expected):
            return "The card profile field '\(path)' must be \(expected)."
        case .unknownField(let path):
            return "The card profile contains an unknown field '\(path)'."
        case .invalidValue(let path, let reason):
            return "The card profile field '\(path)' is invalid: \(reason)."
        case .unsupportedSchemaVersion(let found, let supported):
            return "Card profile schema version \(found) is not supported; this build accepts \(supported)."
        case .danglingReference(let path, let name):
            return "The card profile field '\(path)' refers to '\(name)', which is not defined."
        case .unresolvedVariable(let name):
            return "The variable '\(name)' could not be resolved."
        case .undefinedOperation(let name):
            return "The card profile defines no operation named '\(name)'."
        case .requiredCapabilityMissing(let name):
            return "The card profile does not provide the required capability '\(name)'."
        case .unregisteredNativeOperation(let name):
            return "No native operation is registered under the name '\(name)'."
        case .noWriteStepToGuard(let operation):
            return "Operation '\(operation)' has no step this library cannot vouch for, "
                 + "so the supplied pre-write check could never run."
        case .unprovenReturnValue(let key, let required, let found):
            return "The value under '\(key)' is not one this library can hand back: it must be "
                 + "\(required), and it is \(found)."
        case .unexpectedStatusWord(let operation, let step, let statusWord):
            return "Operation '\(operation)' step \(step) returned unexpected status word \(statusWord)."
        }
    }
}
