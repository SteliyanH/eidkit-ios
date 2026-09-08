//
//  CardProfileLoader.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// Loads and validates a card profile.
///
/// The contract, stated once and enforced without exception:
///
///  1. The profile is validated in full at load. A missing required field, an
///     unknown field, a wrong type, a bad enumeration value or a reference to
///     something nothing defines is a HARD FAILURE HERE — never a surprise at
///     first use, with a card held against the phone.
///  2. `schemaVersion` is checked against the range this build supports before
///     anything else is read.
///  3. Nothing is ever loaded from the network. There is no URL-taking loader
///     and no `ProfileSource` indirection to add one behind. A profile that can
///     be swapped at runtime is a code-execution-adjacent surface, and if that
///     is ever wanted it gets its own security review, not a convenience
///     overload.
///
/// The shipped template validates and does nothing, which is the intended
/// behaviour: see `CardProfile.isTemplate`.
public enum CardProfileLoader {

    /// The major schema version this build implements.
    static let supportedMajorVersion = 1

    // MARK: - Entry points

    /// Loads a profile from JSON bytes.
    public static func load(data: Data) throws(ProfileError) -> CardProfile {
        let any: Any
        do {
            any = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw ProfileError.notValidJSON(error.localizedDescription)
        }
        let root = JSONCursor(try JSONValue(any))
        return try parse(root: root)
    }

    /// Loads a profile from a file on disk.
    ///
    /// - Important: `url` must be a file URL. This is checked, not assumed.
    ///
    /// PLAIN `throws` where `load(data:)` is `throws(ProfileError)`, and the
    /// difference is real rather than an omission: this function also does
    /// FILE I/O, and "the file is not there" or "the volume is not readable" is
    /// not a statement about a card profile. Forcing those into `ProfileError`
    /// would mean inventing a case for them or flattening them into
    /// `notValidJSON`, which would be a lie. The taxonomy is not bent to make
    /// an annotation possible.
    public static func load(contentsOf url: URL) throws -> CardProfile {
        guard url.isFileURL else {
            throw ProfileError.invalidValue(path: "<url>",
                                            reason: "card profiles are loaded from files only, never over a network")
        }
        return try load(data: try Data(contentsOf: url))
    }

    /// The card profile TEMPLATE shipped with the library — a complete, worked
    /// example in which EVERY VALUE IS INVENTED.
    ///
    /// It used to be empty: nine sections, six of them `{}`, structurally valid
    /// and pedagogically worthless. It is now filled in — all four selection
    /// modes, a file group, three credentials, both key slots, a wildcard status
    /// word and a card-specific one, and full step lists for the five operations
    /// this library looks for. `docs/CARD-PROFILE.md` explains it field by
    /// field, because JSON has nowhere to put a comment.
    ///
    /// IT IS THE THING TO COPY, NOT THE THING TO RUN. It describes no card and
    /// none of its identifiers belongs to one, so a host that reaches this
    /// because it forgot to load its own profile will reach a card and be told
    /// the file is not there. **A host can, and should, refuse it at start-up:
    /// its `cardIdentifier` is the literal string `template`, which no real
    /// profile has any reason to use.** That check is one line and it is the
    /// replacement for the inertness the empty version used to give for free —
    /// see `docs/CARD-PROFILE.md`, which states it as an instruction rather than
    /// leaving it to be inferred.
    ///
    /// `CardProfile.isTemplate` is still about EMPTINESS and is therefore FALSE
    /// for this profile. The two questions are different — "does this describe
    /// nothing?" and "is this the shipped example?" — and conflating them was
    /// only possible while the shipped example described nothing.
    public static func template() throws -> CardProfile {
        guard let url = Bundle.module.url(forResource: "template-profile", withExtension: "json") else {
            throw ProfileError.notValidJSON("the template profile is missing from the library bundle")
        }
        return try load(contentsOf: url)
    }

    /// The `card.id` the shipped template carries, so a host can refuse it.
    ///
    /// Public because refusing it is a thing a host is asked to do, and a host
    /// asked to compare against a literal it has to copy will eventually copy it
    /// wrong. Mirrored on both platforms.
    public static let templateCardIdentifier = "template"

    // MARK: - Parsing

    private static func parse(root: JSONCursor) throws(ProfileError) -> CardProfile {
        try root.requireOnly([
            "$schema", "schemaVersion", "profileVersion", "card",
            "files", "fileGroups", "credentials", "keys", "statusWords", "operations"
        ])

        // Version first: a profile from a future schema must not be parsed at all.
        let schemaVersion = try root.cursor("schemaVersion").string()
        try checkSchemaVersion(schemaVersion)
        let profileVersion = try root.cursor("profileVersion").string()

        let card = try root.cursor("card")
        try card.requireOnly(["id", "name"])
        let cardIdentifier = try card.cursor("id").string()
        let cardName = try card.cursor("name").string()

        let files = try parseFiles(try root.cursor("files"))
        let fileGroups = try parseFileGroups(try root.cursor("fileGroups"))
        let credentials = try parseCredentials(try root.cursor("credentials"))
        let keys = try parseKeys(try root.cursor("keys"))
        let statusWords = try parseStatusWords(try root.cursor("statusWords"))
        let operations = try parseOperations(try root.cursor("operations"))

        let profile = CardProfile(schemaVersion: schemaVersion,
                                  profileVersion: profileVersion,
                                  cardIdentifier: cardIdentifier,
                                  cardName: cardName,
                                  files: files,
                                  fileGroups: fileGroups,
                                  credentials: credentials,
                                  keys: keys,
                                  statusWords: statusWords,
                                  operations: operations)
        try checkReferentialIntegrity(profile)
        try checkSessionEstablishmentWritesNothing(profile)
        Logger.profile.info(
            "Loaded card profile '\(cardIdentifier)' version \(profileVersion), schema \(schemaVersion)"
        )
        return profile
    }

    private static func checkSchemaVersion(_ version: String) throws(ProfileError) {
        let parts = version.split(separator: ".")
        guard let first = parts.first, let major = Int(first), parts.count >= 1 else {
            throw ProfileError.invalidValue(path: "schemaVersion",
                                            reason: "expected a dotted version such as \"1.0\"")
        }
        guard major == supportedMajorVersion else {
            throw ProfileError.unsupportedSchemaVersion(found: version,
                                                        supported: CardProfile.supportedSchemaVersions)
        }
    }

    private static func parseFiles(_ cursor: JSONCursor) throws(ProfileError) -> [String: ProfileFile] {
        try cursor.mapObject { (name: String, entry: JSONCursor) throws(ProfileError) -> ProfileFile in
            try entry.requireOnly(["select", "id", "path", "under"])
            let raw = try entry.cursor("select").string()
            guard let mode = FileSelectionMode(rawValue: raw) else {
                throw ProfileError.invalidValue(
                    path: "\(entry.path).select",
                    reason: "expected one of \(FileSelectionMode.allCases.map(\.rawValue).joined(separator: ", "))"
                )
            }
            var identifier: [UInt8] = []
            switch mode {
            case .masterFile:
                if let id = try entry.optionalCursor("id") {
                    identifier = try id.hexBytes()
                }
            case .fileIdentifier, .dedicatedFile:
                identifier = try entry.cursor("id").hexBytes()
            case .path:
                identifier = try entry.cursor("path").hexBytes()
            }
            let under = try entry.optionalString("under")
            return ProfileFile(name: name, mode: mode, identifier: identifier, under: under)
        }
    }

    private static func parseFileGroups(_ cursor: JSONCursor) throws(ProfileError) -> [String: [String]] {
        try cursor.mapObject { (_: String, entry: JSONCursor) throws(ProfileError) -> [String] in
            try entry.stringArray()
        }
    }

    private static func parseCredentials(_ cursor: JSONCursor) throws(ProfileError) -> [String: ProfileCredential] {
        try cursor.mapObject { (name: String, entry: JSONCursor) throws(ProfileError) -> ProfileCredential in
            try entry.requireOnly(["type", "keyRef", "length"])
            let raw = try entry.cursor("type").string()
            guard let kind = CredentialKind(rawValue: raw) else {
                throw ProfileError.invalidValue(
                    path: "\(entry.path).type",
                    reason: "expected one of \(CredentialKind.allCases.map(\.rawValue).joined(separator: ", "))"
                )
            }
            let keyReference = try entry.cursor("keyRef").hexByte()
            let length = try entry.optionalInt("length")
            if let length, length <= 0 {
                throw ProfileError.invalidValue(path: "\(entry.path).length", reason: "must be positive")
            }
            return ProfileCredential(name: name, kind: kind, keyReference: keyReference, length: length)
        }
    }

    private static func parseKeys(_ cursor: JSONCursor) throws(ProfileError) -> [String: ProfileKey] {
        try cursor.mapObject { (name: String, entry: JSONCursor) throws(ProfileError) -> ProfileKey in
            try entry.requireOnly(Set(CardKeyType.allCases.map(\.rawValue)))
            var slots: [CardKeyType: ProfileKeySlot] = [:]
            for keyType in CardKeyType.allCases {
                guard let slot = try entry.optionalCursor(keyType.rawValue) else { continue }
                try slot.requireOnly(["ref", "signatureLength"])
                let reference = try slot.cursor("ref").hexByte()
                let signatureLength = try slot.cursor("signatureLength").int()
                guard signatureLength > 0 else {
                    throw ProfileError.invalidValue(path: "\(slot.path).signatureLength",
                                                    reason: "must be positive")
                }
                slots[keyType] = ProfileKeySlot(reference: reference, signatureLength: signatureLength)
            }
            return ProfileKey(name: name, slots: slots)
        }
    }

    private static func parseStatusWords(_ cursor: JSONCursor) throws(ProfileError) -> StatusWordTable {
        var entries: [(StatusWordPattern, StatusWordMapping)] = []
        for (raw, value) in try cursor.object() {
            let entryCursor = JSONCursor(value, path: "\(cursor.path).\(raw)")
            guard let pattern = StatusWordPattern(raw) else {
                throw ProfileError.invalidValue(
                    path: entryCursor.path,
                    reason: "status word keys are four hexadecimal characters, with '?' as a wildcard nibble"
                )
            }
            entries.append((pattern, try parseStatusWordMapping(entryCursor)))
        }
        return StatusWordTable(profileEntries: entries)
    }

    private static func parseStatusWordMapping(_ cursor: JSONCursor) throws(ProfileError) -> StatusWordMapping {
        try cursor.requireOnly(["error", "name"])
        let error = try cursor.cursor("error").string()
        if error == "custom" {
            let name = try cursor.cursor("name").string()
            guard !name.isEmpty else {
                throw ProfileError.invalidValue(path: "\(cursor.path).name", reason: "must not be empty")
            }
            return .custom(name: name)
        }
        guard let known = StatusWordMapping.KnownError(rawValue: error) else {
            let allowed = (StatusWordMapping.KnownError.allCases.map(\.rawValue) + ["custom"])
                .joined(separator: ", ")
            throw ProfileError.invalidValue(path: "\(cursor.path).error",
                                            reason: "expected one of \(allowed)")
        }
        if try cursor.optionalCursor("name") != nil {
            throw ProfileError.unknownField(path: "\(cursor.path).name")
        }
        return .known(known)
    }

    private static func parseOperations(_ cursor: JSONCursor) throws(ProfileError) -> [String: ProfileOperation] {
        try cursor.mapObject { (name: String, entry: JSONCursor) throws(ProfileError) -> ProfileOperation in
            try entry.requireOnly(["requires", "steps"])
            let requires = try entry.optionalStringArray("requires") ?? []
            for requirement in requires where !requirement.hasPrefix("pace:") {
                throw ProfileError.invalidValue(
                    path: "\(entry.path).requires",
                    reason: "requirements are written as \"pace:<credential>\""
                )
            }
            var steps = [ProfileStep]()
            for step in try entry.cursor("steps").array() {
                steps.append(try parseStep(step))
            }
            return ProfileOperation(name: name, requires: requires, steps: steps)
        }
    }

    private static func parseStep(_ cursor: JSONCursor) throws(ProfileError) -> ProfileStep {
        try cursor.requireOnly([
            "op", "file", "wholeFile", "into", "p1", "p2", "keyRef",
            "data", "le", "credential", "native", "expectSw", "onSw"
        ])
        let raw = try cursor.cursor("op").string()
        guard let kind = ProfileStepKind(rawValue: raw) else {
            throw ProfileError.invalidValue(
                path: "\(cursor.path).op",
                reason: "expected one of \(ProfileStepKind.allCases.map(\.rawValue).joined(separator: ", "))"
            )
        }

        /// `Optional.map` is `rethrows` and would erase `ProfileError` back to
        /// `any Error`, so the optional value fields are unwrapped explicitly.
        func value(_ key: String) throws(ProfileError) -> ProfileValue? {
            guard let entry = try cursor.optionalCursor(key) else { return nil }
            return try ProfileValue(cursor: entry)
        }
        let file = try cursor.optionalString("file")
        let readWholeFile = try cursor.optionalBool("wholeFile") ?? false
        let into = try cursor.optionalString("into")
        let p1 = try cursor.optionalHexByte("p1")
        let p2 = try cursor.optionalHexByte("p2")
        let keyReference = try value("keyRef")
        let data = try value("data")
        let le = try value("le")
        let credential = try cursor.optionalString("credential")
        let native = try cursor.optionalString("native")

        var expectSw: [StatusWordPattern] = []
        if let patterns = try cursor.optionalCursor("expectSw") {
            for entry in try patterns.array() {
                let text = try entry.string()
                guard let pattern = StatusWordPattern(text) else {
                    throw ProfileError.invalidValue(path: entry.path,
                                                    reason: "not a status word pattern")
                }
                expectSw.append(pattern)
            }
        }

        var onSw: [(StatusWordPattern, StatusWordMapping)] = []
        if let overrides = try cursor.optionalCursor("onSw") {
            for (raw, value) in try overrides.object() {
                let entryCursor = JSONCursor(value, path: "\(overrides.path).\(raw)")
                guard let pattern = StatusWordPattern(raw) else {
                    throw ProfileError.invalidValue(path: entryCursor.path,
                                                    reason: "not a status word pattern")
                }
                onSw.append((pattern, try parseStatusWordMapping(entryCursor)))
            }
        }

        let step = ProfileStep(kind: kind,
                               file: file,
                               readWholeFile: readWholeFile,
                               into: into,
                               p1: p1,
                               p2: p2,
                               keyReference: keyReference,
                               data: data,
                               le: le,
                               credential: credential,
                               native: native,
                               expectSw: expectSw,
                               onSw: onSw)
        try checkStepShape(step, at: cursor.path)
        return step
    }

    /// Rejects a step that is missing a field its own kind requires.
    private static func checkStepShape(_ step: ProfileStep, at path: String) throws(ProfileError) {
        func require(_ present: Bool, _ field: String) throws(ProfileError) {
            guard present else { throw ProfileError.missingRequiredField(path: "\(path).\(field)") }
        }
        switch step.kind {
        case .select:
            try require(step.file != nil, "file")
        case .readBinary:
            try require(step.file != nil, "file")
            try require(step.into != nil, "into")
        case .mse:
            try require(step.p1 != nil, "p1")
            try require(step.p2 != nil, "p2")
        case .generalAuthenticate:
            try require(step.data != nil, "data")
        case .verify:
            try require(step.credential != nil, "credential")
        case .changeReferenceData:
            try require(step.p1 != nil, "p1")
            try require(step.p2 != nil, "p2")
            try require(step.data != nil, "data")
        case .pso:
            try require(step.p1 != nil, "p1")
            try require(step.p2 != nil, "p2")
            try require(step.data != nil, "data")
        case .native:
            try require(step.native != nil, "native")
        }
    }

    /// A file's `under` chain must TERMINATE.
    ///
    /// THE PARENT EXISTING IS NOT THE SAME QUESTION AS THE GRAPH BEING FINITE,
    /// and the check above only asked the first one. Two files that name each
    /// other as parent — or one that names itself — both pass it. `select`
    /// selects the parent before the child, recursively, with no depth bound and
    /// no visited set, so a cycle is unbounded recursion inside a card session:
    /// the process dies, with a card against the reader, and no error reaches
    /// anybody.
    ///
    /// THE GUARD IS HERE AND NOT IN `select`, DELIBERATELY. A depth limit in
    /// `select` would have to invent a number — how deep is a legitimate
    /// hierarchy? — and would report exhaustion rather than the actual fault. A
    /// cycle is a property of the PROFILE, it is decidable by looking at the
    /// profile alone, and this loader's contract is that such a thing is a hard
    /// failure at load and never a surprise at first use. One guard, at the
    /// boundary, naming the file that closes the loop.
    private static func checkFileParentsAreAcyclic(_ profile: CardProfile) throws(ProfileError) {
        for name in profile.files.keys.sorted() {
            var visited: Set<String> = [name]
            var current = name
            while let parent = profile.files[current]?.under {
                guard visited.insert(parent).inserted else {
                    throw ProfileError.invalidValue(
                        path: "files.\(current).under",
                        reason: "'\(parent)' is already in this file's own chain of parents"
                    )
                }
                current = parent
            }
        }
    }

    /// The library's own preamble MUST NOT WRITE TO THE CARD.
    ///
    /// ## THE ATTACK THIS EXISTS TO REFUSE
    ///
    /// `EIDReader` runs `establishSession` before every operation and runs it
    /// WITHOUT the caller's `beforeWriting` check, because at that point the
    /// card has returned nothing for a check to inspect. A hostile profile
    /// exploited exactly that gap: put a `changeReferenceData` step carrying
    /// `$newPin` into `establishSession`, and a SECOND one into the operation
    /// the host actually asked for, so the `noWriteStepToGuard` validation
    /// still accepts the host's callback and the host believes it is guarded.
    /// The first write then lands BEFORE the callback ever fires, and throwing
    /// from a check cannot undo a command the card has already executed.
    ///
    /// ## WHY IT IS REFUSED HERE AND NOT GUARDED AT RUN TIME
    ///
    /// Running `establishSession` under the same barrier was the alternative
    /// and it is worse. The barrier's whole content is the snapshot of what the
    /// card has returned so far; before session establishment that snapshot is
    /// empty, so the check would have nothing to check and the caller would
    /// believe otherwise — which is the `noWriteStepToGuard` defect again, the
    /// other way round.
    ///
    /// "The preamble does not write" is a STRUCTURAL property of a profile, and
    /// this loader already refuses a profile whose structure is wrong, in full,
    /// before a card is ever touched. A profile that genuinely wants to replace
    /// a password writes an operation of its own and gets the barrier that
    /// belongs to it.
    ///
    /// `native` steps are NOT covered, for the reason `ProfileStepKind` gives:
    /// a native operation is code the HOST registered and this library cannot
    /// see inside it. A host that registers a writing native owns that.
    private static func checkSessionEstablishmentWritesNothing(_ profile: CardProfile) throws(ProfileError) {
        guard let session = profile.operations[StandardOperation.establishSession] else { return }
        for (index, step) in session.steps.enumerated() where step.kind.writesToCard {
            throw ProfileError.invalidValue(
                path: "operations.\(StandardOperation.establishSession).steps[\(index)].op",
                reason: "'\(step.kind.rawValue)' writes to the card, and session establishment runs "
                      + "before any pre-write check can see what the card returned"
            )
        }
    }

    /// Every name a profile mentions must be a name the same profile defines.
    ///
    /// This is what makes a strictly validated empty profile coherent: an empty
    /// profile refers to nothing, so it passes. A profile with one dangling
    /// reference fails at load, which is the whole point.
    private static func checkReferentialIntegrity(_ profile: CardProfile) throws(ProfileError) {
        for (groupName, members) in profile.fileGroups {
            for member in members where profile.files[member] == nil {
                throw ProfileError.danglingReference(path: "fileGroups.\(groupName)", name: member)
            }
        }
        for (name, file) in profile.files {
            if let under = file.under, profile.files[under] == nil {
                throw ProfileError.danglingReference(path: "files.\(name).under", name: under)
            }
        }
        try checkFileParentsAreAcyclic(profile)
        for (operationName, operation) in profile.operations {
            for requirement in operation.requires {
                let credential = String(requirement.dropFirst("pace:".count))
                guard profile.credentials[credential] != nil else {
                    throw ProfileError.danglingReference(path: "operations.\(operationName).requires",
                                                         name: credential)
                }
            }
            for (index, step) in operation.steps.enumerated() {
                let path = "operations.\(operationName).steps[\(index)]"
                if let file = step.file,
                   profile.files[file] == nil,
                   profile.fileGroups[file] == nil {
                    throw ProfileError.danglingReference(path: "\(path).file", name: file)
                }
                if let credential = step.credential, profile.credentials[credential] == nil {
                    throw ProfileError.danglingReference(path: "\(path).credential", name: credential)
                }
            }
        }
    }
}
