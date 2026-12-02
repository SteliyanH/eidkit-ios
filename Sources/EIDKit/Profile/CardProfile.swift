//
//  CardProfile.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

// MARK: - Model

/// How a file is selected.
public enum FileSelectionMode: String, Hashable, Sendable, CaseIterable {
    /// Select the master file.
    case masterFile = "MF"
    /// Select by file identifier under the current directory.
    case fileIdentifier = "FID"
    /// Select a dedicated file (an application directory).
    case dedicatedFile = "DF"
    /// Select by path from the current directory.
    case path = "PATH"
}

/// One file the profile knows how to reach.
public struct ProfileFile: Hashable, Sendable {
    public let name: String
    public let mode: FileSelectionMode
    /// The identifier or path bytes. Empty for `masterFile`.
    public let identifier: [UInt8]
    /// A file that must be selected first, if any.
    public let under: String?
}

/// The kind of credential a password is.
public enum CredentialKind: String, Hashable, Sendable, CaseIterable {
    /// A PACE password, referenced by the key reference below.
    case pace = "PACE"
}

/// One credential the card accepts.
public struct ProfileCredential: Hashable, Sendable {
    public let name: String
    public let kind: CredentialKind
    /// The card's password reference byte for this credential.
    public let keyReference: UInt8
    /// Expected length in characters, when the card fixes one.
    public let length: Int?
}

/// A signing key slot, per key type.
public struct ProfileKeySlot: Hashable, Sendable {
    /// The card's key reference byte.
    public let reference: UInt8
    /// The expected signature length in bytes, or nil when the profile wrote
    /// `"auto"`: the length is then read, at the step that uses it, from the
    /// public key of the certificate the operation has already read into
    /// `certificate` — the modulus for RSA, twice the curve order for EC. A
    /// fixed number is a guess about the card's key size, and a wrong guess
    /// fails signing; the certificate is the card's own statement.
    public let signatureLength: Int?
}

/// A named key, with a slot per supported key type.
public struct ProfileKey: Hashable, Sendable {
    public let name: String
    public let slots: [CardKeyType: ProfileKeySlot]

    public func slot(for keyType: CardKeyType) -> ProfileKeySlot? {
        slots[keyType]
    }
}

/// A named operation: an ordered step list plus its preconditions.
public struct ProfileOperation: Hashable, Sendable {
    public let name: String
    /// Credentials that must be established before the steps may run, named as
    /// `"pace:<credential>"`.
    public let requires: [String]
    public let steps: [ProfileStep]
}

/// A card profile: everything about a card that is data rather than protocol.
///
/// The library ships no real profile and never fetches one. A profile is
/// supplied by the host application from its own bundle, is validated in full
/// at load, and is treated as code for review purposes — a profile that can
/// redirect which file a certificate is read from is security-relevant.
public struct CardProfile: Sendable {
    /// The contract between this profile and the library.
    public let schemaVersion: String
    /// The revision of the card description itself.
    public let profileVersion: String
    public let cardIdentifier: String
    public let cardName: String

    public let files: [String: ProfileFile]
    /// Ordered groups of file names, for things like a certificate chain.
    public let fileGroups: [String: [String]]
    public let credentials: [String: ProfileCredential]
    public let keys: [String: ProfileKey]
    public let statusWords: StatusWordTable
    public let operations: [String: ProfileOperation]

    /// Schema versions this build accepts. A profile outside this range is
    /// rejected at load rather than misinterpreted.
    public static let supportedSchemaVersions = "1.x"

    init(schemaVersion: String,
         profileVersion: String,
         cardIdentifier: String,
         cardName: String,
         files: [String: ProfileFile],
         fileGroups: [String: [String]],
         credentials: [String: ProfileCredential],
         keys: [String: ProfileKey],
         statusWords: StatusWordTable,
         operations: [String: ProfileOperation]) {
        self.schemaVersion = schemaVersion
        self.profileVersion = profileVersion
        self.cardIdentifier = cardIdentifier
        self.cardName = cardName
        self.files = files
        self.fileGroups = fileGroups
        self.credentials = credentials
        self.keys = keys
        self.statusWords = statusWords
        self.operations = operations
    }

    /// True when the profile is structurally valid but describes no card
    /// behaviour — a profile still being written, or one whose sections were
    /// deliberately left empty.
    ///
    /// This is the seam that resolves the tension between "the loader is strict
    /// at load time" and "an empty profile must still load". Emptiness is not
    /// malformedness. Such a profile validates; it simply cannot act.
    ///
    /// IT IS FALSE FOR THE SHIPPED TEMPLATE, AND THAT CHANGED. The template used
    /// to be empty, so "is this empty?" and "is this the shipped example?" had
    /// the same answer and one property served both. The template is now a
    /// complete worked example of invented values, so the two questions have
    /// come apart. This one is still about emptiness. The other is
    /// `cardIdentifier == CardProfileLoader.templateCardIdentifier`, which is
    /// what a host checks at start-up.
    public var isTemplate: Bool {
        operations.isEmpty && files.isEmpty && credentials.isEmpty
    }

    /// Asserts that the profile provides the operations the host needs.
    ///
    /// Call this at application start-up to turn "the profile is a template" or
    /// "someone deleted the signing operation" into a launch-time failure
    /// rather than a failure with a card held against the phone.
    public func validate(requiringOperations names: [String]) throws(ProfileError) {
        for name in names where operations[name] == nil {
            throw ProfileError.requiredCapabilityMissing(name)
        }
    }

    public func operation(named name: String) throws(ProfileError) -> ProfileOperation {
        guard let operation = operations[name] else {
            throw ProfileError.undefinedOperation(name)
        }
        return operation
    }

    public func file(named name: String) throws(ProfileError) -> ProfileFile {
        guard let file = files[name] else {
            throw ProfileError.danglingReference(path: "files", name: name)
        }
        return file
    }

    public func credential(named name: String) throws(ProfileError) -> ProfileCredential {
        guard let credential = credentials[name] else {
            throw ProfileError.danglingReference(path: "credentials", name: name)
        }
        return credential
    }

    public func key(named name: String) throws(ProfileError) -> ProfileKey {
        guard let key = keys[name] else {
            throw ProfileError.danglingReference(path: "keys", name: name)
        }
        return key
    }
}

/// Which key type a signing operation should use.
///
/// Deliberately carries no byte value. Which reference byte identifies an RSA
/// or an EC key is card knowledge and lives in the profile's `keys` section.
/// The source implementation hard-coded it in an enum's raw value and then
/// hard-coded `.rsa` at both call sites, so a card that shipped EC keys would
/// have failed silently.
public enum CardKeyType: String, Hashable, Sendable, CaseIterable {
    case rsa
    case ec
}
