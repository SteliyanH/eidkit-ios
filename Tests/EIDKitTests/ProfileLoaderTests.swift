//
//  ProfileLoaderTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

/// The loader's whole value is that it says no. These tests are mostly about
/// what it refuses.
@Suite
struct ProfileLoaderTests {

    // MARK: - The empty template

    @Test
    func emptyTemplateValidates() throws {
        // This is the resolution of the apparent contradiction between "the
        // loader is strict at load time" and "the library ships an empty
        // template". The schema fixes the SHAPE — every top-level section must
        // be present — and allows the CONTENTS to be empty. An empty profile
        // refers to nothing, so referential integrity passes trivially.
        let profile = try Fixtures.profile(Fixtures.emptyTemplate)
        #expect(profile.isTemplate)
        #expect(profile.schemaVersion == "1.0")
        #expect(profile.operations.isEmpty)
    }

    /// The shipped template still validates. What it no longer is, is EMPTY:
    /// it is a complete worked example of invented values, and everything else
    /// about it is asserted in `TemplateProfileTests`. `isTemplate` is about
    /// emptiness and so is false for it; the property that replaced it is the
    /// identifier the file names itself with.
    @Test
    func shippedTemplateResourceValidates() throws {
        let profile = try CardProfileLoader.template()
        #expect(profile.cardIdentifier == CardProfileLoader.templateCardIdentifier)
    }

    @Test
    func templateCannotAct() throws {
        // Emptiness is not malformedness, so it is caught HERE — as a missing
        // capability at the moment of use — and not as a parse failure.
        let profile = try Fixtures.profile(Fixtures.emptyTemplate)
        let operationError = #expect(throws: ProfileError.self) {
            try profile.operation(named: StandardOperation.signChallenge)
        }
        #expect(operationError == .undefinedOperation("signChallenge"))
        let validateError = #expect(throws: ProfileError.self) {
            try profile.validate(requiringOperations: StandardOperation.all)
        }
        #expect(validateError == .requiredCapabilityMissing("establishSession"))
    }

    @Test
    func hostCanAssertCapabilitiesAtStartup() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(throws: Never.self) {
            try profile.validate(requiringOperations: StandardOperation.all)
        }
        #expect(!profile.isTemplate)
    }

    // MARK: - Refusals

    @Test
    func unknownFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                     replace: "\"files\": {}",
                                     with: "\"files\": {}, \"favouriteColour\": \"blue\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        #expect(error == .unknownField(path: "favouriteColour"))
    }

    @Test
    func unknownNestedFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"select\": \"DF\",  \"id\": \"7E57\"",
                                     with: "\"select\": \"DF\", \"id\": \"7E57\", \"aid\": \"A0\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        #expect(error == .unknownField(path: "files.signingApp.aid"))
    }

    @Test
    func missingRequiredFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                     replace: "  \"keys\": {},\n", with: "")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        #expect(error == .missingRequiredField(path: "keys"))
    }

    @Test
    func unsupportedSchemaVersionIsRejectedBeforeAnythingElseIsRead() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"schemaVersion\": \"1.0\"",
                                     with: "\"schemaVersion\": \"2.0\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        #expect(error == .unsupportedSchemaVersion(found: "2.0", supported: "1.x"))
    }

    @Test
    func danglingFileGroupMemberIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "[\"issuerCertOne\", \"issuerCertTwo\"]",
                                     with: "[\"issuerCertOne\", \"noSuchFile\"]")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        #expect(error == .danglingReference(path: "fileGroups.issuerChain", name: "noSuchFile"))
    }

    @Test
    func danglingStepFileIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"op\": \"select\", \"file\": \"signingApp\" }",
                                     with: "{ \"op\": \"select\", \"file\": \"ghostFile\" }")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .danglingReference(_, let name) = error {
            #expect(name == "ghostFile")
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func danglingRequirementIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"requires\": [\"pace:resetCode\"]",
                                     with: "\"requires\": [\"pace:missingCredential\"]")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .danglingReference(_, let name) = error {
            #expect(name == "missingCredential")
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func stepMissingAFieldItsKindRequiresIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"op\": \"select\", \"file\": \"signingApp\" }",
                                     with: "{ \"op\": \"select\" }")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .missingRequiredField(let path) = error {
            #expect(path.hasSuffix(".file"), "\(path)")
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func unknownStepOperationIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"op\": \"select\", \"file\": \"signingApp\"",
                                     with: "\"op\": \"formatCard\", \"file\": \"signingApp\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .invalidValue(let path, _) = error {
            #expect(path.hasSuffix(".op"), "\(path)")
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func nonHexIdentifierIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"id\": \"7E57\"",
                                     with: "\"id\": \"ZZZZ\"")
        #expect(throws: (any Error).self) { try Fixtures.profile(json) }
    }

    @Test
    func customStatusWordRequiresAName() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"error\": \"custom\", \"name\": \"EXAMPLE_CARD_ASLEEP\" }",
                                     with: "{ \"error\": \"custom\" }")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .missingRequiredField(let path) = error {
            #expect(path.hasSuffix(".name"), "\(path)")
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func knownStatusWordMustNotCarryAName() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"63C?\": { \"error\": \"wrongPin\" }",
                                     with: "\"63C?\": { \"error\": \"wrongPin\", \"name\": \"OOPS\" }")
        #expect(throws: (any Error).self) { try Fixtures.profile(json) }
    }

    /// A PRESENT BUT MISTYPED BOOLEAN IS REFUSED AT LOAD.
    ///
    /// `optionalBool` returned nil for a present value of the wrong type as well
    /// as for an absent key, and the loader turns nil into `false`. So a profile
    /// written with `"wholeFile": "true"` — a plausible mistake, and one a JSON
    /// linter will not catch — loaded cleanly as `wholeFile: false`, and the
    /// file was then read in chunks by a profile whose author believed they had
    /// asked for a single extended-length read.
    ///
    /// The loader is strict at load time by contract: an unknown field, a
    /// missing required field and a bad enumeration value are all hard failures,
    /// and the `throws(ProfileError)` signature advertises exactly that. Absent
    /// and mistyped must be different answers.
    ///
    /// The fix shipped without this test. It is the test.
    @Test
    func aMistypedBooleanIsRefusedAtLoad() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"wholeFile\": true",
                                     with: "\"wholeFile\": \"true\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .wrongType(let path, let expected) = error {
            #expect(path.hasSuffix(".wholeFile"), "\(path)")
            #expect(expected == "a boolean")
        } else {
            Issue.record("a mistyped boolean was accepted, or reported as \(String(describing: error))")
        }
    }

    /// And an ABSENT one is still absent, not an error. The fix must not have
    /// turned every optional field into a required one.
    @Test
    func anAbsentOptionalBooleanIsStillAccepted() throws {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: ", \"wholeFile\": true",
                                     with: "")
        let profile = try Fixtures.profile(json)
        let steps = try profile.operation(named: "readCertificateChain").steps
        #expect(!steps.contains { $0.readWholeFile },
                       "a step with no wholeFile field should read in chunks")
    }

    @Test
    func malformedJSONIsReportedAsSuch() {
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile("{ not json") }
        if case .notValidJSON = error {
            // expected
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    @Test
    func profilesAreNeverLoadedOverANetwork() {
        // There is no URL-taking loader to add a network path behind, and the
        // file loader refuses anything that is not a file URL.
        guard let url = URL(string: "https://example.invalid/profile.json") else {
            Issue.record("could not build a test URL")
            return
        }
        let error = #expect(throws: ProfileError.self) { try CardProfileLoader.load(contentsOf: url) }
        if case .invalidValue = error {
            // expected
        } else {
            Issue.record("unexpected error \(String(describing: error))")
        }
    }

    // MARK: - Accepted content

    @Test
    func exampleCardParsesCompletely() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(profile.cardIdentifier == "example-card-2099")
        #expect(profile.files.count == 6)
        #expect(profile.fileGroups["issuerChain"] == ["issuerCertOne", "issuerCertTwo"])
        #expect(profile.credentials["userPin"]?.length == 6)
        #expect(profile.keys["signing"]?.slot(for: .ec)?.signatureLength == 256)
        #expect(profile.files["holderCert"]?.mode == .path)
        #expect(profile.files["parameterFile"]?.under == "rootDirectory")
    }
}
