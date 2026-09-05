//
//  ProfileLoaderTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// The loader's whole value is that it says no. These tests are mostly about
/// what it refuses.
final class ProfileLoaderTests: XCTestCase {

    // MARK: - The empty template

    func testEmptyTemplateValidates() throws {
        // This is the resolution of the apparent contradiction between "the
        // loader is strict at load time" and "the library ships an empty
        // template". The schema fixes the SHAPE — every top-level section must
        // be present — and allows the CONTENTS to be empty. An empty profile
        // refers to nothing, so referential integrity passes trivially.
        let profile = try Fixtures.profile(Fixtures.emptyTemplate)
        XCTAssertTrue(profile.isTemplate)
        XCTAssertEqual(profile.schemaVersion, "1.0")
        XCTAssertTrue(profile.operations.isEmpty)
    }

    func testShippedTemplateResourceValidates() throws {
        let profile = try CardProfileLoader.template()
        XCTAssertTrue(profile.isTemplate)
    }

    func testTemplateCannotAct() throws {
        // Emptiness is not malformedness, so it is caught HERE — as a missing
        // capability at the moment of use — and not as a parse failure.
        let profile = try Fixtures.profile(Fixtures.emptyTemplate)
        XCTAssertThrowsError(try profile.operation(named: StandardOperation.signChallenge)) { error in
            XCTAssertEqual(error as? ProfileError, .undefinedOperation("signChallenge"))
        }
        XCTAssertThrowsError(try profile.validate(requiringOperations: StandardOperation.all)) { error in
            XCTAssertEqual(error as? ProfileError, .requiredCapabilityMissing("establishSession"))
        }
    }

    func testHostCanAssertCapabilitiesAtStartup() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        XCTAssertNoThrow(try profile.validate(requiringOperations: StandardOperation.all))
        XCTAssertFalse(profile.isTemplate)
    }

    // MARK: - Refusals

    func testUnknownFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                     replace: "\"files\": {}",
                                     with: "\"files\": {}, \"favouriteColour\": \"blue\"")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            XCTAssertEqual(error as? ProfileError, .unknownField(path: "favouriteColour"))
        }
    }

    func testUnknownNestedFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"select\": \"DF\",  \"id\": \"7E57\"",
                                     with: "\"select\": \"DF\", \"id\": \"7E57\", \"aid\": \"A0\"")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            XCTAssertEqual(error as? ProfileError, .unknownField(path: "files.signingApp.aid"))
        }
    }

    func testMissingRequiredFieldIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                     replace: "  \"keys\": {},\n", with: "")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            XCTAssertEqual(error as? ProfileError, .missingRequiredField(path: "keys"))
        }
    }

    func testUnsupportedSchemaVersionIsRejectedBeforeAnythingElseIsRead() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"schemaVersion\": \"1.0\"",
                                     with: "\"schemaVersion\": \"2.0\"")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            XCTAssertEqual(error as? ProfileError,
                           .unsupportedSchemaVersion(found: "2.0", supported: "1.x"))
        }
    }

    func testDanglingFileGroupMemberIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "[\"issuerCertOne\", \"issuerCertTwo\"]",
                                     with: "[\"issuerCertOne\", \"noSuchFile\"]")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            XCTAssertEqual(error as? ProfileError,
                           .danglingReference(path: "fileGroups.issuerChain", name: "noSuchFile"))
        }
    }

    func testDanglingStepFileIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"op\": \"select\", \"file\": \"signingApp\" }",
                                     with: "{ \"op\": \"select\", \"file\": \"ghostFile\" }")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .danglingReference(_, let name) = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(name, "ghostFile")
        }
    }

    func testDanglingRequirementIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"requires\": [\"pace:resetCode\"]",
                                     with: "\"requires\": [\"pace:missingCredential\"]")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .danglingReference(_, let name) = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(name, "missingCredential")
        }
    }

    func testStepMissingAFieldItsKindRequiresIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"op\": \"select\", \"file\": \"signingApp\" }",
                                     with: "{ \"op\": \"select\" }")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .missingRequiredField(let path) = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertTrue(path.hasSuffix(".file"), path)
        }
    }

    func testUnknownStepOperationIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"op\": \"select\", \"file\": \"signingApp\"",
                                     with: "\"op\": \"formatCard\", \"file\": \"signingApp\"")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .invalidValue(let path, _) = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertTrue(path.hasSuffix(".op"), path)
        }
    }

    func testNonHexIdentifierIsAHardFailure() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"id\": \"7E57\"",
                                     with: "\"id\": \"ZZZZ\"")
        XCTAssertThrowsError(try Fixtures.profile(json))
    }

    func testCustomStatusWordRequiresAName() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "{ \"error\": \"custom\", \"name\": \"EXAMPLE_CARD_ASLEEP\" }",
                                     with: "{ \"error\": \"custom\" }")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .missingRequiredField(let path) = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertTrue(path.hasSuffix(".name"), path)
        }
    }

    func testKnownStatusWordMustNotCarryAName() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"63C?\": { \"error\": \"wrongPin\" }",
                                     with: "\"63C?\": { \"error\": \"wrongPin\", \"name\": \"OOPS\" }")
        XCTAssertThrowsError(try Fixtures.profile(json))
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
    func testAMistypedBooleanIsRefusedAtLoad() {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"wholeFile\": true",
                                     with: "\"wholeFile\": \"true\"")
        XCTAssertThrowsError(try Fixtures.profile(json)) { error in
            guard case .wrongType(let path, let expected) = error as? ProfileError else {
                return XCTFail("a mistyped boolean was accepted, or reported as \(error)")
            }
            XCTAssertTrue(path.hasSuffix(".wholeFile"), path)
            XCTAssertEqual(expected, "a boolean")
        }
    }

    /// And an ABSENT one is still absent, not an error. The fix must not have
    /// turned every optional field into a required one.
    func testAnAbsentOptionalBooleanIsStillAccepted() throws {
        let json = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: ", \"wholeFile\": true",
                                     with: "")
        let profile = try Fixtures.profile(json)
        let steps = try profile.operation(named: "readCertificateChain").steps
        XCTAssertFalse(steps.contains { $0.readWholeFile },
                       "a step with no wholeFile field should read in chunks")
    }

    func testMalformedJSONIsReportedAsSuch() {
        XCTAssertThrowsError(try Fixtures.profile("{ not json")) { error in
            guard case .notValidJSON = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
        }
    }

    func testProfilesAreNeverLoadedOverANetwork() {
        // There is no URL-taking loader to add a network path behind, and the
        // file loader refuses anything that is not a file URL.
        guard let url = URL(string: "https://example.invalid/profile.json") else {
            return XCTFail("could not build a test URL")
        }
        XCTAssertThrowsError(try CardProfileLoader.load(contentsOf: url)) { error in
            guard case .invalidValue = error as? ProfileError else {
                return XCTFail("unexpected error \(error)")
            }
        }
    }

    // MARK: - Accepted content

    func testExampleCardParsesCompletely() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        XCTAssertEqual(profile.cardIdentifier, "example-card-2099")
        XCTAssertEqual(profile.files.count, 6)
        XCTAssertEqual(profile.fileGroups["issuerChain"], ["issuerCertOne", "issuerCertTwo"])
        XCTAssertEqual(profile.credentials["userPin"]?.length, 6)
        XCTAssertEqual(profile.keys["signing"]?.slot(for: .ec)?.signatureLength, 256)
        XCTAssertEqual(profile.files["holderCert"]?.mode, .path)
        XCTAssertEqual(profile.files["parameterFile"]?.under, "rootDirectory")
    }
}
