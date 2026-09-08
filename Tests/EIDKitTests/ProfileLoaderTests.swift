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

    // MARK: - The schemaVersion grammar

    /// **THE SAME DOTTED-STRING DEFECT AS THE REFERENCE NAMES, ONE FIELD EARLIER.**
    ///
    /// `checkSchemaVersion` split the version and read the FIRST PIECE as the
    /// major, and this platform's `split(separator:)` DISCARDS empty pieces, so
    /// `".1"` arrived at that read as the single piece `"1"` and LOADED HERE AS
    /// MAJOR 1. The twin took `substringBefore('.')`, got the empty string, and
    /// refused. One profile, opposite verdicts on the two platforms.
    ///
    /// That asymmetry IS the defect. It is the reference-name defect said the
    /// other way round: there both loaders accepted and the two RESOLVED the
    /// name differently, here the two disagree about accepting at all. Both come
    /// from the same cause — two standard libraries that split a dotted string
    /// differently — and both are settled the same way, by refusing the string
    /// at load so no split is ever asked what an empty component means.
    ///
    /// The grammar is `docs/CARD-PROFILE.md`, "The grammar of a dotted name",
    /// which states both of this format's dotted strings in one place. It is the
    /// grammar `Schema/card-profile.schema.json` has declared for this field all
    /// along, so the loaders are being brought to the shared schema rather than
    /// given a new rule.
    ///
    /// THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT ON THIS PLATFORM: the
    /// profile loaded and there was no error to catch. It PASSED on the twin,
    /// which already refused this one.
    @Test
    func aSchemaVersionWithALeadingEmptyComponentIsRefusedAtLoad() {
        expectSchemaVersionRefused(".1")
    }

    /// A doubled dot is the same fault as a leading one and was refused, or not,
    /// on the same platforms: it loaded here as major 1 because both empty
    /// pieces were discarded, and was refused on the twin.
    ///
    /// THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT ON THIS PLATFORM, and
    /// passed on the twin.
    @Test
    func aSchemaVersionWithADoubledDotIsRefusedAtLoad() {
        expectSchemaVersionRefused("..1")
    }

    /// **THIS ONE LOADED ON BOTH PLATFORMS, AND IT IS THE DELIBERATE NARROWING.**
    ///
    /// A trailing dot leaves an empty final component. This platform discarded
    /// it and read major 1; the twin never looked past the first dot and also
    /// read major 1. So `"1."` was accepted by both and meant the same thing on
    /// both — no platform disagreement, just a malformed string that the shared
    /// JSON Schema already refused and both loaders let through.
    ///
    /// Refusing it NARROWS what loads. Nothing that loaded on both platforms and
    /// meant the same thing on both now means something else: a string either
    /// still loads with the meaning it had, or is refused outright. That is why
    /// this lands without a migration.
    ///
    /// THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT ON BOTH PLATFORMS.
    @Test
    func aSchemaVersionWithATrailingEmptyComponentIsRefusedAtLoad() {
        expectSchemaVersionRefused("1.")
    }

    /// THE CONTROL FOR THE THREE ABOVE, and it is why they are a narrowing and
    /// not a rewrite. A version that is one or more non-empty runs of digits
    /// still loads, with one dot, two dots, or none at all.
    ///
    /// It passed before the refusal landed and passes after, on both platforms.
    /// If it ever fails alongside those three, the refusal was widened past the
    /// grammar rather than narrowed to it.
    @Test
    func aWellFormedSchemaVersionStillLoads() throws {
        for version in ["1", "1.0", "1.2.3"] {
            let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                         replace: "\"schemaVersion\": \"1.0\"",
                                         with: "\"schemaVersion\": \"\(version)\"")
            let profile = try Fixtures.profile(json)
            #expect(profile.schemaVersion == version)
        }
    }

    /// Refusing a version is `invalidValue` naming the field, not the
    /// unsupported-version failure: `"..1"` does not name a major version this
    /// build could compare against, so there is nothing to report as
    /// unsupported. The two failures stay distinguishable to a host.
    private func expectSchemaVersionRefused(_ version: String) {
        let json = Fixtures.mutating(Fixtures.emptyTemplate,
                                     replace: "\"schemaVersion\": \"1.0\"",
                                     with: "\"schemaVersion\": \"\(version)\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(json) }
        if case .invalidValue(let path, _) = error {
            #expect(path == "schemaVersion")
        } else {
            Issue.record("expected an invalid-value refusal of \"\(version)\", got \(String(describing: error))")
        }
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

    // MARK: - Numbers a card profile may carry

    /// `1e300` used to TERMINATE THE PROCESS.
    ///
    /// It is valid JSON, it is an integral `Double`, and it is outside `Int`.
    /// The accessor tested integrality and then called the TRAPPING
    /// `Int(_: Double)`. A profile is host-supplied data this loader is
    /// contracted to validate; a number in it must name the field it is wrong
    /// in and never crash.
    @Test
    func anIntegralNumberOutsideIntIsAProfileErrorAndNotATrap() throws {
        let huge = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"signatureLength\": 512",
                                     with: "\"signatureLength\": 1e300")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(huge) }
        guard case .wrongType(let path, let expected)? = error else {
            Issue.record("unexpected error \(String(describing: error))")
            return
        }
        #expect(path == "keys.signing.rsa.signatureLength")
        #expect(expected == "an integer")
    }

    /// The same trap, one field further in — a credential length, which is
    /// `optionalInt` rather than `int`.
    @Test
    func anOutOfRangeCredentialLengthIsAProfileError() throws {
        // The anchor names a LENGTH and nothing else. Binding a key reference to
        // a byte in a test is what the constants gate forbids, and rightly.
        let huge = Fixtures.mutating(Fixtures.exampleCard,
                                     replace: "\"length\": 8",
                                     with: "\"length\": 1e300")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(huge) }
        guard case .wrongType? = error else {
            Issue.record("unexpected error \(String(describing: error))")
            return
        }
    }

    /// And an ordinary integer still reads as one, so the guard is about range
    /// and not about numbers.
    @Test
    func anOrdinaryIntegerStillReadsAsOne() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(profile.keys["signing"]?.slot(for: .rsa)?.signatureLength == 512)
    }

    // MARK: - The file hierarchy must terminate

    /// A file that is its own parent is refused at load.
    ///
    /// The referential check only ever asked whether the parent EXISTS.
    /// `CardSession.select` follows `under` recursively with no depth bound and
    /// no visited set, so this profile used to be accepted and then exhausted
    /// the stack inside a card session.
    @Test
    func aFileThatIsItsOwnParentIsRefused() throws {
        // The mutation names only an `under`, never a file identifier: the
        // constants gate covers this source set through its profile-vocabulary
        // rule, and repeating an identifier — even an invented one — is the
        // shape it forbids.
        let cyclic = Fixtures.mutating(Fixtures.exampleCard,
                                       replace: "\"under\": \"rootDirectory\"",
                                       with: "\"under\": \"parameterFile\"")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(cyclic) }
        guard case .invalidValue(let path, _)? = error else {
            Issue.record("unexpected error \(String(describing: error))")
            return
        }
        #expect(path == "files.parameterFile.under")
    }

    /// And a two-file loop, which no "is this file its own parent" shortcut
    /// would have caught.
    @Test
    func twoFilesThatParentEachOtherAreRefused() throws {
        // `rootDirectory` is given `parameterFile` as its parent, and
        // `parameterFile` already has `rootDirectory` as its. Neither mutation
        // writes a file identifier.
        let cyclic = Fixtures.mutating(Fixtures.exampleCard,
                                       replace: "{ \"select\": \"MF\" }",
                                       with: "{ \"select\": \"MF\", \"under\": \"parameterFile\" }")
        let error = #expect(throws: ProfileError.self) { try Fixtures.profile(cyclic) }
        guard case .invalidValue = error else {
            Issue.record("unexpected error \(String(describing: error))")
            return
        }
    }

    /// A legitimate chain still loads, so the guard is about cycles and not
    /// about parents.
    @Test
    func aFiniteParentChainStillLoads() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(profile.files["parameterFile"]?.under == "rootDirectory")
        #expect(profile.files["rootDirectory"]?.under == nil)
    }

    // MARK: - The preamble may not write

    /// A profile whose `establishSession` writes is refused AT LOAD.
    ///
    /// This is the hostile-profile case in full. `EIDReader` runs
    /// `establishSession` without the caller's pre-write check — there is
    /// nothing for such a check to inspect yet — so a write placed there lands
    /// before any host code can stop it. The second write, in `changePin`,
    /// is what used to keep `noWriteStepToGuard` satisfied, so the host's
    /// callback was accepted and the host believed the operation was guarded.
    @Test
    func aWriteInSessionEstablishmentIsRefusedAtLoad() throws {
        // THE HOSTILE PROFILE IS BUILT BY RENAMING, NOT BY WRITING A STEP. The
        // example card's `changePin` becomes `establishSession`, so the profile
        // now carries a writing preamble without this test spelling a single
        // command parameter — which the constants gate would refuse, and should.
        let hostile = Fixtures.mutating(
            Fixtures.mutating(Fixtures.exampleCard,
                              replace: "\"establishSession\":",
                              with: "\"preamble\":"),
            replace: "\"changePin\":",
            with: "\"establishSession\":"
        )
        let error = #expect(throws: ProfileError.self) {
            try Fixtures.profile(hostile)
        }
        guard case .invalidValue(let path, _)? = error else {
            Issue.record("unexpected error \(String(describing: error))")
            return
        }
        #expect(path == "operations.establishSession.steps[0].op")
    }

    /// And the operation the caller asks for is still allowed to write, so the
    /// refusal above is about WHERE the write is and not about writes.
    @Test
    func aWriteInANamedOperationIsStillAccepted() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(profile.operations["changePin"]?.steps.contains { $0.kind.writesToCard } == true)
        #expect(profile.operations[StandardOperation.establishSession]?
            .steps.contains { $0.kind.writesToCard } == false)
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
