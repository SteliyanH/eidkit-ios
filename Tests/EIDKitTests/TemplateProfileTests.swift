//
//  TemplateProfileTests.swift
//  EIDKitTests
//
//  THE SHIPPED TEMPLATE IS EXECUTED, NOT JUST PUBLISHED.
//
//  `template-profile.json` is what somebody holding an undocumented card copies
//  and edits, and `docs/CARD-PROFILE.md` explains it field by field. It used to
//  be nine sections, six of them empty: it proved the loader accepted a profile
//  and taught nothing. It is now a complete worked example.
//
//  A worked example that is never run rots — the document goes on describing a
//  profile the loader stopped accepting two refactors ago, and the first person
//  to find out is the one who copied it. So the template is loaded through the
//  real loader, validated through the real accessors, and driven through the
//  real interpreter against `SimulatedCard`: the same peer `CeremonyTests` uses,
//  which runs the chip's half of PACE and refuses a terminal whose
//  authentication token does not verify.
//
//  IT DESCRIBES NO CARD. Every value in it is invented and several of them spell
//  English words in hexadecimal, which is how they were chosen. Its `card.id` is
//  the literal string `template`, which is the handle a host is told to refuse
//  at start-up.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("The shipped template profile")
struct TemplateProfileTests {

    private let cardAccessNumber = "opener"
    private let holderPassword = "unlock"
    /// EIGHT characters, because the template's `puk` credential declares a
    /// length of eight and the library checks it BEFORE sending — which is the
    /// point of that field, and which this suite discovered the hard way on a
    /// nine-character value.
    private let resetPassword = "unblock1"

    // A real certificate, because the template's key slots say "auto": the
    // signature length is read off this file's public key.
    private let holderFile = SynthesisedCertificates.holderCertificate()
    private let issuerFileOne = syntheticFileContents(size: 160)
    private let issuerFileTwo = syntheticFileContents(size: 130)

    private func example() throws -> CardProfile {
        try CardProfileLoader.template()
    }

    private func card(_ profile: CardProfile) throws -> SimulatedCard {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let nonce = try SpecCorpus.load()
            .vector(named: "pace-mapping-brainpoolP256r1").inputBytes("nonceHex")
        let chip = try PACEChip(
            cardAccess: access,
            nonce: nonce,
            passwords: [
                try profile.credential(named: ContextKey.can).keyReference: Array(cardAccessNumber.utf8),
                try profile.credential(named: ContextKey.pin).keyReference: Array(holderPassword.utf8),
                try profile.credential(named: ContextKey.puk).keyReference: Array(resetPassword.utf8)
            ])
        return SimulatedCard(
            files: [
                SimulatedCard.hexOf(try profile.file(named: "cardAccessFile").identifier):
                    try encodedSyntheticCardAccess(),
                SimulatedCard.hexOf(try profile.file(named: "holderCertificate").identifier): holderFile,
                SimulatedCard.hexOf(try profile.file(named: "issuerCertificateOne").identifier): issuerFileOne,
                SimulatedCard.hexOf(try profile.file(named: "issuerCertificateTwo").identifier): issuerFileTwo
            ],
            chip: chip,
            signature: { length in (0..<length).map { UInt8($0 % 241 + 7) } })
    }

    // MARK: - It is a real profile, and it is not the template

    /// **THE HANDLE A HOST REFUSES AT START-UP.** The template used to be
    /// harmless because it was empty and could not act. It can act now, so the
    /// property that replaces its inertness is that it NAMES ITSELF, and a host
    /// is told in one line how to check.
    @Test
    func theTemplateNamesItselfSoAHostCanRefuseIt() throws {
        let template = try example()
        #expect(template.cardIdentifier == CardProfileLoader.templateCardIdentifier)
        #expect(!template.isTemplate,
                "isTemplate is about EMPTINESS and the shipped template is no longer empty")
    }

    /// The empty shape still loads, because a profile being written is empty
    /// before it is finished. That is what `isTemplate` is for, and it is a
    /// different question from "is this the shipped file".
    @Test
    func anEmptyProfileStillLoadsAndIsStillCalledATemplate() throws {
        #expect(try Fixtures.profile(Fixtures.emptyTemplate).isTemplate)
    }

    /// **THE ANTI-EMPTINESS CONTROL.** The whole complaint against the previous
    /// template was that six of its nine sections were `{}`. If one of them ever
    /// goes back to being empty, this is what says so.
    @Test
    func noSectionOfTheTemplateIsEmpty() throws {
        let example = try example()
        #expect(!example.files.isEmpty)
        #expect(!example.fileGroups.isEmpty)
        #expect(!example.credentials.isEmpty)
        #expect(!example.keys.isEmpty)
        #expect(!example.operations.isEmpty)
        // The status word table is the one section without a public emptiness
        // test, so it is checked through the behaviour it exists for.
        #expect(example.statusWords.error(for: StatusWord(0x63C2)) != nil,
                "the example demonstrates a status word given a card-specific meaning")
    }

    // MARK: - What the document claims about it

    @Test
    func itDefinesEveryOperationTheLibraryLooksFor() throws {
        let example = try example()
        #expect(throws: Never.self) {
            try example.validate(requiringOperations: StandardOperation.all)
        }
    }

    /// docs/API-NAMES.md §6.1 and the credential note in `docs/CARD-PROFILE.md`:
    /// a `pace` step reads its password out of the context under THE
    /// CREDENTIAL'S OWN NAME, and the convenience methods write theirs under
    /// fixed names. The example is named the way that works, and this is what
    /// says so.
    @Test
    func itsCredentialsAreNamedTheWayTheConvenienceMethodsFillTheContext() throws {
        let example = try example()
        #expect(Set(example.credentials.keys) == [ContextKey.can, ContextKey.pin, ContextKey.puk])
    }

    @Test
    func itDemonstratesAllFourSelectionModes() throws {
        let modes = Set(try example().files.values.map(\.mode))
        #expect(modes == Set(FileSelectionMode.allCases),
                "the document tabulates four modes; the example must show all four")
    }

    /// The document tabulates eight step kinds. Seven of them are demonstrated;
    /// `generalAuthenticate` is deliberately not, because the PACE ceremony
    /// sends its own and a hand-written one in this example would be a step that
    /// no card would answer. The document says so in the same words.
    @Test
    func itDemonstratesEveryStepKindTheDocumentSaysItDoes() throws {
        let used = Set(try example().operations.values.flatMap { $0.steps.map(\.kind) })
        let expected = Set(ProfileStepKind.allCases).subtracting([.generalAuthenticate])
        #expect(used == expected)
    }

    @Test
    func itDemonstratesTheOptionalStepFieldsTheDocumentExplains() throws {
        let steps = try example().operations.values.flatMap(\.steps)
        #expect(steps.contains { !$0.expectSw.isEmpty }, "expectSw is explained and must be shown")
        #expect(steps.contains { !$0.onSw.isEmpty }, "onSw is explained and must be shown")
        #expect(steps.contains { $0.readWholeFile }, "wholeFile is explained and must be shown")
        #expect(steps.contains { $0.le != nil }, "le is explained and must be shown")
        #expect(try example().files.values.contains { $0.under != nil },
                "under is explained and must be shown")
    }

    // MARK: - It actually works

    /// **THE WHOLE CEREMONY, THROUGH THE PUBLISHED EXAMPLE.** If somebody copies
    /// this file and changes nothing but the values, this is what they get.
    @Test
    func theWholeCeremonyRunsAgainstTheAnnotatedExample() async throws {
        let example = try example()
        let card = try card(example)
        let connection = DirectCardConnection(transport: card)
        let reader = EIDReader(profile: example, connection: connection)

        let signed = try await reader.signChallenge(challenge: "a challenge to be signed",
                                                    pin: holderPassword,
                                                    can: cardAccessNumber,
                                                    keyType: .rsa)

        let slot = try #require(try example.key(named: "signing").slot(for: .rsa))
        #expect(slot.signatureLength == nil, "the template reads its signature length off the certificate")
        #expect(signed.signature.count == SynthesisedCertificates.holderSignatureOctets)
        #expect(signed.certificate == holderFile)
        #expect(signed.certificateChain == [issuerFileOne, issuerFileTwo],
                "the chain is a SEQUENCE, in the order the file group lists it")
        #expect(card.completedPACERuns == 2,
                "the card access number in establishSession, the PIN inside the operation")
        #expect(connection.statuses == [
            .establishingSecureChannel,
            .running(operation: StandardOperation.signChallenge)
        ])
    }

    /// The example's `changePin` reads the holder's certificate before it writes,
    /// which is what gives a pre-write check something to look at. This is the
    /// document's claim about that, executed.
    @Test
    func theExamplesChangePinCanBeStoppedBeforeItWrites() async throws {
        let example = try example()
        let card = try card(example)
        let reader = EIDReader(profile: example, connection: DirectCardConnection(transport: card))

        let seen = Mailbox<[UInt8]>()
        struct Mismatch: Error, Equatable { let reason: String }
        let refusal = Mismatch(reason: "the certificate is not the signed-in holder's")

        await #expect(throws: refusal) {
            try await reader.changePin(oldPin: self.holderPassword,
                                       newPin: "second",
                                       can: self.cardAccessNumber) { context in
                seen.put(context[ContextKey.certificate]?.bytesValue ?? [])
                throw refusal
            }
        }

        #expect(seen.taken == holderFile,
                "the check saw the certificate the example reads before it writes")
        // spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction
        // byte, from the standard's instruction table.
        #expect(card.exchanges.allSatisfy { $0.plain.ins != 0x24 },
                "the example wrote to the card after the check refused")
    }

    /// And it writes when the check permits, so the test above is not passing
    /// because the example cannot write at all.
    @Test
    func theExamplesChangePinWritesWhenTheCheckPermits() async throws {
        let example = try example()
        let card = try card(example)
        let reader = EIDReader(profile: example, connection: DirectCardConnection(transport: card))

        try await reader.changePin(oldPin: holderPassword,
                                   newPin: "second",
                                   can: cardAccessNumber) { _ in }

        // spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction
        // byte, from the standard's instruction table.
        #expect(card.exchanges.filter { $0.plain.ins == 0x24 }.count == 1)
    }

    /// The unblock path too, on the same example, with the PUK as its password.
    @Test
    func theExamplesUnblockRunsAndCarriesTheSameSeam() async throws {
        let example = try example()
        let card = try card(example)
        let reader = EIDReader(profile: example, connection: DirectCardConnection(transport: card))

        let seen = Mailbox<[UInt8]>()
        try await reader.unblockCard(puk: resetPassword,
                                     newPin: "second",
                                     can: cardAccessNumber) { context in
            seen.put(context[ContextKey.certificate]?.bytesValue ?? [])
        }

        #expect(seen.taken == holderFile)
        // spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction
        // byte, from the standard's instruction table.
        #expect(card.exchanges.filter { $0.plain.ins == 0x24 }.count == 1)
    }
}
