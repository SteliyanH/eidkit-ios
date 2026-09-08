//
//  PreWriteCheckTests.swift
//  EIDKitTests
//
//  THE SEAM BETWEEN READING A CARD AND WRITING TO IT.
//
//  Both applications this library is extracted from read the certificate off
//  the card, compared an identifier in it against the signed-in user, and
//  refused to change the PIN when the two did not match. `EIDReader.changePin`
//  could not express that at all: it ran a whole step list and returned nothing
//  until the list was finished. A host migrating here either dropped the check
//  or rebuilt the operation out of `run(operationNamed:context:)`.
//
//  `PreWriteCheck` is the answer, and these are its obligations:
//
//    1. it SEES what the card returned, inside the same session;
//    2. throwing from it sends ZERO WRITE COMMANDS — not "the write fails", the
//       write never reaches the card, which is COUNTED here rather than argued;
//    3. the caller's error comes back UNCHANGED, in the caller's own type;
//    4. a caller who does not want it writes nothing extra;
//    5. a check that could never fire is refused BEFORE the card is reached.
//
//  It runs against `SimulatedCard`, the same peer `CeremonyTests` uses: a chip
//  that runs its half of PACE for real and refuses a terminal whose
//  authentication token does not verify. Nothing here is scripted, so "no write
//  reached the card" is a fact about a transport that would have answered one.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

/// spec-cite ISO/IEC 7816-8 §5.4 — the CHANGE REFERENCE DATA instruction byte,
/// from the standard's instruction table. It is what "a write" means to this
/// suite, and counting it is the whole proof.
private let changeReferenceDataInstruction: UInt8 = 0x24

/// A refusal that belongs to nobody but the host.
///
/// It is not `CardError`, not `TransportError` and not `ProfileError`, and it
/// carries a payload, so "came back unchanged" is a claim about a VALUE rather
/// than about a category.
private struct HolderMismatch: Error, Equatable {
    let expected: String
    let found: String
}

@Suite("The pre-write check")
struct PreWriteCheckTests {

    // MARK: - The card this suite runs against

    private let cardAccessNumber = "opener"
    private let personalIdentificationNumber = "unlock"

    private let holderFile = syntheticFileContents(size: 200)

    /// `Fixtures.ceremonyCard`, with two edits and no third.
    ///
    ///  * every step list that writes reads the holder's file FIRST, so there is
    ///    something for a check to inspect. This is what a real profile does and
    ///    what the shipped fixture, written before this seam existed, does not.
    ///  * `unblockCard` requires the credential this card's `establishSession`
    ///    actually establishes.
    ///
    /// Derived rather than written out, so it cannot drift from the fixture the
    /// ceremony suite runs. Note that the replacement below is anchored on the
    /// writing step and therefore applies to BOTH writing operations, which is
    /// the point: the rule is one rule.
    private func profileText() -> String {
        Fixtures.mutating(
            Fixtures.mutating(Fixtures.ceremonyCard,
                              replace: "\"requires\": [\"pace:resetCode\"]",
                              with: "\"requires\": [\"pace:\(ContextKey.pin)\"]"),
            replace: "{ \"op\": \"changeReferenceData\"",
            with: "{ \"op\": \"readBinary\", \"file\": \"holderCert\", "
                + "\"into\": \"\(ContextKey.certificate)\", \"wholeFile\": true },\n"
                + "            { \"op\": \"changeReferenceData\"")
    }

    /// The same profile with its writing step written TWICE, so "the check runs
    /// once per operation" can be told apart from "once per write".
    ///
    /// Built by duplicating the line rather than by writing a second step out,
    /// so this file still names no command parameter of its own.
    private func profileTextWritingTwice() -> String {
        profileText()
            .split(separator: "\n", omittingEmptySubsequences: false)
            .flatMap { line -> [String] in
                line.contains("changeReferenceData") ? [String(line) + ",", String(line)] : [String(line)]
            }
            .joined(separator: "\n")
    }

    private func profile() throws -> CardProfile {
        try Fixtures.profile(profileText())
    }

    /// `profileText()` with its second credential renamed from the PIN to the
    /// PUK, so `EIDReader.unblockCard` — which supplies a PUK and no PIN — can
    /// reach a card at all.
    ///
    /// The rename is the whole difference. `establishSession` then runs its
    /// second PACE against the credential the unblock call actually fills, which
    /// is what a real unblock profile does and what the ceremony fixture, built
    /// for signing, does not.
    private func unblockProfileText() -> String {
        Fixtures.mutating(profileText(), replace: ContextKey.pin, with: ContextKey.puk)
    }

    private func card(_ profile: CardProfile,
                      secondCredential: String = ContextKey.pin) throws -> SimulatedCard {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let nonce = try SpecCorpus.load()
            .vector(named: "pace-mapping-brainpoolP256r1").inputBytes("nonceHex")
        let chip = try PACEChip(
            cardAccess: access,
            nonce: nonce,
            passwords: [
                try profile.credential(named: ContextKey.can).keyReference: Array(cardAccessNumber.utf8),
                try profile.credential(named: secondCredential).keyReference:
                    Array(personalIdentificationNumber.utf8)
            ])
        // Keyed by identifiers read out of the profile at run time. Nothing in
        // this file names one, so the card and the profile cannot drift apart.
        return SimulatedCard(
            files: [
                SimulatedCard.hexOf(try profile.file(named: "parameterFile").identifier):
                    try encodedSyntheticCardAccess(),
                SimulatedCard.hexOf(try profile.file(named: "holderCert").identifier): holderFile,
                SimulatedCard.hexOf(try profile.file(named: "issuerCertOne").identifier):
                    syntheticFileContents(size: 120),
                SimulatedCard.hexOf(try profile.file(named: "issuerCertTwo").identifier):
                    syntheticFileContents(size: 90)
            ],
            chip: chip,
            signature: { length in (0..<length).map { UInt8($0 % 241 + 7) } })
    }

    private func writesSeenBy(_ card: SimulatedCard) -> Int {
        card.exchanges.filter { $0.plain.ins == changeReferenceDataInstruction }.count
    }

    // MARK: - 1. It sees what the card returned

    /// The check is handed the certificate the card actually served, inside the
    /// session, BEFORE the write — and the write then happens.
    @Test
    func theCheckSeesWhatTheCardReturnedAndTheWriteFollows() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let seen = Mailbox<[UInt8]>()
        let writesAtCheckTime = Mailbox<Int>()

        try await reader.changePin(oldPin: personalIdentificationNumber,
                                   newPin: "second",
                                   can: cardAccessNumber) { context in
            seen.put(context[ContextKey.certificate]?.bytesValue ?? [])
            writesAtCheckTime.put(self.writesSeenBy(card))
        }

        #expect(seen.taken == holderFile,
                "the check was handed the octets the card served, not a copy of something else")
        #expect(writesAtCheckTime.taken == 0,
                "the check ran BEFORE the write, not after it")
        #expect(writesSeenBy(card) == 1, "the write happened when the check did not object")
    }

    // MARK: - 2. Aborting sends zero write commands

    /// **THE COUNT IS THE PROOF.** Not "the write failed" — the write was never
    /// encoded and never reached a transport that would have answered it.
    @Test
    func abortingSendsZeroWriteCommands() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let refusal = HolderMismatch(expected: "the signed-in holder", found: "somebody else")
        await #expect(throws: refusal) {
            try await reader.changePin(oldPin: self.personalIdentificationNumber,
                                       newPin: "second",
                                       can: self.cardAccessNumber) { _ in throw refusal }
        }

        #expect(writesSeenBy(card) == 0,
                "a write command reached the card after the check refused")
        #expect(!card.exchanges.isEmpty,
                "the session ran: the check is inside it, not before it")
    }

    /// The same card, run twice: once refusing and once not. The refusing run
    /// stops EXACTLY one exchange short, and that exchange is the write.
    @Test
    func theAbortStopsExactlyOneExchangeShort() async throws {
        let allowedProfile = try profile()
        let allowedCard = try card(allowedProfile)
        let allowed = EIDReader(profile: allowedProfile,
                                connection: DirectCardConnection(transport: allowedCard))
        try await allowed.changePin(oldPin: personalIdentificationNumber,
                                    newPin: "second",
                                    can: cardAccessNumber) { _ in }

        let refusedProfile = try profile()
        let refusedCard = try card(refusedProfile)
        let refused = EIDReader(profile: refusedProfile,
                                connection: DirectCardConnection(transport: refusedCard))
        _ = try? await refused.changePin(oldPin: personalIdentificationNumber,
                                         newPin: "second",
                                         can: cardAccessNumber) { _ in
            throw HolderMismatch(expected: "a", found: "b")
        }

        #expect(refusedCard.exchanges.count == allowedCard.exchanges.count - 1,
                "the refusal cost exactly the write and nothing else")
        #expect(writesSeenBy(allowedCard) == 1)
        #expect(writesSeenBy(refusedCard) == 0)
    }

    // MARK: - 3. The caller's error comes back unchanged

    /// It is the SAME VALUE, in the caller's own type. Not wrapped in
    /// `CardError`, not flattened into `ProfileError`, not re-described.
    ///
    /// This is the third member of a set the manifest already rules on: the
    /// `withTransport` body's error and a `NativeOperation`'s error come back
    /// unchanged for the same reason (docs/API-NAMES.md §3.1).
    @Test
    func theCallersErrorComesBackUnchanged() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let refusal = HolderMismatch(expected: "0000000000", found: "1111111111")
        do {
            try await reader.changePin(oldPin: personalIdentificationNumber,
                                       newPin: "second",
                                       can: cardAccessNumber) { _ in throw refusal }
            Issue.record("the refusal did not reach the caller")
        } catch let error as HolderMismatch {
            #expect(error == refusal, "the payload survived the round trip")
        } catch {
            Issue.record("the refusal came back as \(type(of: error)): \(error)")
        }
    }

    // MARK: - 4. unblockCard shares the gap and shares the seam

    @Test
    func unblockCardCarriesTheSameSeamAndTheSameProof() async throws {
        let profile = try Fixtures.profile(unblockProfileText())
        let card = try card(profile, secondCredential: ContextKey.puk)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let seen = Mailbox<[UInt8]>()
        let refusal = HolderMismatch(expected: "the holder", found: "not the holder")
        // The PUK is the password this variant's second PACE run establishes, so
        // it carries the value the chip was built with.
        await #expect(throws: refusal) {
            try await reader.unblockCard(puk: self.personalIdentificationNumber,
                                         newPin: "second",
                                         can: self.cardAccessNumber) { context in
                seen.put(context[ContextKey.certificate]?.bytesValue ?? [])
                throw refusal
            }
        }
        #expect(seen.taken == holderFile, "the unblock check saw the same certificate")
        #expect(writesSeenBy(card) == 0, "an unblock wrote a PIN after the check refused")
    }

    // MARK: - 5. The escape hatch carries it too

    /// `run` is what a host reaches for when its profile defines an operation
    /// this library has never heard of. Leaving the seam off it would put the
    /// check out of reach exactly where a host has most need of it.
    @Test
    func runCarriesTheSameSeam() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.can: .text(cardAccessNumber),
            ContextKey.pin: .text(personalIdentificationNumber),
            ContextKey.newPin: .text("second")
        ])
        let refusal = HolderMismatch(expected: "x", found: "y")
        do {
            try await reader.run(operationNamed: StandardOperation.changePin,
                                 context: &context) { _ in throw refusal }
            Issue.record("run did not honour the check")
        } catch let error as HolderMismatch {
            #expect(error == refusal)
        }
        #expect(writesSeenBy(card) == 0)
    }

    // MARK: - 5a. AND SO DO THE TWO CONVENIENCES THAT USED TO SAY THEY DID NOT

    /// `signChallenge` NOW CARRIES THE SEAM, AND THE SNAPSHOT HAS THE
    /// CERTIFICATE IN IT.
    ///
    /// ## WHAT WAS THERE BEFORE
    ///
    /// A comment: "NO PRE-WRITE CHECK, AND NOT BY OVERSIGHT: signing mutates
    /// nothing, and the certificate this operation reads is RETURNED, so a caller
    /// inspects it afterwards with nothing lost." Two things were wrong with it.
    /// It asserted what a step list the PROFILE writes does, which is the one
    /// thing this library must not do. And "inspects it afterwards" is not the
    /// same offer: afterwards is after the card has already done whatever the
    /// profile told it to.
    ///
    /// ## WHY THE PARAMETER RATHER THAN ONLY A REFUSAL
    ///
    /// A known write in `signChallenge` is refused at load — that half is
    /// decidable. `mse` and `pso` are not: their effect is chosen by parameters
    /// the profile supplies, and a signing ceremony genuinely needs both. Where
    /// the library cannot know, it does not assert; it gives the host the seam.
    ///
    /// THIS TEST COULD NOT BE WRITTEN AGAINST THE PRECEDING TREE. It is not that
    /// it failed — `signChallenge` had no such parameter, so the file did not
    /// compile. That is the strongest form of red there is.
    @Test
    func signChallengeCarriesTheSeamAndTheSnapshotHasTheCertificate() async throws {
        let profile = try profile()
        let completed = try card(profile)
        let readerThatFinishes = EIDReader(profile: profile,
                                           connection: DirectCardConnection(transport: completed))
        let signature = try await readerThatFinishes.signChallenge(challenge: "a challenge",
                                                                   pin: personalIdentificationNumber,
                                                                   can: cardAccessNumber,
                                                                   keyType: .rsa)
        #expect(!signature.signature.isEmpty)
        let exchangesWhenCompleted = completed.exchanges.count

        let aborted = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: aborted))
        let seen = Mailbox<[UInt8]>()
        let refusal = HolderMismatch(expected: "the signed-in holder", found: "somebody else")
        await #expect(throws: refusal) {
            try await reader.signChallenge(challenge: "a challenge",
                                           pin: self.personalIdentificationNumber,
                                           can: self.cardAccessNumber,
                                           keyType: .rsa) { context in
                seen.put(context[ContextKey.certificate]?.bytesValue ?? [])
                throw refusal
            }
        }

        #expect(seen.taken == holderFile,
                "the check was handed the certificate the card served, before anything was signed")
        #expect(aborted.exchanges.count < exchangesWhenCompleted,
                "the abort stopped nothing: the same exchanges reached the card either way")
        #expect(!aborted.exchanges.isEmpty,
                "the session ran: the check is inside it, not before it")
    }

    /// `readCertificateChain` CARRIES IT TOO, AND FOR A PROFILE THAT GENUINELY
    /// ONLY READS IT SAYS SO.
    ///
    /// The refusal is the RIGHT answer here rather than an awkward one. This
    /// fixture's `readCertificateChain` is two reads and a native, every one of
    /// which this library can vouch for, so there is nothing for a barrier to
    /// stand in front of — and the caller is told that, truthfully, before the
    /// card is reached, instead of being handed a check that would silently never
    /// fire. That is the same defect `noWriteStepToGuard` has always existed to
    /// prevent, arriving through a new door.
    @Test
    func readCertificateChainCarriesTheSeamAndRefusesItWhenThereIsNothingToStop() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        do {
            _ = try await reader.readCertificateChain(pin: personalIdentificationNumber,
                                                      can: cardAccessNumber) { _ in }
            Issue.record("a check was accepted for an operation with nothing to guard")
        } catch let error as ProfileError {
            #expect(error == .noWriteStepToGuard(operation: StandardOperation.readCertificateChain))
        }
        #expect(card.exchanges.isEmpty, "the card was reached before the refusal")
    }

    // MARK: - 6. A check that could never fire is refused before the card

    /// A caller who guards an operation that writes nothing believes it is
    /// guarding something. That belief is refused rather than left standing, and
    /// it is refused BEFORE the connection is taken.
    @Test
    func aCheckForAnOperationThatWritesNothingIsRefusedBeforeTheCardIsReached() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        var context = OperationContext(keyType: .rsa)
        do {
            try await reader.run(operationNamed: StandardOperation.readCertificateChain,
                                 context: &context) { _ in }
            Issue.record("a check was accepted for an operation that writes nothing")
        } catch let error as ProfileError {
            #expect(error == .noWriteStepToGuard(operation: StandardOperation.readCertificateChain))
        }
        #expect(card.exchanges.isEmpty, "the card was reached before the refusal")
    }

    /// The interpreter refuses it too, for an interpreter driven directly. Two
    /// checks, two owners, and neither is redundant with the other.
    @Test
    func theInterpreterRefusesItTooAndBeforeTheFirstStep() async throws {
        let profile = try profile()
        let card = try card(profile)
        let session = CardSession(profile: profile, transport: card)
        let interpreter = StepInterpreter(session: session)
        StandardNativeOperations.register(on: interpreter)

        var context = OperationContext(keyType: .rsa)
        do {
            try await interpreter.run(operationNamed: StandardOperation.readCertificateChain,
                                      context: &context) { _ in }
            Issue.record("the interpreter accepted a check that could never fire")
        } catch let error as ProfileError {
            #expect(error == .noWriteStepToGuard(operation: StandardOperation.readCertificateChain))
        }
        #expect(card.exchanges.isEmpty, "a step ran before the refusal")
    }

    // MARK: - 7. A host that does not want it pays nothing

    /// **BEHAVIOUR FROZEN.** The same operation, with and without a check that
    /// permits everything, produces the SAME EXCHANGES in the same order. The
    /// seam is a place to stand, not a change of what the library does.
    @Test
    func omittingTheCheckChangesNothingTheCardSees() async throws {
        let withoutProfile = try profile()
        let withoutCard = try card(withoutProfile)
        let without = EIDReader(profile: withoutProfile,
                                connection: DirectCardConnection(transport: withoutCard))
        try await without.changePin(oldPin: personalIdentificationNumber,
                                    newPin: "second",
                                    can: cardAccessNumber)

        let withProfile = try profile()
        let withCard = try card(withProfile)
        let with = EIDReader(profile: withProfile,
                             connection: DirectCardConnection(transport: withCard))
        try await with.changePin(oldPin: personalIdentificationNumber,
                                 newPin: "second",
                                 can: cardAccessNumber) { _ in }

        let plainInstructions = { (card: SimulatedCard) in card.exchanges.map(\.plain.ins) }
        #expect(plainInstructions(withoutCard) == plainInstructions(withCard),
                "supplying a permissive check changed what the card was asked")
        #expect(writesSeenBy(withoutCard) == 1)
        #expect(writesSeenBy(withCard) == 1)
    }

    // MARK: - 8. It runs once

    /// A step list with TWO writing steps still calls the check ONCE, before the
    /// first of them. A check that fired per write would be a different promise,
    /// and a host that counted its own calls would be counting the profile's
    /// shape rather than the card's.
    @Test
    func theCheckRunsOnceEvenWhenAnOperationWritesTwice() async throws {
        let profile = try Fixtures.profile(profileTextWritingTwice())
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let calls = Counter()
        try await reader.changePin(oldPin: personalIdentificationNumber,
                                   newPin: "second",
                                   can: cardAccessNumber) { _ in calls.increment() }

        #expect(writesSeenBy(card) == 2, "the doubled fixture did not write twice")
        #expect(calls.value == 1, "the check ran once per write instead of once per operation")
    }
}

// MARK: - Test support

/// A one-slot box, because a closure passed into the library must still be able
/// to report what it saw and a `@Test` body cannot capture a `var` across an
/// `async` boundary. Internal so `TemplateProfileTests` can use the same one.
final class Mailbox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?

    func put(_ value: Value) { lock.withLock { stored = value } }
    var taken: Value? { lock.withLock { stored } }
}

/// How many times something happened.
private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func increment() { lock.withLock { count += 1 } }
    var value: Int { lock.withLock { count } }
}

/// A file of computed octets, seeded from its size, so no octet of it is written
/// in this file and no two files share a prefix.
///
/// Internal rather than file-private because `TemplateProfileTests` builds its
/// card the same way and a second copy would be a second thing to keep in step.
func syntheticFileContents(size: Int) -> [UInt8] {
    (0..<size).map { UInt8(($0 + size) % 251 + 1) }
}

/// EF.CardAccess as this suite's card serves it, built by the same helper the
/// ceremony suites use.
///
/// spec-cite ISO/IEC 8825-1 §8.1.2 — the universal SET and SEQUENCE tags that
/// hold a security info container, and BSI TR-03110 part 3 §A.1.1 for the
/// PACEInfo body. They belong to the encoding and to no card.
func encodedSyntheticCardAccess() throws -> [UInt8] {
    let oid = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
    let body = oid + [0x02, 0x01, 0x02] + [0x02, 0x01, UInt8(PACEInfo.paramIDECPBrainpoolP256R1)]
    let sequence = try [0x30] + toAsn1Length(body.count) + body
    return try [0x31] + toAsn1Length(sequence.count) + sequence
}
