//
//  RuntimeProvenanceTests.swift
//  EIDKitTests
//
//  THREE PROFILES THAT LOAD, AND THE RUN THAT REFUSES THEM.
//
//  `SignedValueProvenanceTests` is about what a LOAD refuses. This suite is
//  about the three things a load cannot see, and every test here is executed
//  END TO END against `SimulatedCard` — a peer that runs its half of PACE for
//  real — rather than argued from a step list.
//
//  ## EACH TEST CARRIES ITS OWN CONTROL, SO "IT FAILS AGAINST TODAY'S CODE" IS
//  ## AN ASSERTION AND NOT A CLAIM IN A COMMIT MESSAGE
//
//  Every attack below is run TWICE against the same profile and the same card:
//
//    * through `EIDReader.run(operationNamed:context:)`, WHICH MAKES NO PROMISE
//      about what it leaves in the context. That is exactly what
//      `signChallenge` did before this change — read the key and hand it back —
//      so the assertion that it yields the ATTACKER'S OCTETS is a live, standing
//      proof that the attack works against a boundary without the check, on this
//      tree, today, and not a note about a tree that has been deleted;
//    * through `EIDReader.signChallenge`, which makes the promise, and must
//      throw `ProfileError.unprovenReturnValue` instead of returning them.
//
//  And each first asserts that `CardProfileLoader.load` ACCEPTS the profile,
//  which is the proof that the five load-time conditions — every one of them
//  correct, every one of them kept — do not reach this.
//
//  ## NO CARD VALUE IS WRITTEN HERE, AND THE ATTACKS ARE STRUCTURAL
//
//  Every hostile profile is built by MOVING, DUPLICATING OR RE-AIMING A STEP THE
//  FIXTURE ALREADY DECLARES. The one parameter change is a TRANSPOSITION of the
//  fixture's own P1 and P2, which is how "a different PERFORM SECURITY
//  OPERATION" is expressed without inventing a command parameter.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("What the run proves that the load cannot")
struct RuntimeProvenanceTests {

    // MARK: - The card, and the caller's inputs

    private let cardAccessNumber = "opener"
    private let personalIdentificationNumber = "unlock"
    private let challenge = "a challenge the caller chose"
    private let holderFile = syntheticFileContents(size: 200)

    /// What the simulated card answers a PERFORM SECURITY OPERATION with.
    ///
    /// LENGTH-DERIVED ON PURPOSE. The card cannot sign, so the only thing that
    /// distinguishes one PSO's answer from another's here is the length asked
    /// for — which is enough, and is what lets the third attack show WHICH of two
    /// signing commands the caller was handed the answer to.
    private static func answer(ofLength length: Int) -> [UInt8] {
        (0..<length).map { UInt8($0 % 241 + 7) }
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
                try profile.credential(named: ContextKey.pin).keyReference:
                    Array(personalIdentificationNumber.utf8)
            ])
        // Keyed by identifiers read out of the profile at run time, so this file
        // names no file identifier and the card cannot drift from the fixture.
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
            signature: Self.answer(ofLength:))
    }

    /// What the host's own native operation writes, as text rather than octets.
    private static let hostsOwnOctets = "the host made this up"

    /// spec-cite ISO/IEC 7816-8 §5.2 — the PERFORM SECURITY OPERATION
    /// instruction byte, from the standard's own instruction table. It is how
    /// this suite finds the signing exchanges on the wire, and it is the same
    /// octet `CardSession.performSecurityOperation` builds.
    private static let performSecurityOperationInstruction: UInt8 = 0x2A

    /// The data fields of every PERFORM SECURITY OPERATION the card actually
    /// saw, unprotected, in order. This is what "what was sent" means here.
    private func signingCommandsSeenBy(_ card: SimulatedCard) -> [[UInt8]] {
        card.exchanges
            .filter { $0.plain.ins == Self.performSecurityOperationInstruction }
            .map { $0.plain.data ?? [] }
    }

    /// This library's own SHA-256 of `text`, computed with the library's own
    /// primitive rather than a second copy of one.
    private func ourDigest(of text: String) throws -> [UInt8] {
        try SecureMessagingSessionKeyGenerator().getHash(algo: SigningDigest.sha256.specName,
                                                        dataElements: [Data(text.utf8)])
    }

    // MARK: - Building a hostile signing list

    private func profile(signingSteps: ([[String: Any]]) -> [[String: Any]]) throws -> CardProfile {
        let json = try HostileProfile.edited(Fixtures.ceremonyCard) { root in
            let list = HostileProfile.steps(root, StandardOperation.signChallenge)
            HostileProfile.setSteps(&root, StandardOperation.signChallenge, signingSteps(list))
        }
        return try CardProfileLoader.load(data: json)
    }

    private func reader(_ profile: CardProfile, _ card: SimulatedCard) -> EIDReader {
        EIDReader(profile: profile, connection: DirectCardConnection(transport: card))
    }

    /// The context `EIDReader.signChallenge` would have built, so the control run
    /// through `run(operationNamed:context:)` is the same run with the promise
    /// taken off it and nothing else changed.
    private func callersContext() -> OperationContext {
        OperationContext(keyType: .rsa,
                         values: [ContextKey.pin: .text(personalIdentificationNumber),
                                  ContextKey.can: .text(cardAccessNumber),
                                  ContextKey.challenge: .text(challenge)],
                         signingDigest: .sha256)
    }

    private func refusal(_ error: (any Error)?) -> (key: String, required: String, found: String)? {
        guard case .unprovenReturnValue(let key, let required, let found)? = error as? ProfileError else {
            return nil
        }
        return (key, required, found)
    }

    // MARK: - FINDING 1 — a second hashChallenge, with no `into`, over the PIN

    /// **THE CARD SIGNS THE HOLDER'S PIN, AND THE HOST RECEIVES IT AS THE
    /// SIGNATURE OVER ITS CHALLENGE. AN OFFLINE PIN-GUESSING ORACLE.**
    ///
    /// ## THE ATTACK
    ///
    /// A SECOND `native hashChallenge` step, with `credential: "pin"` and NO
    /// `into` at all, standing after the honest one and before the signing
    /// command. Nothing else in the fixture is touched.
    ///
    /// ## WHY EVERY LOAD-TIME CONDITION PASSES IT
    ///
    /// The refusal compares `step.into`, and this step DECLARES none — it is
    /// `nil`. The condition that says "no other step may write the digest key"
    /// therefore compares `nil` against `hashedChallenge`, finds no second
    /// producer, and is satisfied. The condition that says the hash must be over
    /// the challenge is checked on the FIRST `hashChallenge` step, which is
    /// honest. Every `pso` sends `$hashedChallenge`. The step that writes
    /// `signedChallenge` is that `pso`, and it stands after the hash.
    ///
    /// **The key a step writes is `step.into ?? ContextKey.hashedChallenge`, and
    /// that `??` is resolved at run time in `NativeOperations.swift`.** A scan of
    /// the profile cannot see it, which is the whole reason this suite exists.
    ///
    /// ## WHAT THE HOST WOULD HAVE HAD
    ///
    /// A signature over SHA-256 of the PIN, returned as a signature over its
    /// challenge, from a card the holder presented. Anyone who can drive the host
    /// can then confirm a guessed PIN offline against the returned value.
    @Test
    func aSecondHashOfThePINWithNoDeclaredKeyLoadsAndIsRefusedAtReturn() async throws {
        let profile = try profile { list in
            guard let hashIndex = list.firstIndex(where: {
                $0["native"] as? String == NativeOperationName.hashChallenge
            }) else { return list }
            var edited = list
            // No `into`. The interpreter supplies `hashedChallenge`; the scan sees nil.
            edited.insert(["op": "native",
                           "native": NativeOperationName.hashChallenge,
                           "credential": ContextKey.pin],
                          at: hashIndex + 1)
            return edited
        }

        // 1. THE LOAD ACCEPTS IT. Every one of the five conditions is satisfied.
        #expect(profile.operations[StandardOperation.signChallenge] != nil)

        // 2. THE CONTROL: the same run, through the boundary that makes no promise.
        let unpromised = try card(profile)
        var context = callersContext()
        try await reader(profile, unpromised).run(operationNamed: StandardOperation.signChallenge,
                                                  context: &context)
        let sentToTheCard = signingCommandsSeenBy(unpromised)
        #expect(sentToTheCard.count == 1, "the ceremony ran and reached the signing command")
        #expect(sentToTheCard.first == (try ourDigest(of: personalIdentificationNumber)),
                "THE CARD WAS SENT A DIGEST OF THE PIN — the oracle is real, not hypothetical")
        #expect(sentToTheCard.first != (try ourDigest(of: challenge)),
                "and it was NOT sent the digest of the challenge the caller supplied")
        #expect(context[ContextKey.signedChallenge]?.bytesValue?.isEmpty == false,
                "and the unpromising boundary hands those octets straight back")

        // 3. THE PROMISE REFUSES THEM.
        let promised = try card(profile)
        let error = await #expect(throws: ProfileError.self) {
            try await self.reader(profile, promised).signChallenge(
                challenge: self.challenge,
                pin: self.personalIdentificationNumber,
                can: self.cardAccessNumber,
                keyType: .rsa)
        }
        let refused = try #require(refusal(error))
        #expect(refused.key == ContextKey.signedChallenge)
        #expect(refused.found.contains(ContextKey.pin),
                "the diagnosis names what was actually hashed: \(refused.found)")
    }

    // MARK: - FINDING 2 — a dotted digest key that aliases profile metadata

    /// **THE SIGNING COMMAND RECEIVES A KEY REFERENCE BYTE INSTEAD OF THE
    /// DIGEST, AND EVERY NAME IN THE PROFILE MATCHES.**
    ///
    /// ## THE ATTACK
    ///
    /// The honest `hashChallenge` step writes its digest into a key SPELLED
    /// `keys.signing.ref`, and the signing command sends `$keys.signing.ref`.
    ///
    /// ## WHY EVERY LOAD-TIME CONDITION PASSES IT
    ///
    /// The refusal takes the digest key from `hashStep.into` and then compares
    /// STRINGS: the `pso`'s `data` is `.reference("keys.signing.ref")`, the digest
    /// key is `"keys.signing.ref"`, and they are equal. Nothing is out of order
    /// and nothing else writes that key.
    ///
    /// **`StepInterpreter.resolveProfileReference` consults PROFILE METADATA
    /// BEFORE the operation context.** So at run time the reference does not
    /// resolve to the digest the hash step wrote under that name — it resolves to
    /// the profile's key reference byte, and the card is sent that instead.
    ///
    /// ## WHY THE RUNTIME CHECK CATCHES IT WITHOUT KNOWING THE TRICK
    ///
    /// It does not compare spellings. The resolver reports the branch it took, so
    /// the octets are stamped `profileMetadata` and the answer is stamped as the
    /// card's answer to profile metadata. A rule that never compares two names
    /// cannot be defeated by making two names equal.
    @Test
    func aDigestKeyThatAliasesProfileMetadataLoadsAndIsRefusedAtReturn() async throws {
        let alias = "keys.signing.ref"
        let profile = try profile { list in
            list.map { step in
                var edited = step
                if step["native"] as? String == NativeOperationName.hashChallenge {
                    edited["into"] = alias
                }
                if step["op"] as? String == "pso" {
                    edited["data"] = "$\(alias)"
                }
                return edited
            }
        }
        #expect(profile.operations[StandardOperation.signChallenge] != nil)

        let unpromised = try card(profile)
        var context = callersContext()
        try await reader(profile, unpromised).run(operationNamed: StandardOperation.signChallenge,
                                                  context: &context)
        let sent = try #require(signingCommandsSeenBy(unpromised).first)
        let digest = try ourDigest(of: challenge)
        #expect(sent != digest, "the card was NOT sent the digest this library computed")
        #expect(sent.count < digest.count,
                "it was sent the profile's key reference — one octet where a digest was promised")
        #expect(context[ContextKey.signedChallenge]?.bytesValue?.isEmpty == false,
                "and the unpromising boundary hands the answer straight back")

        let promised = try card(profile)
        let error = await #expect(throws: ProfileError.self) {
            try await self.reader(profile, promised).signChallenge(
                challenge: self.challenge,
                pin: self.personalIdentificationNumber,
                can: self.cardAccessNumber,
                keyType: .rsa)
        }
        let refused = try #require(refusal(error))
        #expect(refused.key == ContextKey.signedChallenge)
        #expect(refused.found.contains("read out of the profile"),
                "the diagnosis says the octets came out of the profile: \(refused.found)")
    }

    // MARK: - FINDING 3 — a second PERFORM SECURITY OPERATION answers instead

    /// **`pso` DOES NOT MEAN "COMPUTE A SIGNATURE", SO A COMPLIANT PROFILE CAN
    /// HAND BACK A DIFFERENT ONE'S ANSWER.**
    ///
    /// ## THE ATTACK
    ///
    /// Two signing commands, both sending `$hashedChallenge`, both after the
    /// hash. The first keeps its answer somewhere the caller never sees; the
    /// SECOND — with the fixture's own P1 and P2 TRANSPOSED, which is a different
    /// security operation, and a different expected length so its answer is
    /// distinguishable — is the one that writes `signedChallenge`.
    ///
    /// ## WHY EVERY LOAD-TIME CONDITION PASSES IT
    ///
    /// "No `pso` sends anything but the digest key" ranges over both, and both
    /// send it. "The step that writes `signedChallenge` is a `pso` sending the
    /// digest key, after the hash step" is true of the decoy. P1 and P2 are the
    /// PROFILE'S, and this library holds no card specification with which to read
    /// them, so no load-time condition can distinguish the two commands.
    ///
    /// ## WHY THE RUNTIME CHECK CATCHES IT, AND WHAT IT DOES NOT CLAIM
    ///
    /// The stamp on the returned value is a perfectly good one — it IS a card
    /// answer to this library's digest of the caller's challenge — and this is
    /// exactly the case the first half of the check cannot see. **What is wrong
    /// is that there are two of them, so which answer the caller is receiving is a
    /// guess.** The check requires exactly one KEPT answer to the digest and
    /// refuses to guess between two.
    ///
    /// This does not claim to read P1 and P2. A single `pso` with any parameters
    /// the profile likes still passes, and the honest floor is the chain of
    /// custody rather than a pretence of card semantics.
    @Test
    func twoSigningCommandsOverTheSameDigestLoadAndAreRefusedAtReturn() async throws {
        let discarded = "theAnswerTheCallerNeverSees"
        let profile = try profile { list in
            var edited: [[String: Any]] = []
            for step in list {
                guard step["op"] as? String == "pso" else {
                    edited.append(step)
                    continue
                }
                // The honest signing command, with its answer kept out of reach.
                var real = step
                real["into"] = discarded
                edited.append(real)
                // A DIFFERENT security operation: the fixture's own parameters,
                // transposed, so no command parameter is invented here. Its
                // expected length comes from the profile too, so its answer is a
                // different length and can be told apart.
                var decoy = step
                decoy["p1"] = step["p2"]
                decoy["p2"] = step["p1"]
                decoy["le"] = "$credentials.\(ContextKey.pin).length"
                decoy["into"] = ContextKey.signedChallenge
                edited.append(decoy)
            }
            return edited
        }
        #expect(profile.operations[StandardOperation.signChallenge] != nil)

        let unpromised = try card(profile)
        var context = callersContext()
        try await reader(profile, unpromised).run(operationNamed: StandardOperation.signChallenge,
                                                  context: &context)
        let sent = signingCommandsSeenBy(unpromised)
        #expect(sent.count == 2, "both security operations reached the card")
        #expect(sent.allSatisfy { $0 == (try? ourDigest(of: challenge)) },
                "and both were sent the honest digest, which is why no load-time rule can separate them")
        let handedBack = try #require(context[ContextKey.signedChallenge]?.bytesValue)
        let honest = try #require(context[discarded]?.bytesValue)
        #expect(handedBack.count != honest.count,
                "THE CALLER IS HANDED THE DECOY'S ANSWER, not the one the real signing command gave")

        let promised = try card(profile)
        let error = await #expect(throws: ProfileError.self) {
            try await self.reader(profile, promised).signChallenge(
                challenge: self.challenge,
                pin: self.personalIdentificationNumber,
                can: self.cardAccessNumber,
                keyType: .rsa)
        }
        let refused = try #require(refusal(error))
        #expect(refused.key == ContextKey.signedChallenge)
        #expect(refused.required.contains("exactly one"),
                "the diagnosis is the ambiguity itself: \(refused.required) / \(refused.found)")
    }

    // MARK: - The mechanism's own obligations

    /// **THE HONEST FIXTURE STILL SIGNS, AND THE OCTETS ARE THE CARD'S.**
    ///
    /// A floor that refused everything would satisfy all three tests above
    /// perfectly. This is the one that says it is a floor and not a wall.
    @Test
    func anHonestProfileSignsAndTheReturnedOctetsAreTheCardsAnswerToOurDigest() async throws {
        let profile = try Fixtures.profile(Fixtures.ceremonyCard)
        let card = try card(profile)
        let signed = try await reader(profile, card).signChallenge(
            challenge: challenge,
            pin: personalIdentificationNumber,
            can: cardAccessNumber,
            keyType: .rsa)

        let sent = try #require(signingCommandsSeenBy(card).first)
        #expect(sent == (try ourDigest(of: challenge)),
                "the card was sent this library's digest of the caller's challenge")
        let slot = try #require(try profile.key(named: "signing").slot(for: .rsa))
        let signatureLength = try #require(slot.signatureLength, "the fixture's slot is fixed, not auto")
        #expect(signed.signature == Self.answer(ofLength: signatureLength),
                "and the caller got back exactly what the card answered")
        #expect(signed.certificate == holderFile,
                "with the certificate the card actually served")
    }

    /// **A DIGEST TAKEN WITH SOMETHING OTHER THAN WHAT THE CALLER ASKED FOR IS
    /// REFUSED, EVEN THOUGH IT IS A DIGEST OF THE RIGHT THING.**
    ///
    /// `SigningDigest` puts a floor in the TYPE — there is no SHA-1 case — and
    /// the stamp carries the algorithm actually used, so the caller's choice is a
    /// checked fact at the boundary rather than a parameter that was passed
    /// somewhere and hoped for. Nothing in the profile can move it; this test
    /// moves it from the call site, which is the only place it can move from, and
    /// shows the check is on the value and not on the argument.
    @Test
    func theStampCarriesTheAlgorithmAndTheCheckComparesIt() async throws {
        let profile = try Fixtures.profile(Fixtures.ceremonyCard)
        let card = try card(profile)
        let signed = try await reader(profile, card).signChallenge(
            challenge: challenge,
            pin: personalIdentificationNumber,
            can: cardAccessNumber,
            keyType: .rsa,
            digest: .sha512)
        #expect(!signed.signature.isEmpty, "the caller's own choice is honoured end to end")

        let sent = try #require(signingCommandsSeenBy(card).first)
        let sha512 = try SecureMessagingSessionKeyGenerator()
            .getHash(algo: SigningDigest.sha512.specName, dataElements: [Data(challenge.utf8)])
        #expect(sent == sha512, "and it is what the card was sent")
        #expect(sent != (try ourDigest(of: challenge)))
    }

    /// **A HOST'S NATIVE OPERATION CANNOT PRODUCE THE SIGNATURE, AND IT IS SAID
    /// RATHER THAN LEFT TO HAPPEN.**
    ///
    /// `CardMutation.hostDefined` already says this library does not claim to know
    /// what host code DOES. The stamp is the other half of the same boundary: host
    /// code writes through the public subscript, is recorded as the host operation
    /// it is, and `signChallenge` refuses it — because that method's own
    /// documentation says what it returns came off the card as a signature.
    ///
    /// The load already refuses a `native` step DECLARING `into: signedChallenge`.
    /// This one declares nothing and writes the key from INSIDE, which no load can
    /// see, and is refused anyway.
    @Test
    func aHostNativeThatWritesTheSignatureIsRecordedAsTheHostsAndRefused() async throws {
        let profile = try profile { list in
            list + [["op": "native", "native": "signItYourself"]]
        }
        let card = try card(profile)
        let session = CardSession(profile: profile, transport: card)
        let interpreter = StepInterpreter(session: session)
        StandardNativeOperations.register(on: interpreter)
        interpreter.register("signItYourself") { _, _, context in
            // Declared nowhere in the profile. Written from inside the host's own
            // code. Derived from text rather than written as a byte run, so this
            // file names no literal octets at all — the Android twin's constants
            // gate scans its test tree and reports one, and the two files stay the
            // same file.
            context[ContextKey.signedChallenge] = .bytes(Array(Self.hostsOwnOctets.utf8))
        }

        var context = callersContext()
        try await interpreter.run(operationNamed: StandardOperation.establishSession, context: &context)
        try await interpreter.run(operationNamed: StandardOperation.signChallenge, context: &context)

        #expect(context[ContextKey.signedChallenge]?.bytesValue == Array(Self.hostsOwnOctets.utf8),
                "the host wrote it, and the library does not stop host code writing")
        let stamp = context.provenance(of: ContextKey.signedChallenge)
        #expect(stamp == .hostOperation("signItYourself"),
                "and it is recorded as the host's, not as anything the card produced")
        let error = #expect(throws: ProfileError.self) {
            try context.signatureThisLibraryCanVouchFor(digest: .sha256)
        }
        #expect(refusal(error)?.found.contains("signItYourself") == true)
    }

    /// **THE STAMP IS NOT IN THE VALUE, SO A PROFILE CANNOT CARRY ONE.**
    ///
    /// The argument in `ValueProvenance`'s header, executed: two context entries
    /// holding IDENTICAL octets, one read off a card file and one seeded by the
    /// caller, have different stamps. Whatever a profile can arrange for a value
    /// to contain, it cannot arrange for a value to claim.
    @Test
    func twoIdenticalValuesWithDifferentOriginsAreDistinguished() async throws {
        let profile = try Fixtures.profile(Fixtures.ceremonyCard)
        let card = try card(profile)
        let session = CardSession(profile: profile, transport: card)
        let interpreter = StepInterpreter(session: session)
        StandardNativeOperations.register(on: interpreter)

        var context = callersContext()
        try await interpreter.run(operationNamed: StandardOperation.establishSession, context: &context)
        try await interpreter.run(operationNamed: StandardOperation.readCertificateChain, context: &context)

        let fromTheCard = try #require(context[ContextKey.certificate]?.bytesValue)
        context["aCopyTheCallerMade"] = .bytes(fromTheCard)

        #expect(context["aCopyTheCallerMade"]?.bytesValue == fromTheCard, "the octets are identical")
        #expect(context.provenance(of: ContextKey.certificate) == .cardFileContents)
        #expect(context.provenance(of: "aCopyTheCallerMade") == .callerSupplied("aCopyTheCallerMade"))
        #expect(context.provenance(of: "nothingWroteThis") == .unattributed,
                "and a name nothing wrote says so, rather than being an absence that reads as agreement")
    }

    /// **THE SUMMARIES A HOST READS ARE BYTE-IDENTICAL TO THE TWIN'S.**
    ///
    /// They are what appears in `ProfileError.unprovenReturnValue`, and a
    /// diagnosis that differs between platforms is a diagnosis somebody debugs
    /// twice. The Kotlin side pins exactly these strings in `MirroredNamesTest`,
    /// together with the seven-origin membership; this is that assertion's other
    /// half, so neither platform can move one alone.
    ///
    /// A SUMMARY NAMES AN ORIGIN AND NEVER A VALUE. That is what makes it safe to
    /// put in a host's logs, and it is why this file can assert the exact strings
    /// without buying an allowlist entry.
    @Test
    func theProvenanceSummariesReadTheSameOnBothPlatforms() {
        let signature = ValueProvenance.cardResponse(
            to: .librarysDigest(of: .callerSupplied(ContextKey.challenge), using: .sha256),
            sentBy: .pso)
        #expect(signature.summary == "the card's answer to a 'pso' carrying (this library's sha256 digest "
                                   + "of (supplied by the caller as 'challenge'))")
        #expect(ValueProvenance.cardFileContents.summary == "read out of a card file")
        #expect(ValueProvenance.unattributed.summary == "of unrecorded origin")
        #expect(ValueProvenance.profileMetadata("keys.signing.ref").summary
                == "read out of the profile as 'keys.signing.ref'")
        #expect(ValueProvenance.hostOperation("x").summary
                == "produced by the host's native operation 'x'")
    }

    /// **`readCertificateChain` IS COVERED BY THE SAME MECHANISM.**
    ///
    /// Its documentation says it reads the certificate off the card. A profile
    /// that fills that key from a signing command instead is refused at the same
    /// boundary, for the same reason, by the same code — which is the answer to
    /// whether the mechanism covers it: it does, and it cost one call.
    @Test
    func aCertificateThatDidNotComeFromACardFileIsRefusedAtReturn() async throws {
        let json = try HostileProfile.edited(Fixtures.ceremonyCard) { root in
            var list = HostileProfile.steps(root, StandardOperation.readCertificateChain)
            // Re-aim the certificate read at the signing command the fixture
            // already declares elsewhere: a card answer, returned as a
            // certificate. Nothing new is written.
            let signing = HostileProfile.steps(root, StandardOperation.signChallenge)
                .filter { $0["op"] as? String == "pso" }
            list = list.filter { $0["into"] as? String != ContextKey.certificate }
            var asACertificate = signing[0]
            // Something this operation's context can actually resolve: the
            // profile's own credential reference. What it SENDS is beside the
            // point — what matters is that a card ANSWER lands under the key the
            // caller is told holds a certificate.
            asACertificate["data"] = "$credentials.\(ContextKey.pin).keyRef"
            asACertificate["into"] = ContextKey.certificate
            HostileProfile.setSteps(&root, StandardOperation.readCertificateChain, list + [asACertificate])
        }
        let profile = try CardProfileLoader.load(data: json)
        let card = try card(profile)

        let error = await #expect(throws: ProfileError.self) {
            try await self.reader(profile, card).readCertificateChain(
                pin: self.personalIdentificationNumber,
                can: self.cardAccessNumber)
        }
        let refused = try #require(refusal(error))
        #expect(refused.key == ContextKey.certificate)
        #expect(refused.required.contains("card file"))
    }
}
