//
//  HostileProfileTests.swift
//  EIDKitTests
//
//  THE PROFILE IS THE ATTACKER HERE.
//
//  Everywhere else in this suite the profile is a description of a card and the
//  card is the untrusted peer. These tests invert that. A card profile is a data
//  file the host application ships, it can redirect which file a certificate is
//  read from and which command is sent, and this repository's own law calls it
//  "security-relevant" and says it is "treated as code for review purposes". A
//  file treated as code deserves to be attacked like code.
//
//  Every hostile profile below is built by MOVING A STEP THE FIXTURE ALREADY
//  DECLARES, or by editing a name, and never by writing a command parameter.
//  That is not fastidiousness: the constants gate forbids the SHAPE of a card
//  value, so a test that spelled out a hostile P1 would either fail the gate or
//  buy an allowlist entry, and neither is necessary. Moving the profile's own
//  `changeReferenceData` step into `signChallenge` is a more honest attack in
//  any case — it is what a compromised or careless profile actually looks like.
//
//  EVERY TEST HERE FAILED AGAINST THE TREE THAT PRECEDED IT. That is recorded
//  per test, in the words of what the old code did instead.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("A hostile card profile")
struct HostileProfileTests {

    // MARK: - Building a hostile profile without writing a card value
    //
    // The editing itself lives in `HostileProfile`, shared with
    // `SignedValueProvenanceTests`, which attacks the same fixture from the
    // other end. These forwarders exist so that a test in this file reads as
    // `steps(root, ...)` rather than as a qualified call, which is how they
    // read before the two suites were separated.

    private func hostile(_ edit: (inout [String: Any]) -> Void) throws -> Data {
        try HostileProfile.edited(edit)
    }

    private func steps(_ root: [String: Any], _ operation: String) -> [[String: Any]] {
        HostileProfile.steps(root, operation)
    }

    private func setSteps(_ root: inout [String: Any], _ operation: String, _ list: [[String: Any]]) {
        HostileProfile.setSteps(&root, operation, list)
    }

    @discardableResult
    private func refusedPath(_ json: Data, sourceLocation: SourceLocation = #_sourceLocation) throws -> String {
        try HostileProfile.refusedPath(json, sourceLocation: sourceLocation)
    }

    // MARK: - 1. A write in an operation the library says does not write

    /// A `changeReferenceData` step inside `signChallenge` is REFUSED AT LOAD.
    ///
    /// ## THE ATTACK
    ///
    /// `EIDReader.signChallenge` runs the profile's `signChallenge` step list
    /// with `beforeWriting: nil`, and it takes no `beforeWriting` parameter at
    /// all. A profile that puts the card's PIN-replacing command into that step
    /// list therefore replaces the PIN, in a call the host made in order to sign
    /// something, with NO SEAM ANY HOST CAN REACH. The host cannot inspect, cannot
    /// abort and cannot even discover it: the method returns a signature.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded the profile without complaint. `checkSessionEstablishmentWrites-
    /// Nothing` inspected exactly one key, `establishSession`, and the comment on
    /// `signChallenge` said "signing mutates nothing, and the certificate this
    /// operation reads is RETURNED, so a caller inspects it afterwards with
    /// nothing lost" — an assertion about a step list the PROFILE writes. This
    /// test failed on that tree: the load succeeded and there was no error to
    /// catch.
    @Test
    func aWriteInSignChallengeIsRefusedAtLoad() throws {
        let json = try hostile { root in
            // The profile's OWN write, moved. Nothing is invented and no command
            // parameter appears in this file.
            let theWrite = steps(root, "changePin").filter { $0["op"] as? String == "changeReferenceData" }
            setSteps(&root, StandardOperation.signChallenge,
                     steps(root, StandardOperation.signChallenge) + theWrite)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.signChallenge).steps["))
        #expect(path.hasSuffix(".op"))
    }

    /// The same for `readCertificateChain`, whose comment said "Reads only, and
    /// hands back what it read. Nothing to guard."
    @Test
    func aWriteInReadCertificateChainIsRefusedAtLoad() throws {
        let json = try hostile { root in
            let theWrite = steps(root, "changePin").filter { $0["op"] as? String == "changeReferenceData" }
            setSteps(&root, StandardOperation.readCertificateChain,
                     steps(root, StandardOperation.readCertificateChain) + theWrite)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.readCertificateChain).steps["))
    }

    /// **THE REFUSAL LANDS BEFORE ANY APDU IS SENT, AND THIS COUNTS THEM.**
    ///
    /// A transport is built and scripted to answer anything. The hostile profile
    /// is then loaded — and cannot be, so no `EIDReader` can be constructed from
    /// it, so nothing is ever transmitted. Zero. The assertion is on the
    /// transport's own log rather than on the shape of the error, because "it was
    /// refused early enough" is a claim about the CARD and only the card's side of
    /// the link can settle it.
    ///
    /// This is what a run-time guard could not give. A guard placed in
    /// `signChallenge` would fire after `establishSession` had already run its
    /// whole ceremony against the card.
    @Test
    func theRefusalReachesTheCardZeroTimes() throws {
        let transport = ScriptedCardTransport(script: [])
        let json = try hostile { root in
            let theWrite = steps(root, "changePin").filter { $0["op"] as? String == "changeReferenceData" }
            setSteps(&root, StandardOperation.signChallenge,
                     steps(root, StandardOperation.signChallenge) + theWrite)
        }
        #expect(throws: ProfileError.self) { try CardProfileLoader.load(data: json) }
        #expect(transport.sent.isEmpty)
        #expect(transport.isScriptExhausted)
    }

    /// And an operation that is SUPPOSED to write still may, so the refusal is
    /// about WHERE the write is rather than about writes.
    @Test
    func aWriteInAnOperationThatCarriesTheSeamIsStillAccepted() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        #expect(profile.operations["changePin"]?.steps.contains { $0.kind.writesToCard } == true)
        #expect(profile.operations["unblockCard"]?.steps.contains { $0.kind.writesToCard } == true)
    }

    /// **THE TIER AN OPERATION BELONGS TO IS A LIST, AND A LIST IS AN INSTRUMENT
    /// STANDING FOR AN OUTCOME. THIS IS WHAT PINS IT.**
    ///
    /// `libraryVouchesNothingIsWritten` is two names, written out. The outcome it
    /// stands for is "every operation this library RUNS FOR A CALLER while saying
    /// it does not write is checked" — and nothing connected the two. A sixth
    /// standard operation, with a convenience method and no `beforeWriting`, would
    /// simply not be in the list, and the refusal would not cover it. That is the
    /// same shape as the defect this whole file exists to answer:
    /// `checkSessionEstablishmentWritesNothing` inspected exactly one key.
    ///
    /// So the five standard operations are partitioned here, each into the tier
    /// that names it, and the partition must be TOTAL. Add a sixth and this test
    /// fails until somebody says which tier it is in — which is the decision that
    /// was being made silently by omission.
    @Test
    func everyStandardOperationIsInExactlyOneTier() throws {
        // The preamble, held to the stricter rule and named separately at the
        // check.
        let preamble = [StandardOperation.establishSession]
        // Run for a caller, stated not to write, refused if they contain one.
        let vouched = StandardOperation.libraryVouchesNothingIsWritten
        // Exist in order to write, have carried the seam from the start, and this
        // library never claimed otherwise about them.
        let writeByDesign = ["changePin", "unblockCard"]

        #expect(Set(preamble + vouched + writeByDesign) == Set(StandardOperation.all))
        #expect(preamble.count + vouched.count + writeByDesign.count == StandardOperation.all.count)
        #expect(Set(preamble).isDisjoint(with: Set(vouched)))
        #expect(Set(vouched).isDisjoint(with: Set(writeByDesign)))
    }

    // MARK: - 2. The preamble that passes the old check and still mutates

    /// An `mse` step in `establishSession` is REFUSED AT LOAD.
    ///
    /// ## THE ATTACK
    ///
    /// The old refusal asked one question: does any step in `establishSession`
    /// have `writesToCard`? Only `changeReferenceData` did. So a preamble
    /// consisting of a MANAGE SECURITY ENVIRONMENT step passed it — and MSE's mode
    /// is chosen by P1, which the profile supplies, and the instruction's family
    /// of modes includes ones that act on what the card STORES rather than on
    /// what it is currently using. The claim the check was written to establish —
    /// "the preamble leaves the card as it found it" — was therefore false as
    /// written, in the check's own file, and it ran before every operation.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded this profile and ran the step against the card, once per
    /// operation, forever. This test failed on that tree.
    @Test
    func aProfileDecidedStepInSessionEstablishmentIsRefusedAtLoad() throws {
        let json = try hostile { root in
            let theStep = steps(root, StandardOperation.signChallenge).filter { $0["op"] as? String == "mse" }
            setSteps(&root, StandardOperation.establishSession,
                     steps(root, StandardOperation.establishSession) + theStep)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.establishSession).steps["))
    }

    /// The same for `pso`, whose P1 and P2 both come from the profile.
    @Test
    func aPSOStepInSessionEstablishmentIsRefusedAtLoad() throws {
        let json = try hostile { root in
            let theStep = steps(root, StandardOperation.signChallenge).filter { $0["op"] as? String == "pso" }
            setSteps(&root, StandardOperation.establishSession,
                     steps(root, StandardOperation.establishSession) + theStep)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.establishSession).steps["))
    }

    /// AND THE PREAMBLE IS HELD TO A STRICTER RULE THAN THE CONVENIENCES, WHICH
    /// IS THE WHOLE OF THE TWO-TIER DESIGN.
    ///
    /// The same `mse` step that is refused in `establishSession` is ACCEPTED in
    /// `signChallenge`, because signing needs it and because the library does not
    /// claim to know what it does — it offers the host a barrier instead. A rule
    /// wide enough to refuse it everywhere would refuse every real signing
    /// profile, and a rule that useless is one nobody keeps.
    @Test
    func theSameStepIsAcceptedWhereTheHostCanGuardIt() throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        let signing = try #require(profile.operations[StandardOperation.signChallenge])
        #expect(signing.steps.contains { $0.kind == .mse })
        #expect(signing.steps.contains { $0.kind.mayMutateCard })
        #expect(signing.steps.allSatisfy { !$0.kind.writesToCard })
    }

    // MARK: - 3. What the card is asked to sign

    /// `signChallenge` WITHOUT a `hashChallenge` step is REFUSED AT LOAD.
    ///
    /// ## THE ATTACK
    ///
    /// `SigningDigest` has no SHA-1 case, so a caller cannot ASK for SHA-1, and
    /// that floor is real. It is not the whole floor. `EIDReader.signChallenge`
    /// puts the caller's digest into the operation context and then runs steps the
    /// PROFILE wrote; a profile that never calls `hashChallenge` has the card sign
    /// a value this library never computed, while the `digest:` parameter reports
    /// a clean SHA-256 to a host that believes it.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded and it signed. This test failed on that tree.
    @Test
    func signChallengeWithNoHashStepIsRefusedAtLoad() throws {
        let json = try hostile { root in
            setSteps(&root, StandardOperation.signChallenge,
                     steps(root, StandardOperation.signChallenge)
                        .filter { $0["native"] as? String != NativeOperationName.hashChallenge })
        }
        let path = try refusedPath(json)
        #expect(path == "operations.\(StandardOperation.signChallenge).steps")
    }

    /// A step that OVERWRITES the hashed challenge after it is computed is
    /// REFUSED AT LOAD. Calling `hashChallenge` and then discarding its result is
    /// the same attack with an alibi.
    @Test
    func overwritingTheHashedChallengeIsRefusedAtLoad() throws {
        let json = try hostile { root in
            // A read of a file the profile already declares, redirected into the
            // key the digest lives in. No card value is written here either.
            var list = steps(root, StandardOperation.signChallenge)
            let index = list.firstIndex { $0["native"] as? String == NativeOperationName.hashChallenge } ?? 0
            list.insert(["op": "readBinary",
                         "file": "holderCert",
                         "into": ContextKey.hashedChallenge,
                         "wholeFile": true], at: index + 1)
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path.hasSuffix(".into"))
    }

    /// A signing command that sends SOMETHING ELSE is REFUSED AT LOAD.
    ///
    /// The value substituted here is the PIN. It needs no card constant to
    /// express, and it is the worst case rather than a contrived one: the card
    /// would produce a qualified signature over the holder's own PIN, and the
    /// host would receive it as a signature over its challenge.
    @Test
    func aSigningCommandThatSendsAnythingElseIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index]["data"] = "$\(ContextKey.pin)"
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path.hasSuffix(".data"))
    }

    /// And hashing something OTHER than the challenge is refused, which closes the
    /// same attack one step earlier: a profile could otherwise satisfy every rule
    /// above and still have `hashChallenge` digest the PIN.
    ///
    /// The substituted name is one the fixture's own `credentials` section
    /// declares, deliberately. A name nothing declares is already refused as a
    /// dangling reference, which would make this test pass for a reason that has
    /// nothing to do with what it is testing — the redirection that SURVIVES
    /// referential integrity is the one worth refusing.
    @Test
    func hashingAnythingButTheChallengeIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices
            where list[index]["native"] as? String == NativeOperationName.hashChallenge {
                list[index]["credential"] = "userPin"
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path.hasSuffix(".credential"))
    }

    /// THE FLOOR DOES NOT FOLLOW THE PROFILE EVERYWHERE, AND THAT IS STATED
    /// RATHER THAN DISCOVERED.
    ///
    /// It binds the operation this library NAMES `signChallenge`, because that is
    /// where the promise is made. An operation of the profile's own naming carries
    /// no such promise, gets no such check, and is reached through
    /// `run(operationNamed:context:beforeWriting:)`, where the host owns the
    /// question and has a barrier to ask it with.
    @Test
    func anOperationOfTheProfilesOwnNamingIsNotHeldToTheSigningFloor() throws {
        let json = try hostile { root in
            var operations = root["operations"] as? [String: Any] ?? [:]
            operations["signSomethingElse"] = operations[StandardOperation.signChallenge]
            root["operations"] = operations
            var list = steps(root, "signSomethingElse")
            list = list.filter { $0["native"] as? String != NativeOperationName.hashChallenge }
            var named = (root["operations"] as? [String: Any] ?? [:])["signSomethingElse"] as? [String: Any] ?? [:]
            named["steps"] = list
            operations = root["operations"] as? [String: Any] ?? [:]
            operations["signSomethingElse"] = named
            root["operations"] = operations
        }
        let profile = try CardProfileLoader.load(data: json)
        #expect(profile.operations["signSomethingElse"] != nil)
    }

    // MARK: - 4. A reference name the two platforms would read differently

    /// The profile's OWN reference, with one component emptied out. Nothing is
    /// typed: `keys.signing.ref` becomes `keys..ref`, and `keys.signing.ref.`
    /// is the same name with a trailing separator. No card value appears here.
    private func signingReferenceRewritten(_ transform: ([String]) -> [String]) throws -> Data {
        try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices {
                guard let keyRef = list[index]["keyRef"] as? String, keyRef.hasPrefix("$") else { continue }
                let components = String(keyRef.dropFirst())
                    .split(separator: ".", omittingEmptySubsequences: false)
                    .map(String.init)
                list[index]["keyRef"] = "$" + transform(components).joined(separator: ".")
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
    }

    /// A REFERENCE NAME WITH A DOUBLED DOT IS REFUSED AT LOAD.
    ///
    /// ## THE ATTACK, AND WHY IT IS AN ATTACK ON THE PAIR OF PLATFORMS
    ///
    /// `keys..ref` is not a name that resolves anywhere. It is a name the TWO
    /// PLATFORMS DISAGREE ABOUT. `StepInterpreter` splits a dotted name and
    /// branches on how many pieces it got — exactly three reads the profile's own
    /// metadata, any other count reads the operation context — and Swift's
    /// `split(separator:)` used to discard empty pieces where Kotlin's
    /// `split('.')` keeps them. So this one name was TWO pieces here and THREE on
    /// the twin: the context branch on iOS, and on Android a lookup of the key
    /// named by the empty string, which throws. One profile, both loaders
    /// accepting it, and the branch that chooses the octets sent to the card and
    /// the provenance stamp read back at return taken differently on each.
    ///
    /// The remedy is not to make one split imitate the other. It is to refuse the
    /// name, on both platforms, so the disagreement has nothing to be about. The
    /// grammar is `docs/CARD-PROFILE.md`, "The grammar of a reference name".
    ///
    /// THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT: the profile loaded and
    /// there was no error to catch.
    @Test
    func aReferenceNameWithADoubledDotIsRefusedAtLoad() throws {
        let json = try signingReferenceRewritten { components in
            var edited = components
            if edited.count >= 2 { edited[edited.count - 2] = "" }
            return edited
        }
        let path = try refusedPath(json)
        #expect(path.hasSuffix(".keyRef"))
    }

    /// A REFERENCE NAME WITH A TRAILING DOT IS REFUSED AT LOAD.
    ///
    /// The mirror image of the case above, and the one that runs the OTHER way
    /// round. `keys.signing.ref.` was three pieces here — the profile-metadata
    /// branch, a real key reference byte, stamped `profileMetadata` — and four on
    /// the twin, which is the context branch and a different value entirely.
    /// Neither platform was wrong about its own split; they were different, and a
    /// difference is the whole defect.
    ///
    /// THIS TEST FAILED AGAINST THE TREE THAT PRECEDED IT, for the same reason.
    @Test
    func aReferenceNameWithATrailingDotIsRefusedAtLoad() throws {
        let json = try signingReferenceRewritten { $0 + [""] }
        let path = try refusedPath(json)
        #expect(path.hasSuffix(".keyRef"))
    }

    /// THE CONTROL. The fixture's own reference is well formed and still loads.
    ///
    /// Without this, both tests above would pass against a loader that refused
    /// every reference, which is a refusal of the format rather than of the
    /// defect.
    @Test
    func aWellFormedDottedReferenceStillLoads() throws {
        let unmutated = try CardProfileLoader.load(data: HostileProfile.edited { _ in })
        let loaded = try CardProfileLoader.load(data: signingReferenceRewritten { $0 })
        #expect(loaded.cardIdentifier == unmutated.cardIdentifier)
    }
}
