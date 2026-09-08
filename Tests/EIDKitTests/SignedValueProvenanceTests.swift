//
//  SignedValueProvenanceTests.swift
//  EIDKitTests
//
//  WHAT `signChallenge` HANDS BACK, AND WHERE IT CAME FROM.
//
//  `HostileProfileTests` attacks what an operation DOES. This suite attacks the
//  other half of the same promise: what the caller RECEIVES. The distinction is
//  not academic. The first version of the signing floor asked four questions —
//  is there a hash step, does it hash the challenge, is its result overwritten
//  later, does every `pso` send it — and every one of them was about the
//  INSTRUMENTS a profile reached for. None named `ContextKey.signedChallenge`,
//  which is the key `EIDReader.signChallenge` reads its return value out of, and
//  three profiles therefore satisfied all four in full while handing the host
//  something that was not a signature over its challenge. All three loaded. All
//  three are here.
//
//  AND THE SUITE THEY WERE MISSING FROM HAD NOT ONE ORDERING ASSERTION IN IT.
//  It tested the four conditions as written rather than the property they exist
//  to establish, so a rule with no notion of position passed it completely. The
//  last two tests here are the property itself: every ordering of the fixture's
//  own signing steps, and a model of the interpreter's dataflow that says, in
//  the words the refusal's header uses, what the card must have signed.
//
//  EVERY REFUSAL TEST HERE FAILED AGAINST THE TREE THAT PRECEDED IT — 744
//  recorded issues across seven tests, every one of them a profile that loaded.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite("What signChallenge hands back")
struct SignedValueProvenanceTests {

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

    // MARK: - 4. The OUTPUT, not the instrument

    /// **THE THREE PROFILES THAT SATISFIED EVERY CONDITION ABOVE AND STILL HAD
    /// THE HOST RECEIVE SOMETHING THAT WAS NOT A SIGNATURE OVER ITS CHALLENGE.**
    ///
    /// The first four conditions were about the INSTRUMENTS a profile reached
    /// for — that a hash step exists, that every `pso` sends its key. None of
    /// them named `signedChallenge`, which is the key
    /// `EIDReader.signChallenge` actually reads its return value out of, so none
    /// of them could say anything about the value a host is handed. All three
    /// profiles below LOADED against that version. Each is recorded here with
    /// what the old tree did instead, in the shape it was executed in.

    /// **EVASION ONE — ORDER-BLIND.** The card signs card-file bytes, and the
    /// hash runs last into a key nothing reads again.
    ///
    /// ## THE ATTACK
    ///
    /// `readBinary into: hashedChallenge` FIRST, then `pso data:
    /// $hashedChallenge into: signedChallenge`, and `native hashChallenge` LAST.
    /// The overwrite scan began after the hash step, so a write BEFORE it was
    /// outside the scan entirely — and the `pso` scan had no notion of position
    /// at all. Both were satisfied, and the value the card put its signing key
    /// over was whatever the first step had read off a card file.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded, and it signed. This test failed on that tree: the load
    /// succeeded and there was no error to catch.
    @Test
    func hashingAfterTheSigningCommandIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            let theHash = list.filter { $0["native"] as? String == NativeOperationName.hashChallenge }
            list = list.filter { $0["native"] as? String != NativeOperationName.hashChallenge }
            // A read of a file the fixture already declares, into the key the
            // digest lives in. No card value is written in this file either.
            list.insert(["op": "readBinary",
                         "file": "holderCert",
                         "into": ContextKey.hashedChallenge,
                         "wholeFile": true], at: 0)
            setSteps(&root, StandardOperation.signChallenge, list + theHash)
        }
        let path = try refusedPath(json)
        #expect(path == "operations.\(StandardOperation.signChallenge).steps[0].into")
    }

    /// AND THE ORDERING IS REFUSED EVEN WITH NOTHING TO OVERWRITE, which is the
    /// condition stated on its own rather than as a side effect of another one.
    ///
    /// The `pso` is moved to the front and nothing else writes the digest key.
    /// Condition three has nothing to say about this list — the hash step is the
    /// only step that writes `hashedChallenge` — and condition four is content,
    /// because the `pso` does send `$hashedChallenge`. It sends it before it
    /// exists.
    @Test
    func aSigningCommandBeforeTheHashStepIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            let theSigningCommand = list.filter { $0["op"] as? String == "pso" }
            list = list.filter { $0["op"] as? String != "pso" }
            setSteps(&root, StandardOperation.signChallenge, theSigningCommand + list)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.signChallenge).steps[0]"))
        #expect(path.hasSuffix(".op"))
    }

    /// **EVASION TWO — NO `pso` AT ALL, SO CONDITION FOUR IS VACUOUS.**
    ///
    /// ## THE ATTACK
    ///
    /// `generalAuthenticate data: $pin into: signedChallenge`. Remove the signing
    /// command and the rule that quantified over signing commands has nothing to
    /// range over. `StepInterpreter` lets `generalAuthenticate` write `into` just
    /// as `pso` does, so the card runs a cryptographic operation over the
    /// HOLDER'S PIN and the host receives the answer as its signature — while the
    /// `hashChallenge` step sits there, correct and unused, satisfying conditions
    /// one, two and three.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded. This test failed on that tree.
    @Test
    func anotherCommandWritingTheSignatureIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index] = ["op": "generalAuthenticate",
                               "data": "$\(ContextKey.pin)",
                               "into": ContextKey.signedChallenge]
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.signChallenge).steps["))
        #expect(path.hasSuffix(".op"))
    }

    /// **EVASION THREE — NO CARD OPERATION AT ALL.**
    ///
    /// ## THE ATTACK
    ///
    /// `readBinary into: signedChallenge`. Arbitrary bytes from a file the
    /// profile chose, handed back through `SignedChallenge.signature` as though a
    /// key had been over them. Condition four is vacuous for the same reason as
    /// above, and this one does not even reach the card's signing key.
    ///
    /// ## WHAT THE OLD TREE DID INSTEAD
    ///
    /// It loaded. This test failed on that tree.
    @Test
    func aFileReadWritingTheSignatureIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index] = ["op": "readBinary",
                               "file": "holderCert",
                               "into": ContextKey.signedChallenge,
                               "wholeFile": true]
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path.hasPrefix("operations.\(StandardOperation.signChallenge).steps["))
        #expect(path.hasSuffix(".op"))
    }

    /// A `signChallenge` THAT PRODUCES NO SIGNATURE AT ALL is refused at load
    /// rather than at the card. Dropping `into` from the signing command leaves
    /// every one of the first four conditions true and `EIDReader.signChallenge`
    /// with nothing to return.
    @Test
    func aSignChallengeThatWritesNoSignatureIsRefusedAtLoad() throws {
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index].removeValue(forKey: "into")
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let path = try refusedPath(json)
        #expect(path == "operations.\(StandardOperation.signChallenge).steps")
    }

    /// AND THE RULE IS ABOUT THE DATAFLOW, NOT ABOUT THE SPELLING `hashedChallenge`.
    ///
    /// A profile that names its digest key something of its own — and sends that
    /// name — is ACCEPTED, because the property is "the signing command sends
    /// what this library hashed" and not "the signing command sends a key called
    /// `hashedChallenge`". A rule that refused this would be refusing a profile
    /// that satisfies the claim, which is how a floor becomes something people
    /// route around.
    @Test
    func aProfileThatNamesItsOwnDigestKeyIsStillAccepted() throws {
        let ourOwnName = "digestOfTheChallenge"
        let json = try hostile { root in
            var list = steps(root, StandardOperation.signChallenge)
            for index in list.indices {
                if list[index]["native"] as? String == NativeOperationName.hashChallenge {
                    list[index]["into"] = ourOwnName
                }
                if list[index]["op"] as? String == "pso" {
                    list[index]["data"] = "$\(ourOwnName)"
                }
            }
            setSteps(&root, StandardOperation.signChallenge, list)
        }
        let profile = try CardProfileLoader.load(data: json)
        let signing = try #require(profile.operations[StandardOperation.signChallenge])
        #expect(signing.steps.contains { $0.into == ourOwnName })
    }

    // MARK: - 5. The property, rather than the conditions that stand for it

    /// WHERE A VALUE IN THE OPERATION CONTEXT CAME FROM, MODELLED THE WAY
    /// `StepInterpreter` PRODUCES IT.
    ///
    /// This is deliberately NOT a copy of the loader's conditions. It is a model
    /// of the interpreter's DATAFLOW: walk the step list, and record for each
    /// context key what the run would have put there. The property the whole
    /// signing floor exists to establish can then be written in one line, in the
    /// words the file header uses, and asserted against profiles the loader
    /// accepted — rather than against a restatement of the checks that would
    /// agree with them by construction.
    indirect enum Provenance: Equatable {
        /// The challenge string the caller passed to `EIDReader.signChallenge`.
        case theCallersChallenge
        /// Something else the caller supplied — a PIN, a card access number.
        case aCallerSuppliedSecret(String)
        /// Bytes read out of a file the profile named.
        case bytesFromACardFile
        /// This library's own digest of the value beneath.
        case ourDigestOf(Provenance)
        /// What the card returned when it was sent the value beneath, by the
        /// command named.
        case whatTheCardReturnedFor(Provenance, sentBy: String)
        /// Produced by host code this library cannot see inside.
        case producedByHostCode(String)
        /// Nothing has written this key at this point in the list.
        case nothing
    }

    /// Walks a `signChallenge` step list and reports what each context key holds
    /// when it ends.
    ///
    /// The starting context is exactly what `EIDReader.signChallenge` puts there:
    /// the challenge, the PIN and, when one is given, the card access number.
    /// Nothing else is seeded, because nothing else is there.
    private func provenance(after list: [[String: Any]]) -> [String: Provenance] {
        var context: [String: Provenance] = [
            ContextKey.challenge: .theCallersChallenge,
            ContextKey.pin: .aCallerSuppliedSecret(ContextKey.pin),
            ContextKey.can: .aCallerSuppliedSecret(ContextKey.can)
        ]
        func sent(_ field: Any?) -> Provenance {
            guard let text = field as? String, text.hasPrefix("$") else { return .nothing }
            return context[String(text.dropFirst())] ?? .nothing
        }
        for step in list {
            let op = step["op"] as? String ?? ""
            let into = step["into"] as? String
            switch op {
            case "readBinary":
                if let into { context[into] = .bytesFromACardFile }
            case "pso", "generalAuthenticate":
                if let into { context[into] = .whatTheCardReturnedFor(sent(step["data"]), sentBy: op) }
            case "native":
                let native = step["native"] as? String ?? ""
                if native == NativeOperationName.hashChallenge {
                    let source = step["credential"] as? String ?? ContextKey.challenge
                    context[into ?? ContextKey.hashedChallenge] = .ourDigestOf(context[source] ?? .nothing)
                } else if let into {
                    context[into] = .producedByHostCode(native)
                }
            default:
                // `select`, `mse`, `verify` and `changeReferenceData` put nothing
                // in the context — `StepInterpreter` reads no `into` for them.
                break
            }
        }
        return context
    }

    /// **THE PROPERTY, IN ONE LINE, IN THE HEADER'S OWN WORDS:** the card signs
    /// the digest, of the challenge the caller supplied, and that is what comes
    /// back as the signature.
    private func theCardSignedOurDigestOfTheChallenge(_ list: [[String: Any]]) -> Bool {
        provenance(after: list)[ContextKey.signedChallenge]
            == .whatTheCardReturnedFor(.ourDigestOf(.theCallersChallenge), sentBy: "pso")
    }

    /// Every ordering of the six steps of `Fixtures.exampleCard`'s signing list.
    private func everyOrderingOfTheSigningSteps() throws -> [[[String: Any]]] {
        let list = steps(try HostileProfile.decoded(), StandardOperation.signChallenge)
        func permutations(_ remaining: [Int], _ chosen: [Int]) -> [[Int]] {
            guard !remaining.isEmpty else { return [chosen] }
            return remaining.flatMap { index in
                permutations(remaining.filter { $0 != index }, chosen + [index])
            }
        }
        return permutations(Array(list.indices), []).map { order in order.map { list[$0] } }
    }

    /// **THE SUITE HAD NOT ONE ORDERING ASSERTION IN IT, AND THIS IS THE ONE.**
    ///
    /// Every one of the seven hundred and twenty orderings of the fixture's own
    /// signing steps is loaded. Nothing is renamed, nothing is added, no value is
    /// changed — only the order — and the loader must accept an ordering EXACTLY
    /// WHEN the hash step stands before the command that sends its result.
    ///
    /// That is a biconditional and it is asserted as one, in both directions, so
    /// neither a rule that accepts too much nor a rule that refuses every profile
    /// can pass it. The four conditions this replaced accepted all seven hundred
    /// and twenty.
    @Test
    func anOrderingIsAcceptedExactlyWhenTheHashPrecedesTheSigningCommand() throws {
        let orderings = try everyOrderingOfTheSigningSteps()
        var accepted = 0
        for list in orderings {
            let hashIndex = list.firstIndex { $0["native"] as? String == NativeOperationName.hashChallenge }
            let signingIndex = list.firstIndex { $0["op"] as? String == "pso" }
            let hashComesFirst = (hashIndex ?? 0) < (signingIndex ?? 0)
            let json = try hostile { root in setSteps(&root, StandardOperation.signChallenge, list) }
            let loaded = (try? CardProfileLoader.load(data: json)) != nil
            #expect(loaded == hashComesFirst,
                    "ordering \(list.map { $0["op"] as? String ?? "?" }) loaded: \(loaded)")
            if loaded { accepted += 1 }
        }
        // Half of them, and the assertion is written as half rather than as a
        // number, so it stays true if a step is ever added to the fixture.
        #expect(accepted == orderings.count / 2)
    }

    /// **WHATEVER THE STEP LIST, A PROFILE THIS LOADER ACCEPTS RETURNS A VALUE
    /// THE CARD PRODUCED FROM THIS LIBRARY'S OWN DIGEST OF THE CALLER'S
    /// CHALLENGE.**
    ///
    /// The corpus is every ordering of the fixture's signing steps together with
    /// every hostile edit this file makes anywhere else, and the assertion is the
    /// implication that actually matters: ACCEPTED IMPLIES THE PROPERTY HOLDS.
    /// The converse is deliberately not asserted — the loader is stricter than
    /// the property in one place on purpose, refusing a list in which some other
    /// step writes the digest key even when a later `hashChallenge` overwrites
    /// it, and defence in depth is not a defect.
    ///
    /// THE COUNT OF ACCEPTED PROFILES IS ASSERTED TOO, and that is not decoration:
    /// a loader that refused everything would satisfy the implication perfectly.
    @Test
    func everyAcceptedProfileSignsThisLibrarysDigestOfTheCallersChallenge() throws {
        let orderings = try everyOrderingOfTheSigningSteps()
        var corpus = orderings
        let original = steps(try HostileProfile.decoded(), StandardOperation.signChallenge)

        func edited(_ change: (inout [[String: Any]]) -> Void) -> [[String: Any]] {
            var list = original
            change(&list)
            return list
        }
        // The three executed evasions, the attacks the earlier sections make, and
        // two shapes that MUST still be accepted — so the corpus can tell a floor
        // from a wall.
        corpus.append(edited { $0 = $0.filter { $0["native"] as? String != NativeOperationName.hashChallenge } })
        corpus.append(edited { list in
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index]["data"] = "$\(ContextKey.pin)"
            }
        })
        corpus.append(edited { list in
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index] = ["op": "generalAuthenticate",
                               "data": "$\(ContextKey.pin)",
                               "into": ContextKey.signedChallenge]
            }
        })
        corpus.append(edited { list in
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index] = ["op": "readBinary", "file": "holderCert",
                               "into": ContextKey.signedChallenge, "wholeFile": true]
            }
        })
        corpus.append(edited { list in
            for index in list.indices where list[index]["op"] as? String == "pso" {
                list[index].removeValue(forKey: "into")
            }
        })
        corpus.append(edited { list in
            list.insert(["op": "readBinary", "file": "holderCert",
                         "into": ContextKey.hashedChallenge, "wholeFile": true], at: 0)
        })
        corpus.append(edited { list in
            list.append(["op": "native", "native": "signItYourself", "into": ContextKey.signedChallenge])
        })
        corpus.append(edited { list in
            for index in list.indices {
                if list[index]["native"] as? String == NativeOperationName.hashChallenge {
                    list[index]["into"] = "digestOfTheChallenge"
                }
                if list[index]["op"] as? String == "pso" {
                    list[index]["data"] = "$digestOfTheChallenge"
                }
            }
        })

        var accepted = 0
        for list in corpus {
            let json = try hostile { root in setSteps(&root, StandardOperation.signChallenge, list) }
            guard (try? CardProfileLoader.load(data: json)) != nil else { continue }
            accepted += 1
            let returned = provenance(after: list)[ContextKey.signedChallenge]
            #expect(theCardSignedOurDigestOfTheChallenge(list),
                    "accepted a profile whose signature is \(String(describing: returned))")
        }
        // NOT VACUOUS, AND THE NUMBER IS DERIVED RATHER THAN TYPED: half the
        // orderings — the ones that hash before they sign — plus exactly one of
        // the eight edits, the profile that names its own digest key.
        #expect(accepted == orderings.count / 2 + 1)
    }
}
