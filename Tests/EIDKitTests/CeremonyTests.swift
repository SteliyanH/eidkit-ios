//
//  CeremonyTests.swift
//  EIDKitTests
//
//  PORTED FROM THE ANDROID TWIN, 2026-09-07, file
//  eidkit-core/src/test/kotlin/io/github/steliyanh/eidkit/CeremonyTest.kt. The twin found
//  the gap in its own reference and wrote the test first; this is the mirror
//  running back the other way.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

/// **THE FULL CEREMONY, END TO END, OVER A TRANSPORT.**
///
/// `EIDReader.signChallenge` in, a signature out, and every layer of the library
/// in between: the connection, the operations layer, the step interpreter, the
/// three native operations, the PACE ceremony, the card session's commands, the
/// APDU codec and the decorator chain with secure messaging inside it. Nothing
/// is stubbed and nothing is scripted — `SimulatedCard` answers `transceive` and
/// runs the chip's half of PACE for real, so the two sides agree because the
/// protocol worked.
///
/// **THIS HAD NEVER RUN ON THIS PLATFORM.** `SpecPACECeremonyReplayTests` drives
/// `doPACE` against `ScriptedPACEChip`, a `PACEChannel` double one layer above
/// the wire. That pins the ARITHMETIC and the ORDER against the published worked
/// example, which is the right anchor for them, and it reaches nothing below
/// `PACEChannel`: no APDU is encoded, no file is selected and nothing is ever
/// protected. This reaches everything below it, and the two together are the
/// whole path. Neither replaces the other.
///
/// ## WHAT IS ANCHORED WHERE, SAID PLAINLY
///
/// **The cryptography is anchored by the specification corpus and by the replay
/// suite, not here.** This chip draws random ephemeral keys, exactly as the
/// terminal does, so NO VALUE IN THE CEREMONY IS A PUBLISHED ONE — the one fixed
/// input is the corpus's nonce, and every quantity derived from it is fresh on
/// every run. **What this suite is evidence about is the WIRING**: that the
/// profile's step list drives the right commands in the right order, that the
/// credential gate holds, that secure messaging comes on and stays on, and that
/// the results land in the context under the names the contract gives them.
///
/// What makes it evidence rather than a rehearsal is that the peer REFUSES: the
/// chip checks the terminal's authentication token before it will agree a
/// channel, and `ChipSecureMessaging` checks every command's checksum before it
/// will answer one.
@Suite("The whole ceremony, over a transport")
struct CeremonyTests {

    // MARK: - The card this ceremony runs against

    /// Invented, six characters, and shaped like no card's credential.
    private let cardAccessNumber = "opener"
    private let personalIdentificationNumber = "unlock"
    private let challenge = "a challenge to be signed"

    private let holderCertificate = syntheticFile(size: 220)
    private let issuerCertificateOne = syntheticFile(size: 180)
    private let issuerCertificateTwo = syntheticFile(size: 140)

    private func profile() throws -> CardProfile {
        try Fixtures.profile(Fixtures.ceremonyCard)
    }

    /// The signature the card answers a PERFORM SECURITY OPERATION with.
    private static func signatureOf(_ length: Int) -> [UInt8] {
        (0..<length).map { UInt8($0 % 241 + 7) }
    }

    /// EF.CardAccess, synthesised: the worked example's protocol object
    /// identifier and its curve, and nothing else. `syntheticCardAccess` is the
    /// suite's shared builder and identifies no card.
    private func cardAccess() throws -> CardAccess {
        try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
    }

    private func card(_ profile: CardProfile) throws -> SimulatedCard {
        let access = try cardAccess()
        let nonce = try SpecCorpus.load().vector(named: "pace-mapping-brainpoolP256r1").inputBytes("nonceHex")
        let chip = try PACEChip(
            cardAccess: access,
            nonce: nonce,
            passwords: [
                try profile.credential(named: ContextKey.can).keyReference: Array(cardAccessNumber.utf8),
                try profile.credential(named: ContextKey.pin).keyReference:
                    Array(personalIdentificationNumber.utf8)
            ])
        // KEYED BY THE PROFILE'S OWN IDENTIFIERS, read at run time. Nothing in
        // this file names a file identifier, so the card and the profile cannot
        // drift apart and neither carries card knowledge.
        return SimulatedCard(
            files: [
                SimulatedCard.hexOf(try profile.file(named: "parameterFile").identifier):
                    try encodedCardAccess(),
                SimulatedCard.hexOf(try profile.file(named: "holderCert").identifier): holderCertificate,
                SimulatedCard.hexOf(try profile.file(named: "issuerCertOne").identifier): issuerCertificateOne,
                SimulatedCard.hexOf(try profile.file(named: "issuerCertTwo").identifier): issuerCertificateTwo
            ],
            chip: chip,
            signature: Self.signatureOf)
    }

    /// The octets of EF.CardAccess, as the card serves them.
    ///
    /// spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET and SEQUENCE tags that
    /// hold a security info container. They belong to the encoding and to no
    /// card. Built by the same helper the ceremony replay suite uses, then
    /// re-encoded here so the card can hand the terminal the same octets it
    /// parsed.
    private func encodedCardAccess() throws -> [UInt8] {
        let oid = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        // spec-cite BSI TR-03110 part 3 A.1.1 — a PACEInfo is the protocol
        // identifier, the version of the security info, and the standardised
        // domain parameter identifier. The version is a protocol number.
        let body = oid + [0x02, 0x01, 0x02] + [0x02, 0x01, UInt8(PACEInfo.paramIDECPBrainpoolP256R1)]
        let sequence = try [0x30] + toAsn1Length(body.count) + body
        return try [0x31] + toAsn1Length(sequence.count) + sequence
    }

    // MARK: - The ceremony

    /// **`establishSession` THEN `signChallenge`, WITH THE CARD ACCESS NUMBER
    /// CHAINED INTO THE PIN.**
    ///
    /// Two PACE runs, the second travelling inside the first one's secure
    /// channel, then the steps of the signing operation — all of them protected.
    /// Before this library existed, that chaining lived in
    /// three Android view models and inside `EIDReader.startReading` on iOS. It
    /// is declared once, in one profile, and this is it running.
    @Test
    func theWholeCeremonyRunsOverATransport() async throws {
        let profile = try profile()
        let card = try card(profile)
        let connection = DirectCardConnection(transport: card)
        let reader = EIDReader(profile: profile, connection: connection)

        let signed = try await reader.signChallenge(challenge: challenge,
                                                    pin: personalIdentificationNumber,
                                                    can: cardAccessNumber,
                                                    keyType: .rsa)

        // ── The results, under the names the contract gives them ──────────
        let slot = try #require(try profile.key(named: "signing").slot(for: .rsa))
        let signatureLength = try #require(slot.signatureLength, "the fixture's slot is fixed, not auto")
        #expect(signed.signature == Self.signatureOf(signatureLength),
                "the signature the card produced")
        #expect(signed.certificate == holderCertificate, "the holder's certificate")
        #expect(signed.certificateChain.count == 2,
                "the chain is a SEQUENCE, not a concatenation")
        #expect(signed.certificateChain.first == issuerCertificateOne)
        #expect(signed.certificateChain.last == issuerCertificateTwo)

        // ── PACE ran TWICE, in the profile's order ────────────────────────
        #expect(card.completedPACERuns == 2, "two PACE ceremonies completed")
        let inTheProfilesOrder = [try profile.credential(named: ContextKey.can).keyReference,
                                  try profile.credential(named: ContextKey.pin).keyReference]
        #expect(card.announcedCredentials == inTheProfilesOrder,
                "the card access number first, then the PIN — the profile's order")

        // ── The status the host was given ─────────────────────────────────
        #expect(connection.statuses == [
            .establishingSecureChannel,
            .running(operation: StandardOperation.signChallenge)
        ], "establishing, then the operation NAMED — never categorised")

        // ── SECURE MESSAGING CAME ON AND STAYED ON ────────────────────────
        //
        // The chip refuses a command whose checksum does not verify, so every
        // exchange marked protected is one it authenticated. What is asserted
        // here is the BOUNDARY: nothing before the first ceremony completed was
        // protected, and NOTHING AFTER IT WAS NOT.
        let exchanges = card.exchanges
        let firstProtected = try #require(exchanges.firstIndex { $0.wasProtected },
                                          "no exchange was ever protected")
        let everythingAfterIsProtected = exchanges[firstProtected...].allSatisfy { $0.wasProtected }
        let nothingBeforeIs = exchanges[..<firstProtected].allSatisfy { !$0.wasProtected }
        #expect(everythingAfterIsProtected, "an exchange after the channel came up was unprotected")
        #expect(nothingBeforeIs, "an exchange before the channel came up was protected")

        // ── THE SIGNED VALUE IS THE DIGEST THE CALLER CHOSE ───────────────
        //
        // The rule had two homes across the two platforms. The
        // PERFORM SECURITY OPERATION's data field is recomputed here
        // independently rather than read back out of the library, so a native
        // operation that hashed with the wrong digest — or hashed the wrong
        // thing — fails this.
        //
        // IT USED TO BE RECOMPUTED WITH THE KEY-DERIVATION RULE, WHICH IS THE
        // DEFECT THIS TEST NOW GUARDS. ICAO 9303-11 §9.7.1 selects SHA-1 for
        // this card's cipher, and the value below is what the negotiated cipher
        // WOULD have implied — asserted to be different, so the two can never
        // silently converge again.
        let generator = SecureMessagingSessionKeyGenerator()
        let expectedHash = try generator.getHash(algo: SigningDigest.default.specName,
                                                 dataElements: [Data(challenge.utf8)])
        let pso = try #require(exchanges.last, "the ceremony sent nothing")
        #expect(pso.plain.data == expectedHash, "the hashed challenge reached the card")
        #expect(pso.plain.le == signatureLength,
                "and it asked for a signature of the profile's length")

        let info = try #require(try cardAccess().paceInfo)
        let keyDerivationDigest = try generator.inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation(
            cipherAlg: try info.getCipherAlgorithm(),
            keyLength: try info.getKeyLength())
        let cardsChoice = try generator.getHash(algo: keyDerivationDigest,
                                                dataElements: [Data(challenge.utf8)])
        #expect(pso.plain.data != cardsChoice,
                "the signing digest must not be the one the card's PACE cipher implies")
    }

    /// THE CALLER CHOOSES THE SIGNING DIGEST, AND THE CARD SEES THE CHOICE.
    ///
    /// The counterpart of the assertion above: `digest:` is not decoration on
    /// the signature, it decides the octets PERFORM SECURITY OPERATION carries.
    /// SHA-384 and SHA-512 produce different lengths as well as different
    /// values, so a parameter that were quietly ignored could not pass this.
    @Test
    func theCallerChoosesWhatTheCardSigns() async throws {
        let profile = try profile()
        let generator = SecureMessagingSessionKeyGenerator()
        for digest in SigningDigest.allCases {
            let card = try card(profile)
            let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))
            _ = try await reader.signChallenge(challenge: challenge,
                                               pin: personalIdentificationNumber,
                                               can: nil,
                                               keyType: .rsa,
                                               digest: digest)
            let expected = try generator.getHash(algo: digest.specName,
                                                 dataElements: [Data(challenge.utf8)])
            let pso = try #require(card.exchanges.last)
            #expect(pso.plain.data == expected, "\(digest) did not reach the card")
        }
    }

    /// AND SHA-1 CANNOT BE ASKED FOR AT ALL.
    ///
    /// The floor is the TYPE and not a runtime rejection, so this is what there
    /// is to assert: no case of `SigningDigest` names it, and every case that
    /// exists resolves to a real digest.
    @Test
    func theSigningDigestHasNoSHA1Case() throws {
        #expect(SigningDigest.allCases.map(\.rawValue) == ["sha256", "sha384", "sha512"])
        #expect(SigningDigest.default == .sha256)
        for digest in SigningDigest.allCases {
            #expect(HashAlgorithm(specName: digest.specName) == digest.hashAlgorithm)
            #expect(digest.hashAlgorithm != .sha1)
        }
    }

    /// WITHOUT A CARD ACCESS NUMBER THE OPTIONAL STEP IS SKIPPED, AND THE REST
    /// STILL RUNS.
    ///
    /// A credential the caller did not supply is not an error — a profile may
    /// offer an optional step. What makes skipping SAFE is that the credential
    /// is not marked established, so anything requiring it is still refused.
    @Test
    func anUnsuppliedCredentialSkipsItsStepAndTheRestStillRuns() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        let signed = try await reader.signChallenge(challenge: challenge,
                                                    pin: personalIdentificationNumber,
                                                    can: nil,
                                                    keyType: .rsa)

        #expect(card.completedPACERuns == 1, "one PACE ceremony, not two")
        let pinReference = try profile.credential(named: ContextKey.pin).keyReference
        #expect(card.announcedCredentials == [pinReference], "and it was the PIN's")
        #expect(signed.certificate == holderCertificate)
    }

    /// **THE CREDENTIAL GATE, END TO END.**
    ///
    /// `establishSession` runs and skips BOTH PACE steps, because the caller
    /// supplied neither password. The signing operation requires the PIN, so it
    /// is refused — and the card sees the session's own traffic and NOT ONE
    /// command of the operation's. That is the difference between "gated" and
    /// "fails eventually".
    @Test
    func anOperationWhoseCredentialWasNeverEstablishedSendsNoneOfItsCommands() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))

        var context = OperationContext(keyType: .rsa)
        do {
            try await reader.run(operationNamed: StandardOperation.signChallenge, context: &context)
            Issue.record("the signing operation ran without its credential")
        } catch is ProfileError {
            // expected — the reason itself is asserted by the next test
        }

        #expect(card.completedPACERuns == 0, "no ceremony completed")
        let nothingWasProtected = card.exchanges.allSatisfy { !$0.wasProtected }
        #expect(nothingWasProtected, "no command was ever protected")
        // establishSession's own read happened; the signing operation's did not.
        // The signing operation's first act is a SELECT of the holder's file,
        // and that identifier never reached the card.
        let selected = card.exchanges.compactMap(\.plain.data).map(SimulatedCard.hexOf)
        let holderIdentifier = SimulatedCard.hexOf(try profile.file(named: "holderCert").identifier)
        #expect(!selected.contains(holderIdentifier), "a command of the guarded operation was sent")
    }

    /// The gate's REASON, not merely its refusal: a caller has to be able to
    /// tell "this profile cannot do that" from "you did not unlock it".
    @Test
    func theCredentialGateNamesTheOperationItRefused() async throws {
        let profile = try profile()
        let reader = EIDReader(profile: profile,
                               connection: DirectCardConnection(transport: try card(profile)))
        var context = OperationContext(keyType: .rsa)
        do {
            try await reader.run(operationNamed: StandardOperation.signChallenge, context: &context)
            Issue.record("the signing operation ran without its credential")
        } catch let error as ProfileError {
            guard case .requiredCapabilityMissing(let message) = error else {
                Issue.record("unexpected error \(error)")
                return
            }
            #expect(message.contains(StandardOperation.signChallenge))
            #expect(message.contains(ContextKey.pin))
        }
    }

    /// A CREDENTIAL OF THE WRONG LENGTH IS REFUSED BEFORE IT REACHES THE CARD.
    ///
    /// The profile declares how long each credential is. A password that does
    /// not match is a caller mistake, and spending a card's retry counter on it
    /// would be the library's.
    @Test
    func aCredentialOfTheWrongLengthIsRefusedBeforeThePACEStep() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))
        do {
            _ = try await reader.signChallenge(challenge: challenge,
                                               pin: String(personalIdentificationNumber.dropLast()),
                                               can: nil,
                                               keyType: .rsa)
            Issue.record("a short PIN was accepted")
        } catch let error as ProfileError {
            guard case .invalidValue(let path, _) = error else {
                Issue.record("unexpected error \(error)")
                return
            }
            #expect(path.contains(ContextKey.pin))
        }
        #expect(card.completedPACERuns == 0, "no ceremony was begun")
        #expect(card.announcedCredentials.isEmpty, "and nothing authenticated the card")
    }

    /// `readCertificateChain` IS THE SAME CEREMONY WITH A DIFFERENT SECOND HALF,
    /// and it comes back with the chain split as the profile wrote it.
    @Test
    func readCertificateChainRunsTheSameCeremony() async throws {
        let profile = try profile()
        let card = try card(profile)
        let connection = DirectCardConnection(transport: card)
        let chain = try await EIDReader(profile: profile, connection: connection)
            .readCertificateChain(pin: personalIdentificationNumber, can: cardAccessNumber)

        #expect(chain.certificate == holderCertificate)
        #expect(chain.chain.map(\.count) == [issuerCertificateOne.count, issuerCertificateTwo.count])
        #expect(chain.chain.first == issuerCertificateOne)
        #expect(chain.chain.last == issuerCertificateTwo)
        #expect(connection.statuses == [
            .establishingSecureChannel,
            .running(operation: StandardOperation.readCertificateChain)
        ])
        #expect(card.completedPACERuns == 2)
    }

    /// A HOST ASKING FOR AN OPERATION THE PROFILE DOES NOT DEFINE IS TOLD SO
    /// BEFORE A CARD IS TOUCHED.
    ///
    /// `EIDReader` looks up `establishSession` AND the named operation before it
    /// takes the connection, so a misconfigured profile fails at the call rather
    /// than with a card held against the phone.
    @Test
    func anUndefinedOperationFailsBeforeTheConnectionIsTaken() async throws {
        let profile = try profile()
        let card = try card(profile)
        let reader = EIDReader(profile: profile, connection: DirectCardConnection(transport: card))
        var context = OperationContext(keyType: .rsa)
        do {
            try await reader.run(operationNamed: "noSuchOperation", context: &context)
            Issue.record("an undefined operation was run")
        } catch let error as ProfileError {
            #expect(error == .undefinedOperation("noSuchOperation"))
        }
        #expect(card.exchanges.isEmpty, "the card was never reached")
    }

    /// A PROFILE WITH NO `establishSession` IS REFUSED THE SAME WAY, and this is
    /// the case an empty profile falls into.
    ///
    /// It used to name `CardProfileLoader.template()`, because the shipped
    /// template WAS this profile. The template is now a complete worked example,
    /// so the subject moved to `Fixtures.emptyTemplate`, which is the same nine
    /// empty sections the shipped file used to hold. NOTHING ASSERTED HERE
    /// CHANGED — same expected error, same "the card was never reached".
    @Test
    func aProfileWithoutEstablishSessionIsRefusedBeforeTheConnectionIsTaken() async throws {
        let card = try card(try profile())
        let reader = EIDReader(profile: try Fixtures.profile(Fixtures.emptyTemplate),
                               connection: DirectCardConnection(transport: card))
        var context = OperationContext(keyType: .rsa)
        do {
            try await reader.run(operationNamed: StandardOperation.signChallenge, context: &context)
            Issue.record("an empty profile reached a card")
        } catch let error as ProfileError {
            #expect(error == .undefinedOperation(StandardOperation.establishSession))
        }
        #expect(card.exchanges.isEmpty, "the card was never reached")
    }

    /// A PACE STEP BEFORE `parseCardAccess` IS A TYPED FAILURE, NOT A CRASH.
    ///
    /// The profile decides the order of its own steps and may get it wrong. What
    /// the library owes is a named cause.
    @Test
    func aPACEStepWithNoParsedCardAccessIsATypedFailure() async throws {
        let reordered = try Fixtures.profile(
            Fixtures.mutating(Fixtures.ceremonyCard,
                              replace: #"{ "op": "native", "native": "parseCardAccess" },"#,
                              with: ""))
        let reader = EIDReader(profile: reordered,
                               connection: DirectCardConnection(transport: try card(try profile())))
        var context = OperationContext(keyType: .rsa,
                                       values: [ContextKey.pin: .text(personalIdentificationNumber)])
        do {
            try await reader.run(operationNamed: StandardOperation.establishSession, context: &context)
            Issue.record("PACE ran with no parsed EF.CardAccess")
        } catch let error as CardError {
            #expect(error == .paceNotSupported)
        }
    }

    /// TURNING RECORDING ON CHANGES NOTHING ABOUT THE CEREMONY.
    ///
    /// The recorder is a decorator like any other and one that altered the
    /// exchange would be worse than none. That the transcript holds the LOGICAL
    /// command rather than the wire one — the property that makes it worth
    /// reading, and on a real card exactly why one must never be committed here
    /// — is asserted at the chain level in `TransportWrapperTests`, where the
    /// assembled order is what is under test.
    ///
    /// DRIVEN THROUGH `CardSession` AND NOT `EIDReader`, BECAUSE THE READER NO
    /// LONGER OFFERS THE SWITCH. `recordTranscripts:` exposed no transcript and
    /// captured the credentials on the way past, so it was removed; a host that
    /// wants a transcript assembles the chain, exactly as this test now does.
    @Test
    func recordingChangesNothingAboutTheCeremony() async throws {
        let profile = try profile()

        func run(recording: Bool) async throws -> SimulatedCard {
            let card = try card(profile)
            let session = CardSession(profile: profile,
                                      chain: CardTransportChain(raw: card,
                                                                recording: recording,
                                                                logging: false))
            let interpreter = StepInterpreter(session: session)
            StandardNativeOperations.register(on: interpreter)
            var context = OperationContext(keyType: .rsa, values: [
                ContextKey.pin: .text(personalIdentificationNumber),
                ContextKey.challenge: .text(challenge)
            ])
            try await interpreter.run(operationNamed: StandardOperation.establishSession,
                                      context: &context)
            try await interpreter.run(operationNamed: StandardOperation.signChallenge,
                                      context: &context)
            return card
        }

        let recorded = try await run(recording: true)
        let plain = try await run(recording: false)

        #expect(recorded.completedPACERuns == 1)
        #expect(recorded.exchanges.map { [$0.plain.ins, $0.wasProtected ? 1 : 0] }
                == plain.exchanges.map { [$0.plain.ins, $0.wasProtected ? 1 : 0] },
                "the same commands reached the card either way")
    }
}

/// A file of computed octets, distinguished by its LENGTH and ending on a
/// non-zero one so a whole-file read has nothing of its own to trim.
///
/// Computed rather than written, and seeded from the size, so no octet of it
/// appears in this file and no two files share a prefix. Free rather than a
/// member because a stored property of the suite cannot call one of its own
/// methods while the suite is still being initialised.
private func syntheticFile(size: Int) -> [UInt8] {
    (0..<size).map { UInt8(($0 + size) % 251 + 1) }
}
