//
//  InterpreterTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// End-to-end over a scripted transport: the profile drives the interpreter,
/// the interpreter drives the session, the session drives the decorator chain.
/// Nothing here touches CoreNFC, which is the entire reason the transport is a
/// protocol.
///
/// Four of these tests are the regression tests for the four defects the
/// extraction was required to fix.
@Suite
struct InterpreterTests {

    private func makeSession(script: [ScriptedCardTransport.Exchange],
                             json: String = Fixtures.exampleCard,
                             established: [String] = [])
    throws -> (CardSession, StepInterpreter, ScriptedCardTransport) {
        let profile = try Fixtures.profile(json)
        let transport = ScriptedCardTransport(script: script)
        let session = CardSession(profile: profile,
                                  chain: CardTransportChain(raw: transport, recording: false, logging: false))
        let interpreter = StepInterpreter(session: session)
        // Real PACE needs a real card; the ceremony has its own coverage. Here
        // the natives are stubbed so the DECLARATIVE layer can be tested.
        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ in }
        interpreter.register(NativeOperationName.pace) { session, step, _ in
            if let credential = step.credential {
                session.markCredentialEstablished(credential)
            }
        }
        interpreter.register(NativeOperationName.hashChallenge) { _, _, context in
            context[ContextKey.hashedChallenge] = .bytes([0xDE, 0xAD, 0xBE, 0xEF])
        }
        established.forEach(session.markCredentialEstablished)
        return (session, interpreter, transport)
    }

    /// establishSession selects the root directory, then the parameter file
    /// beneath it, then reads the file: a four-byte header that declares two
    /// more bytes, then those two bytes.
    private var establishSessionScript: [ScriptedCardTransport.Exchange] {
        [
            .init(response: success([])),                         // select rootDirectory
            .init(response: success([])),                         // select parameterFile
            .init(response: success([0x31, 0x02, 0x01, 0x02])),   // read header
            .init(response: success([0x01, 0x02]))                // read remainder
        ]
    }

    private func signChallengeScript(signature: [UInt8]) -> [ScriptedCardTransport.Exchange] {
        [
            .init(response: success([])),                        // select holderCert
            .init(response: success([0x11, 0x22, 0x00, 0x00])),  // read holderCert
            .init(response: success([])),                        // select issuerCertOne
            .init(response: success([0x33, 0x00])),              // read issuerCertOne
            .init(response: success([])),                        // select issuerCertTwo
            .init(response: success([0x44, 0x00])),              // read issuerCertTwo
            .init(response: success([])),                        // select signingApp
            .init(response: success([])),                        // mse
            .init(response: success(signature))                  // pso
        ]
    }

    // MARK: - Defect 1: the signing key type was hard-coded

    @Test
    func signingKeyReferenceFollowsTheCallerSuppliedKeyType() async throws {
        // The source hard-coded RSA at both call sites, behind an enum whose
        // raw value WAS the card's key reference byte. A card with EC keys
        // would have failed with no diagnosis. Here the key type is a
        // parameter and the reference comes from the profile.
        let cases: [(CardKeyType, UInt8, Int)] = [
            (.rsa, 0xE1, 512),
            (.ec, 0xE2, 256)
        ]
        for (keyType, expectedReference, expectedLe) in cases {
            let (_, interpreter, transport) = try makeSession(
                script: establishSessionScript + signChallengeScript(signature: [0xAA])
            )
            var context = OperationContext(keyType: keyType, values: [
                ContextKey.challenge: .text("challenge"),
                ContextKey.userPinKey: .text("123456")
            ])
            try await interpreter.run(operationNamed: "establishSession", context: &context)
            try await interpreter.run(operationNamed: "signChallenge", context: &context)

            // MSE carries the key reference inside a 0x84 control reference
            // template data object.
            let mse = try #require(transport.sent.first { $0.ins == 0x22 })
            #expect(mse.data == [0x84, 0x01, expectedReference], "key type \(keyType)")

            // PSO asks for the signature length the profile gives that slot.
            let pso = try #require(transport.sent.first { $0.ins == 0x2A })
            #expect(pso.le == expectedLe, "key type \(keyType)")
            #expect(pso.data == [0xDE, 0xAD, 0xBE, 0xEF])
        }
    }

    // MARK: - Defect 2: the replacement PIN was hard-coded

    @Test
    func unblockUsesTheCallerSuppliedReplacementPIN() async throws {
        // The source wrote a fixed literal into the card here, so every
        // unblocked card in the field ended up with the same PIN.
        let (_, interpreter, transport) = try makeSession(script: [.init(response: success([]))],
                                                          established: ["resetCode"])
        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.newPin: .text("246813")
        ])
        try await interpreter.run(operationNamed: "unblockCard", context: &context)

        let change = try #require(transport.sent.first { $0.ins == 0x24 })
        #expect(change.data == Array("246813".utf8))
        #expect(change.data != Array("000000".utf8))
    }

    // MARK: - Defect 3: string comparison as control flow

    @Test
    func statusWordsBecomeTypedErrorsNotStrings() async throws {
        let (_, interpreter, _) = try makeSession(
            script: [.init(response: ResponseAPDU(data: [], sw1: 0x63, sw2: 0xC2))],
            established: ["resetCode"]
        )
        var context = OperationContext(keyType: .rsa, values: [ContextKey.newPin: .text("111111")])
        do {
            try await interpreter.run(operationNamed: "unblockCard", context: &context)
            Issue.record("expected a typed error")
        } catch let error as CardError {
            // Switchable, with the retry counter intact. Nothing anywhere needs
            // to look at the message text.
            #expect(error == .wrongPin(attemptsLeft: 2))
        }
    }

    @Test
    func profileDefinedStatusWordSurfacesByName() async throws {
        let (_, interpreter, _) = try makeSession(
            script: [.init(response: ResponseAPDU(data: [], sw1: 0x6F, sw2: 0x01))],
            established: ["resetCode"]
        )
        var context = OperationContext(keyType: .rsa, values: [ContextKey.newPin: .text("111111")])
        do {
            try await interpreter.run(operationNamed: "unblockCard", context: &context)
            Issue.record("expected a typed error")
        } catch let error as CardError {
            #expect(error == .profileDefined(name: "EXAMPLE_CARD_ASLEEP",
                                                  statusWord: StatusWord(0x6F01)))
        }
    }

    // MARK: - Preconditions and resolution

    @Test
    func anOperationRefusesToRunWithoutItsCredential() async throws {
        let (_, interpreter, transport) = try makeSession(script: signChallengeScript(signature: [0xAA]))
        var context = OperationContext(keyType: .rsa, values: [ContextKey.challenge: .text("c")])
        do {
            // signChallenge requires pace:userPin, which has not been established.
            try await interpreter.run(operationNamed: "signChallenge", context: &context)
            Issue.record("expected the requirement to be enforced")
        } catch let error as ProfileError {
            if case .requiredCapabilityMissing = error {
                // expected
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
        #expect(transport.sent.isEmpty, "nothing may reach the card before its precondition holds")
    }

    @Test
    func fileGroupIsReadInProfileOrder() async throws {
        let (_, interpreter, _) = try makeSession(
            script: establishSessionScript + signChallengeScript(signature: [0xAA])
        )
        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.challenge: .text("c"),
            ContextKey.userPinKey: .text("123456")
        ])
        try await interpreter.run(operationNamed: "establishSession", context: &context)
        try await interpreter.run(operationNamed: "signChallenge", context: &context)
        #expect(context[ContextKey.certificate]?.bytesValue == [0x11, 0x22])
        #expect(context[ContextKey.certificateChain]?.groupsValue == [[0x33], [0x44]])
    }

    @Test
    func unresolvedVariableIsReportedByName() async throws {
        let (_, interpreter, _) = try makeSession(script: [.init(response: success([]))],
                                                  established: ["resetCode"])
        var context = OperationContext(keyType: .rsa)
        // newPin was never supplied.
        do {
            try await interpreter.run(operationNamed: "unblockCard", context: &context)
            Issue.record("expected an unresolved variable")
        } catch let error as ProfileError {
            #expect(error == .unresolvedVariable("newPin"))
        }
    }

    @Test
    func unregisteredNativeOperationIsReported() async throws {
        let profile = try Fixtures.profile(Fixtures.nativeOnly)
        let transport = ScriptedCardTransport(script: [])
        let session = CardSession(profile: profile,
                                  chain: CardTransportChain(raw: transport, recording: false, logging: false))
        // Nothing registered at all.
        let interpreter = StepInterpreter(session: session)
        var context = OperationContext(keyType: .rsa)
        do {
            try await interpreter.run(operationNamed: "establishSession", context: &context)
            Issue.record("expected the missing native operation to be reported")
        } catch let error as ProfileError {
            #expect(error == .unregisteredNativeOperation("parseCardAccess"))
        }
    }

    /// Subject moved from `CardProfileLoader.template()` to
    /// `Fixtures.emptyTemplate` when the shipped template stopped being empty.
    /// It is the same nine empty sections; no assertion here changed.
    @Test
    func eIDReaderRejectsAnEmptyProfileBeforeTouchingTheCard() async throws {
        let transport = ScriptedCardTransport(script: [])
        let reader = EIDReader(profile: try Fixtures.profile(Fixtures.emptyTemplate),
                               connection: DirectCardConnection(transport: transport))
        do {
            _ = try await reader.signChallenge(challenge: "c", pin: "123456", keyType: .rsa)
            Issue.record("expected the empty profile to be refused")
        } catch let error as ProfileError {
            if case .undefinedOperation = error {
                // expected
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
        #expect(transport.sent.isEmpty)
    }
}

private extension ContextKey {
    /// The example profile names its PIN credential `userPin`; PACE reads the
    /// password from the context under the credential's own name.
    static let userPinKey = "userPin"
}
