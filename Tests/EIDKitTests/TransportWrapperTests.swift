//
//  TransportWrapperTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
@testable import EIDKit

/// The decorator chain is where the ISO 7816-4 plumbing moved to. These are the
/// first executable tests that plumbing has ever had on this codebase.
@Suite
struct TransportWrapperTests {

    @Test
    func getResponseWrapperConcatenatesUntilTheCardStops() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [0x01, 0x02], sw1: 0x61, sw2: 0x03)),
            .init(response: ResponseAPDU(data: [0x03, 0x04, 0x05], sw1: 0x61, sw2: 0x02)),
            .init(response: ResponseAPDU(data: [0x06, 0x07], sw1: 0x90, sw2: 0x00))
        ])
        let wrapper = GetResponseWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00)
        )
        #expect(response.data == [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        #expect(response.statusWord.isSuccess)

        // The follow-ups must be GET RESPONSE asking for exactly what the card
        // said was left.
        #expect(raw.sent.count == 3)
        #expect(raw.sent[1].ins == 0xC0)
        #expect(raw.sent[1].le == 3)
        #expect(raw.sent[2].le == 2)
    }

    @Test
    func wrongLengthRetryResendsWithTheLengthTheCardReturned() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x40)),
            .init(response: success([0xAB]))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 0xFF)
        )
        #expect(response.data == [0xAB])
        #expect(raw.sent.count == 2)
        #expect(raw.sent[1].le == 0x40)
        // Neither source implementation did this; both threw. Architecture §2.4 item 5.
    }

    @Test
    func wrongLengthRetryLeavesPreEncodedCommandsAlone() async throws {
        // A secure-messaging output must never be rebuilt from parsed fields.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x40))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            try CommandAPDU(rawEncoding: [0x0C, 0xB0, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0x00])
        )
        #expect(response.statusWord == StatusWord(0x6C40))
        #expect(raw.sent.count == 1)
    }

    @Test
    func extendedLengthAdapterRejectsAnOverlongCommand() async {
        let raw = ScriptedCardTransport(
            script: [.init(response: success([]))],
            capabilities: .init(maxCommandLength: 8, maxResponseLength: 256, supportsExtendedLength: false)
        )
        let wrapper = ExtendedLengthAdapter(base: raw)
        do {
            _ = try await wrapper.transceive(
                CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x00,
                            data: [UInt8](repeating: 0x00, count: 32))
            )
            Issue.record("expected the adapter to refuse a command the link cannot carry")
        } catch {
            #expect(error as? TransportError == .commandTooLong(length: 32, maximum: 8))
        }
    }

    @Test
    func extendedLengthAdapterClampsLeOnAShortOnlyLink() async throws {
        let raw = ScriptedCardTransport(
            script: [.init(response: success([0x01]))],
            capabilities: .init(maxCommandLength: 255, maxResponseLength: 256, supportsExtendedLength: false)
        )
        let wrapper = ExtendedLengthAdapter(base: raw)
        _ = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 65536)
        )
        #expect(raw.sent.first?.le == 256)
    }

    @Test
    func secureMessagingWrapperIsInertUntilInstalled() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x01])),
            .init(response: success([0x02]))
        ])
        let wrapper = SecureMessagingWrapper(base: raw)
        #expect(!wrapper.isEstablished)
        _ = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C))
        // Passed straight through, unwrapped: the class byte is untouched.
        #expect(raw.sent[0].cla == 0x00)

        wrapper.install(algorithm: .aes,
                        ksenc: [UInt8](repeating: 0x11, count: 16),
                        ksmac: [UInt8](repeating: 0x22, count: 16),
                        ssc: [UInt8](repeating: 0x00, count: 8))
        #expect(wrapper.isEstablished)
    }

    /// ONE SET OF KEYS, TWO WRAPPERS, TWO COUNTERS — AND THE RACE IS NOW
    /// UNWRITABLE.
    ///
    /// ## THE DEFECT THIS CLOSES, WHICH LIVED INSIDE THE FIX FOR THE LAST ONE
    ///
    /// The exclusion below is per WRAPPER. The mutable state it protects — the
    /// send sequence counter — lived in a `SecureMessaging` the wrapper did not
    /// own, and `install` was public and took an externally supplied reference. So
    /// ONE `SecureMessaging` could be installed into TWO wrappers; each consulted
    /// its own `isExchanging`, each was satisfied, and both then called `protect`
    /// on the same object. That is an unsynchronised read-modify-write of `ssc`:
    /// the data race `@unchecked Sendable` promises does not happen, sitting
    /// inside the change that was made to make that promise true.
    ///
    /// ## WHAT IS ASSERTED, AND WHY IT IS THIS
    ///
    /// The state is now UNSHAREABLE: `install` takes key material and the wrapper
    /// constructs the object it owns, keeping the only reference. So two wrappers
    /// given identical keys hold two independent counters, and the two protected
    /// commands are BYTE-IDENTICAL — each wrapper's first exchange is its own
    /// first exchange.
    ///
    /// Under the shared instance they differed: the first exchange advanced the
    /// counter to one and the second to two, so the second command carried a
    /// different initialisation vector and a different checksum. Identical output
    /// is therefore exactly the observable shape of "these do not share state",
    /// and the old code could not produce it.
    ///
    /// THE ORIGINAL RACE CANNOT BE WRITTEN AGAINST THIS TREE AT ALL. There is no
    /// overload of `install` that accepts a `SecureMessaging`, and nothing hands
    /// one out, so the two-wrapper sharing this test replaces does not compile.
    @Test
    func twoWrappersBuiltFromOneSetOfKeysDoNotShareACounter() async throws {
        let command = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C, data: [0x3F, 0x00])
        let encryption = [UInt8](repeating: 0x11, count: 16)
        let checksum = [UInt8](repeating: 0x22, count: 16)

        func firstProtectedCommand() async throws -> [UInt8] {
            let raw = ScriptedCardTransport(script: [.init(response: success([]))])
            let wrapper = SecureMessagingWrapper(base: raw)
            wrapper.install(algorithm: .aes,
                            ksenc: encryption,
                            ksmac: checksum,
                            ssc: SecureMessaging.zeroedCounter(for: .aes))
            _ = try? await wrapper.transceive(command)
            return try #require(raw.sent.first).serialize()
        }

        let one = try await firstProtectedCommand()
        let two = try await firstProtectedCommand()
        // Different bytes here can only mean the two wrappers advanced ONE
        // counter between them, which is the race this shape removes.
        #expect(one == two)
    }

    /// TWO OVERLAPPING EXCHANGES ARE REFUSED, AND THE REFUSAL IS THIS CLASS'S.
    ///
    /// This is the finding two audits disagreed about, settled. The lock only
    /// ever guarded the RETRIEVAL of the `SecureMessaging` reference; `protect`
    /// and `unprotect` then mutated its send sequence counter — a `var` of a
    /// Swift `Array` — outside it. On a type declared `@unchecked Sendable`,
    /// whose initialiser and `transceive` are both public, that is a data race
    /// a host can reach without going anywhere near `DirectCardConnection`.
    ///
    /// Against the previous commit the second call returns a response and this
    /// test fails with "an error was expected but none was thrown".
    @Test
    func aSecondOverlappingExchangeIsRefusedRatherThanRaced() async throws {
        let base = FirstExchangeBlocksTransport()
        let wrapper = SecureMessagingWrapper(base: base)
        wrapper.install(algorithm: .aes,
                        ksenc: [UInt8](repeating: 0x11, count: 16),
                        ksmac: [UInt8](repeating: 0x22, count: 16),
                        ssc: SecureMessaging.zeroedCounter(for: .aes))

        let command = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C)
        async let held: ResponseAPDU = wrapper.transceive(command)
        await base.waitUntilFirstExchangeIsInFlight()

        let error = await #expect(throws: TransportError.self) {
            _ = try await wrapper.transceive(command)
        }
        #expect(error == .sessionAlreadyInProgress)
        // The refused command never reached the link.
        #expect(base.exchanges == 1)

        base.releaseFirstExchange()
        // The held exchange fails on its own terms — the blocking transport
        // answers with an unprotected response, which `unprotect` rightly
        // refuses — and that is not what this test is about.
        _ = try? await held
    }

    /// And the exclusion is an EXCLUSION, not a latch: once the exchange it held
    /// is over, the next one is accepted.
    @Test
    func theExclusionIsReleasedWhenTheExchangeEnds() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x01])),
            .init(response: success([0x02]))
        ])
        let wrapper = SecureMessagingWrapper(base: raw)
        _ = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C))
        _ = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C))
        #expect(raw.sent.count == 2)
    }

    // MARK: - A transcript never carries a credential

    /// THE RECORDER SEES THE PIN IN THE CLEAR, AND WOULD PUT IT IN A PUBLIC
    /// `Codable`.
    ///
    /// It sits ABOVE `SecureMessagingWrapper` — deliberately, because that is
    /// what makes a transcript replayable — so a password in a data field is
    /// plaintext by the time it gets here.
    ///
    /// The command the CARD receives is untouched; only the recorded copy is
    /// blanked, and the length survives so the transcript stays faithful.
    ///
    /// **THE REDACTION IS BY PROVENANCE NOW, AND THIS TEST SAYS SO BY USING AN
    /// INSTRUCTION THAT WAS NEVER ON THE OLD LIST.** The recorder is told the
    /// value is a credential; what the command IS makes no difference at all.
    @Test
    func aRecordedTranscriptNeverCarriesACredential() async throws {
        // Not a PIN, and not shaped like one: an invented byte string this test
        // can look for afterwards.
        let secret: [UInt8] = [0xC0, 0xFF, 0xEE, 0x12, 0x34, 0x56]
        // spec-cite ISO/IEC 7816-4 11.5.11 MANAGE SECURITY ENVIRONMENT and
        // 11.5.6 VERIFY — one instruction the old denylist named and one it did
        // not, so the assertion below is about the VALUE and not the header.
        for instruction: UInt8 in [0x22, 0x20] {
            let raw = ScriptedCardTransport(script: [.init(response: success([]))])
            let recorder = RecordingWrapper(base: raw)
            recorder.redactValue(secret)
            let command = CommandAPDU(cla: 0x00, ins: instruction, p1: 0x00, p2: 0x00, data: secret)
            _ = try await recorder.transceive(command)

            // The card got the real thing.
            #expect(raw.sent.first?.data == secret)
            // The transcript did not.
            let recorded = try #require(recorder.transcript.first)
            #expect(!containsSubsequence(recorded.command, secret),
                    "the credential reached the transcript for instruction \(instruction)")
            // And the exchange is still there, at its real length.
            #expect(recorded.command.count == (try command.serialize().count))
        }
    }

    /// **THE CASE THE DENYLIST MISSED, AND THE REASON IT HAD TO GO.**
    ///
    /// A profile is free to put `$pin` into the data field of a `generalAuthen-
    /// ticate` step — or a `pso`, or an `mse`. Every one of those is a different
    /// instruction from VERIFY, none was among the three the recorder knew, and
    /// the PIN went into the transcript verbatim. The library was deciding what a
    /// command CONTAINS from what a command IS.
    ///
    /// The interpreter registers the context's credentials before the first step
    /// runs, so the value is blanked in a command that is not a VERIFY at all.
    ///
    /// THIS FAILED AGAINST THE PRECEDING TREE: the PIN was in the transcript.
    ///
    /// The fixture is deliberately the smallest thing that can carry the attack —
    /// one step, whose only required field is its data — so this test names no
    /// command parameter and no file identifier.
    @Test
    func aCredentialAProfilePlacesInAnotherStepIsRedactedToo() async throws {
        let json = """
        {
          "schemaVersion": "1.0",
          "profileVersion": "1.0.0",
          "card": { "id": "provenance", "name": "Provenance fixture" },
          "files": {}, "fileGroups": {}, "credentials": {}, "keys": {},
          "statusWords": {},
          "operations": {
            "\(StandardOperation.establishSession)": { "steps": [] },
            "leakThePin": {
              "steps": [ { "op": "generalAuthenticate", "data": "$\(ContextKey.pin)" } ]
            }
          }
        }
        """
        let profile = try Fixtures.profile(json)
        let pin = "unlock"

        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let chain = CardTransportChain(raw: raw, recording: true)
        let session = CardSession(profile: profile, chain: chain)
        let interpreter = StepInterpreter(session: session)
        StandardNativeOperations.register(on: interpreter)

        var context = OperationContext(keyType: .rsa, values: [ContextKey.pin: .text(pin)])
        // The STEP fails, because a scripted transport answering an empty body is
        // not a well formed authentication response — and that is immaterial and
        // deliberately not repaired. The command was built, sent and RECORDED
        // before anything parsed the answer, which is the whole of what this test
        // is about. Making the card answer properly would add a ceremony that
        // proves nothing further.
        _ = try? await interpreter.run(operationNamed: "leakThePin", context: &context)

        let pinOctets = Array(pin.utf8)
        // The card got the real thing — WRAPPED IN THE STANDARD'S OWN TEMPLATE,
        // which is why the match has to be "carries" and not "equals". The data
        // field this step produces is not the password; it CONTAINS it. A
        // redaction that compared for equality would have missed this exactly as
        // the instruction list did.
        #expect(containsSubsequence(raw.sent.first?.data ?? [], pinOctets))
        // The transcript did not.
        let recorder = try #require(chain.recorder)
        #expect(recorder.transcript.count == 1)
        for entry in recorder.transcript {
            #expect(!containsSubsequence(entry.command, pinOctets),
                    "the PIN reached the transcript through a step the old denylist did not name")
        }
    }

    /// A command that carries no credential is recorded EXACTLY, so the
    /// redaction is about the VALUE and not about recording.
    @Test
    func aCommandThatCarriesNoCredentialIsRecordedVerbatim() async throws {
        let body: [UInt8] = [0xC0, 0xFF, 0xEE]
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let recorder = RecordingWrapper(base: raw)
        recorder.redactValue([0x11, 0x22, 0x33])
        // spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — an instruction the OLD denylist
        // named. It is recorded verbatim now, because nothing told this recorder
        // that its body was a password, and that is the point: the header is not
        // evidence.
        let command = CommandAPDU(cla: 0x00, ins: 0x20, p1: 0x00, p2: 0x00, data: body)
        _ = try await recorder.transceive(command)
        #expect(recorder.transcript.first?.command == (try command.serialize()))
    }

    /// A credential WRAPPED in something larger is still caught, because the test
    /// is "does this data carry the value" and not "is this data the value".
    @Test
    func aCredentialWrappedInAlargerBodyIsRedacted() async throws {
        let secret: [UInt8] = [0xC0, 0xFF, 0xEE]
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let recorder = RecordingWrapper(base: raw)
        recorder.redactValue(secret)
        let command = CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0x00,
                                  data: [0x11, 0x22] + secret + [0x33])
        _ = try await recorder.transceive(command)
        let recorded = try #require(recorder.transcript.first)
        #expect(!containsSubsequence(recorded.command, secret))
    }

    /// The redaction survives a command that arrived PRE-ENCODED, which is the
    /// shape `serialize()` returns verbatim and the one a naive fix would miss.
    @Test
    func aPreEncodedCredentialCommandIsRedactedToo() async throws {
        let secret: [UInt8] = [0xC0, 0xFF, 0xEE, 0x12]
        // spec-cite ISO/IEC 7816-4 5.1 — a case 3S command: header, Lc, body.
        let encoded: [UInt8] = [0x00, 0x20, 0x00, 0x00, UInt8(secret.count)] + secret
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let recorder = RecordingWrapper(base: raw)
        recorder.redactValue(secret)
        _ = try await recorder.transceive(try CommandAPDU(rawEncoding: encoded))
        let recorded = try #require(recorder.transcript.first)
        #expect(!containsSubsequence(recorded.command, secret))
    }

    /// `CardSession.verify` KNOWS ITS ARGUMENT IS A PASSWORD, by construction, and
    /// registers it without anybody asking. So does `changeReferenceData`. This is
    /// what covers a host that drives a session directly rather than through the
    /// interpreter — the path the denylist used to be the only cover for.
    @Test
    func theSessionRegistersACredentialItWasHandedByConstruction() async throws {
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        let raw = ScriptedCardTransport(script: [.init(response: success([])),
                                                 .init(response: success([]))])
        let chain = CardTransportChain(raw: raw, recording: true)
        let session = CardSession(profile: profile, chain: chain)

        let password: [UInt8] = [0xC0, 0xFF, 0xEE, 0x01]
        let replacement: [UInt8] = [0xC0, 0xFF, 0xEE, 0x02]
        _ = try await session.verify(credential: try profile.credential(named: "userPin"), value: password)
        _ = try await session.changeReferenceData(p1: 0x00, p2: 0x00, data: replacement)

        let recorder = try #require(chain.recorder)
        #expect(recorder.transcript.count == 2)
        for entry in recorder.transcript {
            #expect(!containsSubsequence(entry.command, password))
            #expect(!containsSubsequence(entry.command, replacement))
        }
    }

    /// `reset()` clears the credentials with the transcript. A recorder holding
    /// passwords for a transcript that no longer exists is paying a cost with
    /// nothing left to buy.
    @Test
    func resetClearsTheCredentialsWithTheTranscript() async throws {
        let secret: [UInt8] = [0xC0, 0xFF, 0xEE]
        let raw = ScriptedCardTransport(script: [.init(response: success([])),
                                                 .init(response: success([]))])
        let recorder = RecordingWrapper(base: raw)
        recorder.redactValue(secret)
        let command = CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0x00, data: secret)
        _ = try await recorder.transceive(command)
        #expect(!containsSubsequence(try #require(recorder.transcript.first).command, secret))

        recorder.reset()
        #expect(recorder.transcript.isEmpty)
        _ = try await recorder.transceive(command)
        #expect(containsSubsequence(try #require(recorder.transcript.first).command, secret),
                "reset cleared the transcript but kept the credentials")
    }

    private func containsSubsequence(_ haystack: [UInt8], _ needle: [UInt8]) -> Bool {
        guard !needle.isEmpty, haystack.count >= needle.count else { return false }
        for start in 0...(haystack.count - needle.count)
        where Array(haystack[start..<start + needle.count]) == needle {
            return true
        }
        return false
    }

    @Test
    func chainOrdersSecureMessagingOutsideGetResponse() async throws {
        // The source ran its 61xx loop against the raw link and unwrapped only
        // afterwards. Reversing that would change the bytes on the wire, so the
        // ordering is asserted rather than left to a comment.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [0x0A], sw1: 0x61, sw2: 0x01)),
            .init(response: success([0x0B]))
        ])
        let chain = CardTransportChain(raw: raw, recording: true, logging: false)
        let response = try await chain.transport.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00)
        )
        #expect(response.data == [0x0A, 0x0B])
        // The recorder sits above secure messaging and sees one logical exchange.
        #expect(chain.recorder?.transcript.count == 1)
    }

    @Test
    func recordAndReplayRoundTrip() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0xDE])),
            .init(response: success([0xAD]))
        ])
        let recorder = RecordingWrapper(base: raw)
        let first = CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02])
        let second = CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 4)
        _ = try await recorder.transceive(first)
        _ = try await recorder.transceive(second)

        let replay = ReplayTransport(transcript: recorder.transcript)
        let replayedFirst = try await replay.transceive(first)
        let replayedSecond = try await replay.transceive(second)
        #expect(replayedFirst.data == [0xDE])
        #expect(replayedSecond.data == [0xAD])
    }

    @Test
    func replayRejectsADivergentCommand() async {
        let replay = ReplayTransport(transcript: [
            TranscriptEntry(command: [0x00, 0xA4, 0x00, 0x0C], response: [0x90, 0x00])
        ])
        do {
            _ = try await replay.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
            Issue.record("expected a divergence to be reported")
        } catch {
            if case TransportError.malformedCommand = error {
                // expected
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
    }
}
