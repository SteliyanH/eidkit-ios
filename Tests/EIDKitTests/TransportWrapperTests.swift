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

        wrapper.install(SecureMessaging(algorithm: .aes,
                                        ksenc: [UInt8](repeating: 0x11, count: 16),
                                        ksmac: [UInt8](repeating: 0x22, count: 16),
                                        ssc: [UInt8](repeating: 0x00, count: 8)))
        #expect(wrapper.isEstablished)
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
        wrapper.install(SecureMessaging(algorithm: .aes,
                                        ksenc: [UInt8](repeating: 0x11, count: 16),
                                        ksmac: [UInt8](repeating: 0x22, count: 16),
                                        ssc: SecureMessaging.zeroedCounter(for: .aes)))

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

    /// THE RECORDER SAW THE PIN IN THE CLEAR, AND PUT IT IN A PUBLIC `Codable`.
    ///
    /// It sits ABOVE `SecureMessagingWrapper` — deliberately, because that is
    /// what makes a transcript replayable — so VERIFY's data field is the PIN
    /// and CHANGE REFERENCE DATA's is the new PIN, both in plaintext, both
    /// recorded verbatim into a value a host could print, encode or upload.
    ///
    /// The command the CARD receives is untouched; only the recorded copy is
    /// blanked, and the length survives so the transcript stays faithful.
    @Test
    func aRecordedTranscriptNeverCarriesACredential() async throws {
        // Not a PIN, and not shaped like one: an invented byte string that this
        // test can look for afterwards.
        let secret: [UInt8] = [0xC0, 0xFF, 0xEE, 0x12, 0x34, 0x56]
        // spec-cite ISO/IEC 7816-4 11.5.6 VERIFY, and ISO/IEC 7816-8 5.4 CHANGE
        // REFERENCE DATA — the two instructions whose data field is a password.
        for instruction: UInt8 in [0x20, 0x24] {
            let raw = ScriptedCardTransport(script: [.init(response: success([]))])
            let recorder = RecordingWrapper(base: raw)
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

    /// A command that carries no credential is recorded EXACTLY, so the
    /// redaction is about the instruction and not about recording.
    @Test
    func aCommandThatCarriesNoCredentialIsRecordedVerbatim() async throws {
        let body: [UInt8] = [0xC0, 0xFF, 0xEE]
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let recorder = RecordingWrapper(base: raw)
        // spec-cite ISO/IEC 7816-4 11.5.11 MANAGE SECURITY ENVIRONMENT — an
        // instruction whose data field is a control reference template, not a
        // password.
        let command = CommandAPDU(cla: 0x00, ins: 0x22, p1: 0x41, p2: 0xA4, data: body)
        _ = try await recorder.transceive(command)
        #expect(recorder.transcript.first?.command == (try command.serialize()))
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
        _ = try await recorder.transceive(try CommandAPDU(rawEncoding: encoded))
        let recorded = try #require(recorder.transcript.first)
        #expect(!containsSubsequence(recorded.command, secret))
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
