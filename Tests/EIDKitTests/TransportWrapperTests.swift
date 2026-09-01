//
//  TransportWrapperTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// The decorator chain is where the ISO 7816-4 plumbing moved to. These are the
/// first executable tests that plumbing has ever had on this codebase.
final class TransportWrapperTests: XCTestCase {

    func testGetResponseWrapperConcatenatesUntilTheCardStops() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [0x01, 0x02], sw1: 0x61, sw2: 0x03)),
            .init(response: ResponseAPDU(data: [0x03, 0x04, 0x05], sw1: 0x61, sw2: 0x02)),
            .init(response: ResponseAPDU(data: [0x06, 0x07], sw1: 0x90, sw2: 0x00))
        ])
        let wrapper = GetResponseWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00)
        )
        XCTAssertEqual(response.data, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
        XCTAssertTrue(response.statusWord.isSuccess)

        // The follow-ups must be GET RESPONSE asking for exactly what the card
        // said was left.
        XCTAssertEqual(raw.sent.count, 3)
        XCTAssertEqual(raw.sent[1].ins, 0xC0)
        XCTAssertEqual(raw.sent[1].le, 3)
        XCTAssertEqual(raw.sent[2].le, 2)
    }

    func testWrongLengthRetryResendsWithTheLengthTheCardReturned() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x40)),
            .init(response: success([0xAB]))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 0xFF)
        )
        XCTAssertEqual(response.data, [0xAB])
        XCTAssertEqual(raw.sent.count, 2)
        XCTAssertEqual(raw.sent[1].le, 0x40)
        // Neither source implementation did this; both threw. Architecture §2.4 item 5.
    }

    func testWrongLengthRetryLeavesPreEncodedCommandsAlone() async throws {
        // A secure-messaging output must never be rebuilt from parsed fields.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x40))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            try CommandAPDU(rawEncoding: [0x0C, 0xB0, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0x00])
        )
        XCTAssertEqual(response.statusWord, StatusWord(0x6C40))
        XCTAssertEqual(raw.sent.count, 1)
    }

    func testExtendedLengthAdapterRejectsAnOverlongCommand() async {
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
            XCTFail("expected the adapter to refuse a command the link cannot carry")
        } catch {
            XCTAssertEqual(error as? TransportError, .commandTooLong(length: 32, maximum: 8))
        }
    }

    func testExtendedLengthAdapterClampsLeOnAShortOnlyLink() async throws {
        let raw = ScriptedCardTransport(
            script: [.init(response: success([0x01]))],
            capabilities: .init(maxCommandLength: 255, maxResponseLength: 256, supportsExtendedLength: false)
        )
        let wrapper = ExtendedLengthAdapter(base: raw)
        _ = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 65536)
        )
        XCTAssertEqual(raw.sent.first?.le, 256)
    }

    func testSecureMessagingWrapperIsInertUntilInstalled() async throws {
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x01])),
            .init(response: success([0x02]))
        ])
        let wrapper = SecureMessagingWrapper(base: raw)
        XCTAssertFalse(wrapper.isEstablished)
        _ = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x0C))
        // Passed straight through, unwrapped: the class byte is untouched.
        XCTAssertEqual(raw.sent[0].cla, 0x00)

        wrapper.install(SecureMessaging(algorithm: .aes,
                                        ksenc: [UInt8](repeating: 0x11, count: 16),
                                        ksmac: [UInt8](repeating: 0x22, count: 16),
                                        ssc: [UInt8](repeating: 0x00, count: 8)))
        XCTAssertTrue(wrapper.isEstablished)
    }

    func testChainOrdersSecureMessagingOutsideGetResponse() async throws {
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
        XCTAssertEqual(response.data, [0x0A, 0x0B])
        // The recorder sits above secure messaging and sees one logical exchange.
        XCTAssertEqual(chain.recorder?.transcript.count, 1)
    }

    func testRecordAndReplayRoundTrip() async throws {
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
        XCTAssertEqual(replayedFirst.data, [0xDE])
        XCTAssertEqual(replayedSecond.data, [0xAD])
    }

    func testReplayRejectsADivergentCommand() async {
        let replay = ReplayTransport(transcript: [
            TranscriptEntry(command: [0x00, 0xA4, 0x00, 0x0C], response: [0x90, 0x00])
        ])
        do {
            _ = try await replay.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
            XCTFail("expected a divergence to be reported")
        } catch {
            guard case TransportError.malformedCommand = error else {
                return XCTFail("unexpected error \(error)")
            }
        }
    }
}
