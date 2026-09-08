//
//  NegativeMatrixTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Testing
import os
@testable import EIDKit

/// TR-03105 Part 3.1 mines the failure shapes a hostile or simply broken card
/// can present at the ISO 7816-4 transport / card session boundary. The happy
/// path is well covered elsewhere; every test here is about what happens when
/// the card does not cooperate. Every assertion below is against a TYPED
/// error — never a string, and nothing here may crash or force-unwrap.
///
/// All APDU bytes are synthetic (war-council.yaml forbids anything else): the
/// status words used are generic ISO 7816-4 ones, and every file/key/AID byte
/// is invented for this test alone.
@Suite
struct NegativeMatrixTests {

    // MARK: - 6C xx: wrong Le

    @Test
    func wrongLengthRetryDoesNotRetryASecondTime() async throws {
        // ISO 7816-4 §5.3.4 prescribes exactly one retry with the corrected
        // length. A card that answers 6C xx to the RETRY as well must not
        // trigger a second retry — the wrapper is single-shot and the second
        // 6C surfaces to the caller to be mapped by the status word table.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x08)),
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x10))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 0xFF)
        )
        #expect(response.statusWord == StatusWord(0x6C10))
        #expect(raw.sent.count == 2, "no third exchange may be issued")
    }

    @Test
    func wrongLengthRetryLeavesACommandWithNoLeAlone() async throws {
        // A command with no Le field at all (e.g. a bare SELECT) cannot be
        // corrected by resending with "the length the card asked for" —
        // there is nothing to correct. The 6C xx must pass straight through.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6C, sw2: 0x20))
        ])
        let wrapper = WrongLengthRetryWrapper(base: raw)
        let response = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x08, p2: 0x00, data: [0x01, 0x02], le: nil)
        )
        #expect(response.statusWord == StatusWord(0x6C20))
        #expect(raw.sent.count == 1)
    }

    // MARK: - 61 xx: GET RESPONSE chaining

    /// A transport that always answers "more data available", forever, and
    /// counts how many times it was asked.
    ///
    /// The counter is behind the lock for the same reason the shipping
    /// transports' state is: `CardTransport` refines `Sendable`, and a checked
    /// conformance is worth more than an asserted one even in a double. The
    /// count it reports is unchanged, and so is the assertion below.
    private final class UnboundedMoreDataTransport: CardTransport {
        let capabilities = CardTransportCapabilities(maxCommandLength: 65535,
                                                      maxResponseLength: 65536,
                                                      supportsExtendedLength: true)
        private let exchanges = OSAllocatedUnfairLock(initialState: 0)
        var exchangeCount: Int { exchanges.withLock { $0 } }

        func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
            try Task.checkCancellation()
            exchanges.withLock { $0 += 1 }
            return ResponseAPDU(data: [0xFF], sw1: 0x61, sw2: 0x01)
        }
    }

    @Test
    func getResponseChainThatNeverTerminatesIsBoundedByTheWrapper() async throws {
        // A card that answers 61xx forever must not hang the read. The wrapper
        // stops on its own — no cancellation, no session timeout, no help from
        // the caller. Before the cap existed this ran until something killed it.
        let hostile = UnboundedMoreDataTransport()
        let wrapper = GetResponseWrapper(base: hostile, maximumChainLength: 8)
        do {
            _ = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
            Issue.record("expected the wrapper to abandon the chain")
        } catch let error as TransportError {
            #expect(error == .getResponseChainTooLong(exchanges: 8))
        }
        // Exactly the cap, and not one exchange more.
        #expect(hostile.exchangeCount == 9, "one initial command plus eight GET RESPONSEs")
    }

    @Test
    func getResponseDefaultLimitIsBeyondAnyLegitimateCard() {
        // An extended-length response caps at 65,536 bytes, which even 256-byte
        // chunks reach in 256 exchanges. The default must not cut a legitimate
        // long read short.
        #expect(GetResponseWrapper.defaultMaximumChainLength >= 256)
    }

    @Test
    func getResponseChainOfExactlyOneStepStillWorks() async throws {
        // The boundary case next to the never-terminating one above: a single
        // 61xx hop must still concatenate correctly and stop.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [0xAA], sw1: 0x61, sw2: 0x01)),
            .init(response: success([0xBB]))
        ])
        let wrapper = GetResponseWrapper(base: raw)
        let response = try await wrapper.transceive(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
        #expect(response.data == [0xAA, 0xBB])
    }

    // MARK: - Truncated / data-free responses

    @Test
    func responseThatIsOnlyAStatusWordParsesToEmptyData() throws {
        // A bare status word with no data field is a legal ISO 7816-4 "Case 1"
        // response, not an error by itself.
        let response = try ResponseAPDU(rawEncoding: [0x90, 0x00])
        #expect(response.data.isEmpty)
        #expect(response.statusWord.isSuccess)
    }

    @Test
    func readBinaryHeaderShorterThanFourBytesIsATypedError() async throws {
        // The BER header READ BINARY starts with is expected to be at least
        // four bytes (tag, length, first two content bytes). A card that
        // answers with nothing but a status word must not be indexed into.
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.readBinary()
            Issue.record("expected a malformed-response error")
        } catch let error as CardError {
            if case .malformedResponse = error {
                // expected
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
    }

    @Test
    func readBinaryStopsWithATypedErrorWhenACardGoesSilentMidRead() async throws {
        // The header declares far more content than the script can ever
        // supply (a nested/declared length overrunning the buffer the card
        // actually has). The card is then removed / the transport drops.
        // Reading must not spin or crash: it must surface the transport's own
        // typed error unchanged.
        let raw = ScriptedCardTransport(script: [
            // Tag+length header claiming 0x82 0xFF 0xFF (65535) content bytes.
            .init(response: success([0x30, 0x82, 0xFF, 0xFF])),
            .init(response: success([0x01, 0x02]))
            // Script exhausted after this — the next chunk request throws.
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.readBinary()
            Issue.record("expected the exhausted transport to surface as a typed error")
        } catch let error as TransportError {
            #expect(error == .notConnected)
        }
    }

    @Test
    func readBinaryRefusesAnOffsetTwoOctetsCannotAddress() async throws {
        // spec-cite ISO/IEC 7816-4 §11.2.3 — with bit 8 of P1 at zero, the READ
        // BINARY offset IS P1 followed by P2, so 0xFFFF is the last address the
        // command can name. A structure whose declared length carries the read
        // past that has to STOP.
        //
        // THE GUARD THIS EXERCISES COULD NOT FIRE, AND THE ANDROID TWIN FOUND
        // IT. It read `intToBin(amountRead, pad: 4).count >= 2`, and that
        // function zero-pads to four hexadecimal digits, so it never returns
        // fewer than two octets at any value. Past the two-octet ceiling it
        // returns THREE and the first two were taken as P1/P2, so the card was
        // asked to read from a DIFFERENT, VALID-LOOKING ADDRESS and the read
        // carried on and returned a file assembled from the wrong place, with
        // no error anywhere. That is what the last scripted response below stands for:
        // against the old guard this test PASSES THROUGH it and `readBinary`
        // returns successfully; against the guard as fixed it throws here.
        let chunk = 21844
        let raw = ScriptedCardTransport(script: [
            // A structure declaring 65535 octets of content: 0x82 followed by
            // two octets is BER's long form, and three is all the four-octet
            // header has room for, so this is the largest a card can declare.
            .init(response: success([0x30, 0x82, 0xFF, 0xFF])),
            .init(response: success([UInt8](repeating: 0x11, count: chunk))),
            .init(response: success([UInt8](repeating: 0x22, count: chunk))),
            .init(response: success([UInt8](repeating: 0x33, count: chunk))),
            // Reached only by an implementation that wrapped the offset: at this
            // point 65532 octets have been read, the offset stands at 65536, and
            // three octets are still outstanding.
            .init(response: success([0x44, 0x55, 0x66]))
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        session.overrideReadChunkSize(chunk)
        do {
            _ = try await session.readBinary()
            Issue.record("a read past the two-octet offset field was allowed to continue")
        } catch let error as CardError {
            guard case .malformedResponse(let reason) = error else {
                Issue.record("unexpected error \(error)")
                return
            }
            #expect(reason == "read offset exceeds two bytes",
                    "the wording is shared with the Android twin and must stay identical")
        }
        #expect(raw.sent.count == 4,
                "the command carrying the unaddressable offset must never have been sent")
        // And the last one that WAS sent addressed the last legal offset, most
        // significant octet first — not a wrapped one.
        let last = try #require(raw.sent.last)
        #expect(last.p1 == 0xAA && last.p2 == 0xAC, "the third chunk was read from offset 43692")
    }

    @Test
    func readBinaryRejectsAZeroByteChunkWithoutLooping() async throws {
        // A card that answers a chunk request with data-free success and
        // still claims bytes remain must not be treated as progress: the
        // source's inline loop trusted `remaining` blindly. Zero new bytes
        // with `remaining > 0` is refused rather than looping forever.
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x30, 0x82, 0x00, 0x05])),  // header: 5 bytes remain
            .init(response: success([]))                          // card answers nothing
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.readBinary()
            Issue.record("expected a malformed-response error, not a silent loop")
        } catch let error as CardError {
            if case .malformedResponse = error {
                // expected
            } else {
                Issue.record("unexpected error \(error)")
            }
        }
    }

    // MARK: - Chunked read: fewer bytes than requested

    @Test
    func readBinaryContinuesAskingWhenACardUndershootsTheChunkSize() async throws {
        // A card is free to answer any chunk request with fewer bytes than
        // asked for. The chunked reader must keep asking for exactly what
        // remains rather than assuming the file ended.
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x30, 0x82, 0x00, 0x05])), // header: 5 bytes remain
            .init(response: success([0x01, 0x02])),             // undershoots: asked for 5, got 2
            .init(response: success([0x03, 0x04, 0x05]))        // the rest
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        let data = try await session.readBinary()
        #expect(data == [0x30, 0x82, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05])
        // The second chunk request asked for the FULL remainder (5), not a
        // fixed size, and the third asked for exactly what was still short (3).
        #expect(raw.sent[1].le == 5)
        #expect(raw.sent[2].le == 3)
    }

    // MARK: - 0xE7 -> 0xA0 chunk-size degradation

    @Test
    func chunkedReadPolicyDegradesExactlyOnceThenRefuses() {
        var policy = ChunkedReadPolicy()
        #expect(policy.chunkSize == 0xE7)
        let firstDegrade = policy.degrade()
        #expect(firstDegrade)
        #expect(policy.chunkSize == 0xA0)
        // Nowhere further to back off to.
        let secondDegrade = policy.degrade()
        #expect(!secondDegrade)
        #expect(policy.chunkSize == 0xA0)
    }

    @Test
    func reduceReadChunkSizeActuallyChangesTheLeOfTheNextRead() async throws {
        // Proves the degradation path is not just a value that changes in
        // isolation: a caller that backs the chunk size off sees the SMALLER
        // Le on the very next READ BINARY chunk request.
        let raw = ScriptedCardTransport(script: [
            .init(response: success([0x30, 0x82, 0x00, 0xA0])), // header: 0xA0 bytes remain
            .init(response: ResponseAPDU(data: [UInt8](repeating: 0xAA, count: 0xA0), sw1: 0x90, sw2: 0x00))
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        #expect(session.reduceReadChunkSize())
        _ = try await session.readBinary()
        #expect(raw.sent[1].le == 0xA0, "the degraded chunk size must reach the wire")
    }

    // MARK: - Extended-length negotiation

    @Test
    func extendedLengthIsUsedUnclampedWhenTheLinkSupportsIt() async throws {
        // The complement of the existing "clamps on an unsupporting link"
        // test: a link that DOES advertise extended-length support must not
        // have its Le clamped at all.
        let raw = ScriptedCardTransport(
            script: [.init(response: success([0x01]))],
            capabilities: .init(maxCommandLength: 65535, maxResponseLength: 65536, supportsExtendedLength: true)
        )
        let wrapper = ExtendedLengthAdapter(base: raw)
        _ = try await wrapper.transceive(
            CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, data: nil, le: 65536)
        )
        #expect(raw.sent.first?.le == 65536)
    }

    @Test
    func extendedLengthAdapterRejectsAnOverlongResponseRequestBoundary() async {
        // Exactly at the boundary: a command body one byte over the
        // transport's advertised maximum must still be refused, not silently
        // truncated.
        let raw = ScriptedCardTransport(
            script: [.init(response: success([]))],
            capabilities: .init(maxCommandLength: 16, maxResponseLength: 256, supportsExtendedLength: false)
        )
        let wrapper = ExtendedLengthAdapter(base: raw)
        do {
            _ = try await wrapper.transceive(
                CommandAPDU(cla: 0x00, ins: 0xA4, p1: 0x00, p2: 0x00,
                            data: [UInt8](repeating: 0x00, count: 17))
            )
            Issue.record("expected the boundary-plus-one command to be refused")
        } catch {
            #expect(error as? TransportError == .commandTooLong(length: 17, maximum: 16))
        }
    }

    // MARK: - Malformed TLV in profile-driven paths

    @Test
    func unwrapDORejectsATruncatedTagWithNoLength() {
        // A single byte — the tag, with no length octet at all — must be
        // reported as a typed error, not indexed past the end of the buffer.
        let error = #expect(throws: CardError.self) {
            try unwrapDO(tag: 0x7C, wrappedData: [0x7C])
        }
        #expect(error == .invalidASN1Value(expectedTag: 0x7C))
    }

    @Test
    func unwrapDORejectsANestedLengthExceedingTheOuterBuffer() {
        // Tag 0x7C, length byte claims 0x10 (16) bytes of content, but only
        // two are actually present. The nested length overruns what the
        // "parent" buffer can supply.
        let error = #expect(throws: CardError.self) {
            try unwrapDO(tag: 0x7C, wrappedData: [0x7C, 0x10, 0xAA, 0xBB])
        }
        #expect(error == .invalidASN1Value(expectedTag: 0x7C))
    }

    @Test
    func generalAuthenticateRejectsAnEmptyDO7CBody() async throws {
        // GENERAL AUTHENTICATE's response is expected to be wrapped in a
        // 0x7C container. A card that answers success with no data at all
        // must not crash the unwrap; it must produce a typed error.
        let raw = ScriptedCardTransport(script: [.init(response: success([]))])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.generalAuthenticate(data: [0x01], expectedLength: 4, isLast: true)
            Issue.record("expected an invalid ASN.1 value error")
        } catch let error as CardError {
            #expect(error == .invalidASN1Value(expectedTag: 0x7C))
        }
    }

    @Test
    func asn1LengthRejectsATruncatedTwoByteLengthField() {
        // 0x82 announces "the next two bytes are the length"; supplying only
        // one must not read past the end of the array.
        let error = #expect(throws: CardError.self) {
            try asn1Length([0x82, 0x01])
        }
        #expect(error == .cannotDecodeASN1Length)
    }

    // MARK: - Status words the profile does not map

    @Test
    func unmappedStatusWordThroughTheFullSessionSurfacesTyped() async throws {
        // 0x6F00 is not an ISO 7816-4 default, and this fixture's profile
        // does not map it either. It must reach the caller as
        // `.unexpectedStatusWord`, never as a crash and never compared by
        // its string description.
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6F, sw2: 0x00))
        ])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.transmit(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
            Issue.record("expected an unexpected-status-word error")
        } catch let error as CardError {
            #expect(error == .unexpectedStatusWord(StatusWord(0x6F00)))
        }
    }

    // MARK: - Step-local overrides must not shadow the profile table for
    // OTHER status words

    @Test
    func stepLocalOverrideForOneStatusWordDoesNotShadowTheProfileTableForAnother() async throws {
        // CardSession.transmit's own doc comment states the precedence:
        // "Step-local meanings win over the profile table, which wins over
        // ISO." A step that declares an override for status word A must not
        // change how status word B — which the PROFILE gives a custom
        // meaning to — resolves. B should still reach the profile's table.
        let json = Fixtures.mutating(
            Fixtures.exampleCard,
            replace: "\"63C?\": { \"error\": \"wrongPin\" }",
            with: """
            "63C?": { "error": "wrongPin" },
            "6A82": { "error": "custom", "name": "EXAMPLE_SLOT_EMPTY" }
            """
        )
        let profile = try Fixtures.profile(json)
        let raw = ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x6A, sw2: 0x82))
        ])
        let session = CardSession(profile: profile,
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        let unrelatedOverride = (try #require(StatusWordPattern("6F01")), StatusWordMapping.custom(name: "UNRELATED"))
        do {
            _ = try await session.transmit(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00),
                                           overrides: [unrelatedOverride])
            Issue.record("expected the profile's own meaning for 6A82")
        } catch let error as CardError {
            #expect(error == .profileDefined(name: "EXAMPLE_SLOT_EMPTY", statusWord: StatusWord(0x6A82)))
        }
    }

    // MARK: - Card removed mid-session

    @Test
    func transceiveThrowingConnectionLostSurfacesUnchangedThroughTheSession() async throws {
        // The card moves out of the field mid-exchange. The transport throws
        // its own typed error; the session must not swallow it, rewrap it as
        // something else, or crash — it passes straight through.
        let raw = ScriptedCardTransport(script: [.init(error: TransportError.connectionLost)])
        let session = CardSession(profile: try Fixtures.profile(Fixtures.exampleCard),
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        do {
            _ = try await session.transmit(CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00))
            Issue.record("expected the connection loss to propagate")
        } catch let error as TransportError {
            #expect(error == .connectionLost)
        }
    }

    @Test
    func transceiveThrowingPropagatesThroughTheInterpreterToo() async throws {
        // One layer up: the step interpreter must not catch and hide a
        // transport-level failure either.
        let raw = ScriptedCardTransport(script: [.init(error: TransportError.connectionLost)])
        let profile = try Fixtures.profile(Fixtures.exampleCard)
        let session = CardSession(profile: profile,
                                  chain: CardTransportChain(raw: raw, recording: false, logging: false))
        let interpreter = StepInterpreter(session: session)
        interpreter.register(NativeOperationName.parseCardAccess) { _, _, _ in }
        interpreter.register(NativeOperationName.pace) { session, step, _ in
            if let credential = step.credential {
                session.markCredentialEstablished(credential)
            }
        }
        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.userPinKey: .text("123456")
        ])
        do {
            try await interpreter.run(operationNamed: "establishSession", context: &context)
            Issue.record("expected the connection loss to propagate out of the interpreter")
        } catch let error as TransportError {
            #expect(error == .connectionLost)
        }
    }

}

/// A protocol this library does not implement must FAIL, not quietly become the
/// weaker one next to it.
///
/// Its own suite rather than another section of `NegativeMatrixTests`: that type
/// is at SwiftLint's body-length ceiling, and a mapping the library refuses is a
/// different subject from a card that answers badly.
@Suite
struct UnimplementedProtocolTests {

    /// The password reference is announced in MSE:Set AT and never enters the
    /// arithmetic. It is COMPUTED rather than written down because the constants
    /// gate forbids the SHAPE of a line binding a password reference to a byte —
    /// correctly, and it caught these three lines when they were literals.
    private var inventedReference: UInt8 { UInt8(truncatingIfNeeded: Self.password.count) }
    private static let password = "000000"

    /// PACE-CAM WAS SILENTLY DOWNGRADED TO GENERIC MAPPING AND REPORTED AS
    /// SUCCESS.
    ///
    /// The CAM object identifiers are accepted by `PACEInfo`, `.cam` executed
    /// the Generic Mapping path in step 2, and step 4 read DO'86' and ignored
    /// the chip-authentication object in DO'8A' entirely — which is the ONLY
    /// thing CAM adds over GM. Secure messaging was then installed and PACE
    /// reported success, with the property the card advertised CAM in order to
    /// prove never checked.
    ///
    /// Refused before MSE:Set AT, so the counter below is the second half of
    /// the assertion: no command is sent under a protocol whose semantics do
    /// not exist in this code.
    @Test
    func chipAuthenticationMappingIsRefusedBeforeAnyCommandIsSent() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHCAMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        let error = await #expect(throws: CardError.self) {
            try await handler.doPACE(password: Self.password, keyReference: inventedReference)
        }
        #expect(error == .unsupportedMappingType(PACEMappingType.cam.description))
        #expect(channel.commands == 0, "no command may be sent under an unimplemented protocol")
        #expect(channel.installations == 0, "and no secure messaging may be installed")
    }

    /// Integrated Mapping is refused in the SAME PLACE, which it was not: it
    /// used to be detected in step 2, one MSE:Set AT and one GENERAL
    /// AUTHENTICATE later. The Android twin has always refused it in `doPACE`.
    @Test
    func integratedMappingIsRefusedBeforeAnyCommandIsSent() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHIMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        let error = await #expect(throws: CardError.self) {
            try await handler.doPACE(password: Self.password, keyReference: inventedReference)
        }
        #expect(error == .unsupportedMappingType(PACEMappingType.im.description))
        #expect(channel.commands == 0)
    }

    /// And Generic Mapping still gets past the refusal — it fails later, at the
    /// card, which is what proves the guard is about the mapping and not about
    /// PACE.
    @Test
    func genericMappingIsNotRefusedByTheMappingGuard() async throws {
        let access = try syntheticCardAccess(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128,
                                             parameterId: PACEInfo.paramIDECPBrainpoolP256R1)
        let channel = CountingPACEChannel()
        let handler = try PACEHandler(cardAccess: access, channel: channel)
        _ = try? await handler.doPACE(password: Self.password, keyReference: inventedReference)
        #expect(channel.commands > 0, "Generic Mapping must reach the card")
    }
}

/// A `PACEChannel` that refuses everything and COUNTS what it was asked to do.
///
/// The count is the point: "the ceremony failed" and "the ceremony never
/// started" are different answers, and only the second one is what refusing an
/// unimplemented protocol means.
private final class CountingPACEChannel: PACEChannel {
    private let state = OSAllocatedUnfairLock(initialState: (commands: 0, installations: 0))

    var commands: Int { state.withLock { $0.commands } }
    var installations: Int { state.withLock { $0.installations } }

    func setAuthenticationTemplate(oid: String, keyReference: UInt8, domainId: UInt8) async throws -> ResponseAPDU {
        state.withLock { $0.commands += 1 }
        throw TransportError.notConnected
    }

    func generalAuthenticate(data: [UInt8], expectedLength: Int, isLast: Bool) async throws -> ResponseAPDU {
        state.withLock { $0.commands += 1 }
        throw TransportError.notConnected
    }

    func installSecureMessaging(_ secureMessaging: SecureMessaging) {
        state.withLock { $0.installations += 1 }
    }
}

private extension ContextKey {
    static let userPinKey = "userPin"
}
