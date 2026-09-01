//
//  NFCCardConnectionSeamTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Executes every delegate path through `NFCCardConnection`.
///
/// Before the `CardReaderSession` seam existed, NOT ONE of these ran. CoreNFC's
/// `NFCTagReaderSession` cannot be constructed on a simulator, so the seven
/// paths through the delegate were covered by reading the code — while the
/// exactly-once property they all depend on was proven, in isolation, on
/// `OneShotContinuation`. Proving the box and reading the wiring are not the
/// same thing, and four real bugs were found in the wiring the moment the
/// invariant was written down.
///
/// Every test here asserts TWO things: that the path produces the right error or
/// value, and that the continuation was resumed EXACTLY ONCE. The second is
/// what `FakeReaderSession.resumeCount` and the `await` completing at all,
/// together, establish — a second resume of a `CheckedContinuation` traps the
/// process, so a test that finishes has already proven there was no second one.
final class NFCCardConnectionSeamTests: XCTestCase {

    // MARK: - Helpers

    private func makeConnection(_ factory: FakeSessionFactory) -> NFCCardConnection {
        NFCCardConnection(sessionFactory: factory) { status in
            switch status {
            case .waitingForCard: return "waiting"
            case .connected: return "connected"
            case .success: return "done"
            case .failed: return "failed"
            default: return nil
            }
        }
    }

    private func workingTransport() -> CardTransport {
        ScriptedCardTransport(script: [
            .init(response: ResponseAPDU(data: [], sw1: 0x90, sw2: 0x00))
        ])
    }

    /// Runs `withTransport` and returns what it threw, or nil when it returned.
    private func failure(of connection: NFCCardConnection) async -> Error? {
        do {
            _ = try await connection.withTransport { _ in 0 }
            return nil
        } catch {
            return error
        }
    }

    private func assertTransportError(_ error: Error?,
                                      _ expected: TransportError,
                                      file: StaticString = #filePath,
                                      line: UInt = #line) {
        guard let error else {
            XCTFail("expected \(expected), but the call succeeded", file: file, line: line)
            return
        }
        if let cardError = error as? CardError {
            XCTAssertEqual(cardError, .transport(expected), file: file, line: line)
        } else {
            XCTAssertEqual(error as? TransportError, expected, file: file, line: line)
        }
    }

    // MARK: - Path 1: became active

    /// Becoming active must NOT complete the connect. It is a progress
    /// notification and nothing else.
    ///
    /// The previous shape of this method logged and returned, which is correct
    /// but was never demonstrated. If it ever grew a resume, the connect would
    /// complete before a card had been presented.
    func testBecomingActiveDoesNotCompleteTheConnect() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSessionDidBecomeActive(session)
            // Still pending: the only thing that ends this connect is a card or
            // an invalidation. Send one so the test terminates.
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
        }
        let connection = makeConnection(factory)
        assertTransportError(await failure(of: connection), .cancelled)
        XCTAssertEqual(factory.sessions.first?.invalidationCount, 0,
                       "becoming active must not invalidate anything")
    }

    // MARK: - Path 2 and 3: invalidation

    func testUserCancellationIsReportedAsCancelled() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
        }
        assertTransportError(await failure(of: makeConnection(factory)), .cancelled)
    }

    /// Any other invalidation is a communication failure, and MUST NOT be
    /// reported as a cancellation — a host that shows "you cancelled" for a
    /// radio fault sends the user to look for a mistake they did not make.
    func testOtherInvalidationIsReportedAsCommunicationFailure() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didInvalidateWith: .failed(reason: "radio went away"))
        }
        assertTransportError(await failure(of: makeConnection(factory)), .communicationFailed)
    }

    /// TWO invalidations for one connect. The second must be inert.
    ///
    /// This is the double-resume hazard in its simplest form. Without
    /// `OneShotContinuation` the second call resumes an already-resumed
    /// `CheckedContinuation`, which traps the process.
    func testDoubleInvalidationResumesExactlyOnce() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
            delegate.readerSession(session, didInvalidateWith: .failed(reason: "and again"))
        }
        // Reaching the assertion at all is the proof: a second resume would have
        // trapped before it.
        assertTransportError(await failure(of: makeConnection(factory)), .cancelled)
    }

    // MARK: - Path 4, 5, 6: what didDetect was handed

    /// Zero cards. The delegate contract does not forbid it.
    func testDetectingZeroCardsIsReportedAndResumesOnce() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [])
        }
        let connection = makeConnection(factory)
        assertTransportError(await failure(of: connection), .moreThanOneCardFound)
        XCTAssertEqual(factory.sessions.first?.invalidationCount, 1)
    }

    /// Two cards in the field. This is the case that makes `didDetect` and
    /// `didInvalidateWith` both run for a single connect, because the
    /// invalidation the connection issues here comes back as a callback.
    func testDetectingTwoCardsIsReportedAndResumesOnce() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { [weak self] session, delegate in
            guard let self else { return }
            delegate.readerSession(session, didDetect: [
                FakeCard(transport: self.workingTransport()),
                FakeCard(transport: self.workingTransport())
            ])
            // The reader answers the invalidate the connection just issued.
            delegate.readerSession(session, didInvalidateWith: .failed(reason: "two cards"))
        }
        let connection = makeConnection(factory)
        assertTransportError(await failure(of: connection), .moreThanOneCardFound)
    }

    /// A card that is not ISO 7816-4. It must be refused WITHOUT a connect
    /// attempt.
    func testANonISO7816CardIsRefusedWithoutConnecting() async {
        let factory = FakeSessionFactory()
        let card = FakeCard(transport: nil)
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [card])
        }
        let connection = makeConnection(factory)
        assertTransportError(await failure(of: connection), .unsupportedCard)

        let session = factory.sessions.first
        XCTAssertEqual(card.transportRequests, 1)
        XCTAssertFalse(session?.events.contains(.connectRequested) ?? true,
                       "a card that cannot carry ISO 7816 must not be connected to")
        XCTAssertEqual(session?.invalidationCount, 1)
    }

    // MARK: - Path 7 and 8: the connect itself

    func testAConnectFailureIsReportedAsConnectionLost() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { [weak self] session, delegate in
            guard let self else { return }
            delegate.readerSession(session, didDetect: [FakeCard(transport: self.workingTransport())])
            session.finishConnect(with: TransportError.communicationFailed)
        }
        let connection = makeConnection(factory)
        assertTransportError(await failure(of: connection), .connectionLost)
        XCTAssertEqual(factory.sessions.first?.invalidationCount, 1)
    }

    /// The one path that succeeds: one ISO 7816 card, connect succeeds, the body
    /// runs with the transport, and the session is invalidated with the success
    /// message.
    func testASuccessfulConnectHandsTheTransportToTheBody() async throws {
        let factory = FakeSessionFactory()
        let transport = workingTransport()
        factory.onSessionCreated = { session, delegate in
            delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
            session.finishConnect(with: nil)
        }
        let connection = makeConnection(factory)

        let received: ObjectIdentifier = try await connection.withTransport { handed in
            ObjectIdentifier(handed as AnyObject)
        }
        XCTAssertEqual(received, ObjectIdentifier(transport as AnyObject),
                       "the body was handed a different transport than the card produced")

        let session = try XCTUnwrap(factory.sessions.first)
        XCTAssertTrue(session.events.contains(.connectRequested))
        XCTAssertTrue(session.events.contains(.alertMessage("waiting")))
        XCTAssertTrue(session.events.contains(.alertMessage("connected")))
        XCTAssertTrue(session.events.contains(.alertMessage("done")))
        XCTAssertEqual(session.invalidationCount, 1, "a successful session invalidates exactly once")
    }

    /// A body that throws still tears the session down, with the failure
    /// message, and the error reaches the caller unchanged.
    func testAThrowingBodyStillInvalidatesTheSession() async {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { [weak self] session, delegate in
            guard let self else { return }
            delegate.readerSession(session, didDetect: [FakeCard(transport: self.workingTransport())])
            session.finishConnect(with: nil)
        }
        let connection = makeConnection(factory)
        var thrown: Error?
        do {
            _ = try await connection.withTransport { _ -> Int in
                throw CardError.wrongPin(attemptsLeft: 2)
            }
        } catch {
            thrown = error
        }
        XCTAssertEqual(thrown as? CardError, .wrongPin(attemptsLeft: 2))
        XCTAssertEqual(factory.sessions.first?.events.last, .invalidatedWithMessage("failed"))
    }

    // MARK: - Session creation refused

    /// The reader refusing to create a session is the path with NO callback at
    /// all, so the connect can only be completed from the creation site. The
    /// implementation this replaced returned here and left the task parked
    /// forever.
    func testARefusedSessionResumesRatherThanHanging() async {
        let factory = FakeSessionFactory(refuseToMakeSession: true)
        assertTransportError(await failure(of: makeConnection(factory)), .readingUnavailable)
    }

    func testReadingBeingUnavailableFailsBeforeASessionIsMade() async {
        let factory = FakeSessionFactory(isReadingAvailable: false)
        assertTransportError(await failure(of: makeConnection(factory)), .readingUnavailable)
        XCTAssertTrue(factory.sessions.isEmpty, "no session should have been created")
    }

    // MARK: - Late and cross-session callbacks

    /// A callback from a session the connection already tore down must not
    /// complete a connect that has since started.
    ///
    /// This is the cross-session guard, and it is the reason `invalidate` clears
    /// `session` BEFORE telling the reader. A single continuation slot could not
    /// tell "the user cancelled" from "we ended it ourselves".
    func testALateCallbackFromAFinishedSessionIsIgnored() async throws {
        let factory = FakeSessionFactory()
        factory.onSessionCreated = { [weak self] session, delegate in
            guard let self else { return }
            delegate.readerSession(session, didDetect: [FakeCard(transport: self.workingTransport())])
            session.finishConnect(with: nil)
        }
        let connection = makeConnection(factory)
        _ = try await connection.withTransport { _ in 0 }

        let finished = try XCTUnwrap(factory.sessions.first)
        let delegate = try XCTUnwrap(connection as CardReaderSessionDelegate)
        let invalidationsBefore = finished.invalidationCount

        // Everything the finished session could still say. None of it may reach
        // the completed connect, and none of it may trap.
        delegate.readerSessionDidBecomeActive(finished)
        delegate.readerSession(finished, didInvalidateWith: .userCancelled)
        delegate.readerSession(finished, didInvalidateWith: .failed(reason: "late"))
        delegate.readerSession(finished, didDetect: [FakeCard(transport: workingTransport())])
        finished.finishConnect(with: nil)

        XCTAssertEqual(finished.invalidationCount, invalidationsBefore,
                       "a finished session was invalidated again by a late callback")

        // And the connection is reusable: a second connect works.
        let second = try await connection.withTransport { _ in 42 }
        XCTAssertEqual(second, 42)
        XCTAssertEqual(factory.sessions.count, 2)
    }

    /// A `didDetect` for a session that is not the current one is dropped by the
    /// identity check, not by the continuation.
    func testACallbackFromAForeignSessionIsIgnored() async throws {
        let factory = FakeSessionFactory()
        let foreign = FakeReaderSession()
        factory.onSessionCreated = { [weak self] session, delegate in
            guard let self else { return }
            // A different session entirely says a card arrived. It must not
            // complete this connect.
            delegate.readerSession(foreign, didDetect: [FakeCard(transport: self.workingTransport())])
            delegate.readerSession(foreign, didInvalidateWith: .userCancelled)
            XCTAssertFalse(foreign.isConnectPending,
                           "the connection connected to a card from a session it does not own")
            // Now the real one.
            delegate.readerSession(session, didInvalidateWith: .userCancelled)
        }
        assertTransportError(await failure(of: makeConnection(factory)), .cancelled)
    }

    // MARK: - One session at a time

    /// A second `withTransport` while the first is still in flight is refused,
    /// rather than orphaning the first caller.
    func testASecondConcurrentConnectIsRefused() async throws {
        let factory = FakeSessionFactory()
        let connection = makeConnection(factory)
        let firstStarted = XCTestExpectation(description: "first connect is in flight")

        factory.onSessionCreated = { _, _ in firstStarted.fulfill() }

        // Inline rather than through `failure(of:)`: a `Task` closure is a
        // `sending` parameter, and capturing the non-`Sendable` test case in it
        // is exactly the race Swift 6 rejects. `connection` is `@unchecked
        // Sendable` and is the only capture here.
        let first = Task { () -> Error? in
            do {
                _ = try await connection.withTransport { _ in 0 }
                return nil
            } catch {
                return error
            }
        }
        await fulfillment(of: [firstStarted], timeout: 5)

        // The first connect is parked on its continuation. A second must be
        // told so, not queued and not silently substituted.
        assertTransportError(await failure(of: connection), .sessionAlreadyInProgress)

        // Release the first so the test terminates.
        let session = try XCTUnwrap(factory.sessions.first)
        let delegate = try XCTUnwrap(connection as CardReaderSessionDelegate)
        delegate.readerSession(session, didInvalidateWith: .userCancelled)
        assertTransportError(await first.value, .cancelled)
    }

    // MARK: - Every path, mechanically

    /// The exactly-once claim, over every path, with every callback the reader
    /// could make played TWICE.
    ///
    /// A `CheckedContinuation` resumed a second time traps the process. So a run
    /// of this test that completes has proven, for every path below, that the
    /// second delivery resumed nothing — which is the exactly-once guarantee
    /// stated as an executable claim rather than as a comment.
    func testEveryPathResumesExactlyOnceWhenEveryCallbackIsDeliveredTwice() async {
        let plays: [(String, @Sendable (FakeReaderSession, CardReaderSessionDelegate, CardTransport) -> Void)] = [
            ("became active then cancelled", { session, delegate, _ in
                delegate.readerSessionDidBecomeActive(session)
                delegate.readerSessionDidBecomeActive(session)
                delegate.readerSession(session, didInvalidateWith: .userCancelled)
            }),
            ("user cancelled", { session, delegate, _ in
                delegate.readerSession(session, didInvalidateWith: .userCancelled)
                delegate.readerSession(session, didInvalidateWith: .userCancelled)
            }),
            ("failed", { session, delegate, _ in
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            }),
            ("zero cards", { session, delegate, _ in
                delegate.readerSession(session, didDetect: [])
                delegate.readerSession(session, didDetect: [])
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            }),
            ("two cards", { session, delegate, transport in
                let pair = [FakeCard(transport: transport), FakeCard(transport: transport)]
                delegate.readerSession(session, didDetect: pair)
                delegate.readerSession(session, didDetect: pair)
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            }),
            ("non-ISO 7816", { session, delegate, _ in
                delegate.readerSession(session, didDetect: [FakeCard(transport: nil)])
                delegate.readerSession(session, didDetect: [FakeCard(transport: nil)])
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            }),
            ("connect failed", { session, delegate, transport in
                delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
                session.finishConnect(with: TransportError.communicationFailed)
                session.finishConnect(with: TransportError.communicationFailed)
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            }),
            ("connect succeeded", { session, delegate, transport in
                delegate.readerSession(session, didDetect: [FakeCard(transport: transport)])
                session.finishConnect(with: nil)
                session.finishConnect(with: nil)
                delegate.readerSession(session, didInvalidateWith: .failed(reason: "x"))
            })
        ]

        for (label, play) in plays {
            let factory = FakeSessionFactory()
            let transport = workingTransport()
            factory.onSessionCreated = { session, delegate in play(session, delegate, transport) }
            let connection = makeConnection(factory)
            // No assertion on the outcome: this test is about the number of
            // resumes, not their values, and the outcomes are asserted one by
            // one above. Completing at all is the claim.
            _ = await failure(of: connection)
            XCTAssertFalse(factory.sessions.isEmpty, "no session was created for \(label)")
        }
    }
}
