//
//  CardConnectionTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
import os
@testable import EIDKit

/// `DirectCardConnection` is the host path, not a test helper, and a card is a
/// single-session device: two operations interleaved on one tag would corrupt
/// the secure-messaging send-sequence counter and the PIN retry counter, and
/// the result would look like a card fault rather than a programming error.
/// These tests hold the refusal that prevents it.
///
/// THEY ALSO HOLD THE SENDABLE CONTRACT, and that is why this file changed.
/// Xcode 26.3 rejected the `Task` capture below — "passing closure as a
/// 'sending' parameter risks causing data races" — where 26.6 accepted it. The
/// first repair swapped an `XCTestExpectation` for a sendable gate and the
/// error simply moved, which was the evidence that the expectation was never
/// the cause. The cause was that `CardConnection` and `CardTransport` were bare
/// `AnyObject` protocols, so a connection could not legally cross a concurrency
/// domain — in a test, or in the host that `docs/HOST-NFC-SESSION.md` tells
/// people to write, which does exactly this with a real tag. Both protocols now
/// refine `Sendable`; there is no `nonisolated(unsafe)` anywhere below, and
/// there must not be one again.
final class CardConnectionTests: XCTestCase {

    private func makeConnection() -> DirectCardConnection {
        DirectCardConnection(transport: ScriptedCardTransport(script: []))
    }

    func testASecondConcurrentWithTransportIsRefused() async throws {
        // A host in Swift 5 language mode reaches this concurrency with a
        // warning at most — two taps, two tasks, one connection — which is why
        // the refusal is in the library rather than in the host's discipline.
        let connection = makeConnection()
        // An AsyncGate rather than an XCTestExpectation: `XCTestExpectation` is
        // not `Sendable`, and this closure is passed to a `Task`, whose
        // parameter is `sending`. The five second hang guard the expectation
        // provided is kept below.
        let entered = AsyncGate()
        let gate = AsyncGate()

        let first = Task { () -> Int in
            try await connection.withTransport { _ in
                entered.open()
                await gate.wait()
                return 7
            }
        }
        // The guard the expectation used to carry: if the first body never
        // runs, fail rather than hang the suite forever.
        let started = await entered.wait(timeout: .seconds(5))
        XCTAssertTrue(started, "the first body never started")

        do {
            _ = try await connection.withTransport { _ -> Int in
                XCTFail("the second body must not run")
                return 0
            }
            XCTFail("expected the second concurrent operation to be refused")
        } catch let error as TransportError {
            XCTAssertEqual(error, .sessionAlreadyInProgress)
        }

        // The refusal must not disturb the operation already running.
        gate.open()
        let value = try await first.value
        XCTAssertEqual(value, 7)
    }

    /// The regression, reduced to its smallest form.
    ///
    /// This is what a host does: build a connection in one domain, hand it to a
    /// task that runs the operation. It is not an assertion about behaviour —
    /// it is an assertion about the API, and the way it fails is that the suite
    /// stops compiling. Which is what happened on Xcode 26.3.
    func testAConnectionCrossesIntoATask() async throws {
        let connection = makeConnection()
        let value = try await Task {
            try await connection.withTransport { _ in 42 }
        }.value
        XCTAssertEqual(value, 42)
    }

    /// A HOST'S OWN SESSION OBJECT HOLDS THE CONTEXT IT WAS GIVEN, AND UNTIL
    /// `OperationContext` CONFORMED TO `Sendable` IT COULD NOT.
    ///
    /// This is the shape the first host written against this library actually
    /// hit. Everything on the documented path is `Sendable` — `EIDReader`,
    /// `CardConnection`, `CardTransport` — so a host's session class is
    /// `Sendable` too, and a `Sendable` class may not store a non-`Sendable`
    /// property. The diagnostic was
    ///
    ///     stored property 'context' of 'Sendable'-conforming class
    ///     'HostSession' has non-Sendable type 'OperationContext'
    ///
    /// and there was nothing the host could do about it that was not an
    /// assertion the library should have made for them.
    ///
    /// **THE `Task` CAPTURE ON ITS OWN WAS NEVER THE FAILING CASE, AND SAYING
    /// SO MATTERS.** A context built as a local and handed straight to
    /// `Task { }` compiled even without the conformance, because Swift's region
    /// analysis could prove that particular value disconnected. That is not a
    /// guarantee: it is an inference about one function body, it varies with
    /// the toolchain, and this project has already paid once for resting on it
    /// — `CardConnection` and `CardTransport` were bare `AnyObject` and the
    /// capture that Xcode 26.6 accepted, 26.3 rejected. The conformance is the
    /// property; the inference is weather.
    func testAHostSessionObjectCanHoldAnOperationContext() async throws {
        let session = HostSession(context: {
            var context = OperationContext(keyType: .rsa,
                                           values: [ContextKey.challenge: .text("hello")])
            context[ContextKey.pin] = .text("secret")
            return context
        }())

        // Read out of the session from another domain, which is what the work
        // task does.
        let readBack = await Task {
            (session.context[ContextKey.challenge]?.textValue,
             session.context[ContextKey.pin]?.textValue,
             session.context.provenance(of: ContextKey.challenge),
             session.context.keyType,
             session.context.signingDigest)
        }.value

        XCTAssertEqual(readBack.0, "hello")
        XCTAssertEqual(readBack.1, "secret")
        // PROVENANCE CROSSES TOO, and is asserted on the far side. A context
        // whose values survived the hop but whose stamps did not would satisfy
        // a compiler and defeat every check `ValueProvenance` exists for.
        XCTAssertEqual(readBack.2, .callerSupplied(ContextKey.challenge))
        XCTAssertEqual(readBack.3, .rsa)
        XCTAssertEqual(readBack.4, .default)
    }

    /// The crossing the host document describes, written out: seeded on the
    /// main actor, read in the work task, and STILL THE HOST'S afterwards.
    ///
    /// The values a caller seeds — the challenge, the PIN, the new PIN — come
    /// from a text field, which is main-actor state; the operation runs in the
    /// task the tag-detection callback starts. The context is a value, so the
    /// host keeps its own copy and the far side gets another: the last two
    /// assertions are what say the crossing is a COPY and not a hand-over.
    @MainActor
    func testAnOperationContextCrossesIntoTheWorkTaskAndTheHostKeepsItsOwn() async throws {
        var context = OperationContext(keyType: .ec,
                                       values: [ContextKey.challenge: .text("hello")])
        let crossed = context
        let seen = await Task { crossed[ContextKey.challenge]?.textValue }.value
        XCTAssertEqual(seen, "hello")

        context[ContextKey.certificate] = .bytes([1, 2, 3])
        XCTAssertEqual(context[ContextKey.certificate]?.bytesValue, [1, 2, 3])
        XCTAssertNil(crossed[ContextKey.certificate])
    }

    /// Pins the Sendable contract to the types that owe it.
    ///
    /// Nothing here executes anything interesting; the point is that removing
    /// `Sendable` from any of these declarations makes the TEST TARGET FAIL TO
    /// BUILD, naming the type, instead of failing months later in somebody's
    /// application on a compiler this machine cannot run. The list is the
    /// contract recorded in `docs/API-NAMES.md`, and the two change together.
    func testTheSendableContractIsPinned() {
        requireSendable((any CardConnection).self)
        requireSendable((any CardTransport).self)
        requireSendable((any CardTransportWrapper).self)
        requireSendable(DirectCardConnection.self)
        requireSendable(EIDReader.self)
        // A VALUE RATHER THAN A CONNECTION, AND ON THIS LIST FOR THE SAME
        // REASON EVERYTHING ELSE IS: a host seeds it in one domain and the
        // operation reads it in another. Every stored property is a value type
        // that already conformed, so this line is CHECKED by the compiler and
        // asserts nothing. Removing the conformance fails this build and names
        // the type.
        requireSendable(OperationContext.self)
        requireSendable(SecureMessagingWrapper.self)
        requireSendable(RecordingWrapper.self)
        requireSendable(ReplayTransport.self)
        requireSendable(GetResponseWrapper.self)
        requireSendable(ExtendedLengthAdapter.self)
        requireSendable(WrongLengthRetryWrapper.self)
        requireSendable(LoggingWrapper.self)
        #if canImport(CoreNFC) && !os(macOS)
        requireSendable(NFCCardTransport.self)
        #endif
    }

    /// THE DELEGATING WRAPPER `docs/HOST-NFC-SESSION.md` TELLS A HOST TO WRITE,
    /// COMPILED AND EXERCISED HERE SO THE DOCUMENT CANNOT DRIFT FROM THE API.
    ///
    /// `DirectCardConnection.report(_:)` only appends to `statuses`, so a host
    /// that wants LIVE progress has to implement `CardConnection` itself and
    /// forward `withTransport`. The demo host worked that out unaided; the
    /// document now shows it, and this is the copy that has to keep building.
    ///
    /// **WHAT IT ACTUALLY ASSERTS IS THAT DELEGATION DID NOT DELETE THE
    /// REFUSAL.** A wrapper that "delegates" by holding its own transport and
    /// calling `body(transport)` directly passes every test that runs one
    /// operation at a time, and has silently dropped
    /// `sessionAlreadyInProgress` — which is the refusal that lets
    /// `CardTransport.transceive` decline to be reentrant. Two taps then
    /// interleave on one card and it presents as a card fault. Forwarding to
    /// the base is what makes the property survive, and this is what says so.
    func testADelegatingConnectionKeepsTheRefusal() async throws {
        let observed = StatusLog()
        let connection = ReportingConnection(transport: ScriptedCardTransport(script: []),
                                             onStatus: { observed.append($0) })
        let entered = AsyncGate()
        let gate = AsyncGate()

        let first = Task { () -> Int in
            try await connection.withTransport { _ in
                entered.open()
                await gate.wait()
                return 7
            }
        }
        let started = await entered.wait(timeout: .seconds(5))
        XCTAssertTrue(started, "the first body never started")

        do {
            _ = try await connection.withTransport { _ -> Int in
                XCTFail("the second body must not run")
                return 0
            }
            XCTFail("a wrapper that forwards withTransport must still refuse overlap")
        } catch let error as TransportError {
            XCTAssertEqual(error, .sessionAlreadyInProgress)
        }

        gate.open()
        let value = try await first.value
        XCTAssertEqual(value, 7)
    }

    /// Reporting through the wrapper reaches BOTH destinations.
    ///
    /// The live callback is the reason the class exists; the base's snapshot
    /// must keep working anyway, because a host that adds live progress has not
    /// asked to give up the after-the-fact list.
    func testADelegatingConnectionReportsLiveAndKeepsTheSnapshot() {
        let observed = StatusLog()
        let connection = ReportingConnection(transport: ScriptedCardTransport(script: []),
                                             onStatus: { observed.append($0) })
        connection.report(.establishingSecureChannel)
        connection.report(.running(operation: "anOperationTheLibraryHasNeverHeardOf"))

        let expected: [CardSessionStatus] = [
            .establishingSecureChannel,
            .running(operation: "anOperationTheLibraryHasNeverHeardOf")
        ]
        XCTAssertEqual(observed.entries, expected)
        XCTAssertEqual(connection.statuses, expected)
    }

    func testTheSlotIsReleasedAfterTheOperationCompletes() async throws {
        let connection = makeConnection()
        let first = try await connection.withTransport { _ in 1 }
        let second = try await connection.withTransport { _ in 2 }
        XCTAssertEqual([first, second], [1, 2])
    }

    func testTheSlotIsReleasedWhenTheBodyThrows() async throws {
        let connection = makeConnection()
        struct HostFailure: Error {}

        do {
            _ = try await connection.withTransport { _ -> Int in throw HostFailure() }
            XCTFail("expected the host's error to reach the caller")
        } catch is HostFailure {
            // The body's error belongs to the caller and arrives unchanged.
        }

        // A connection wedged by a failed operation would need the host to
        // rebuild it after every wrong PIN.
        let value = try await connection.withTransport { _ in 3 }
        XCTAssertEqual(value, 3)
    }

    func testReportedStatusesAreRecordedInOrder() {
        let connection = makeConnection()
        connection.report(.establishingSecureChannel)
        connection.report(.running(operation: "signChallenge"))
        XCTAssertEqual(connection.statuses, [.establishingSecureChannel, .running(operation: "signChallenge")])
    }
}

/// Fails to compile if `T` is not `Sendable`. Has no runtime meaning.
private func requireSendable<T: Sendable>(_: T.Type) {}

/// THE WRAPPER FROM `docs/HOST-NFC-SESSION.md`, COPIED VERBATIM.
///
/// It is here so the documented pattern is compiled by this suite and cannot
/// rot against the API it is written to. `Sendable` and CHECKED: the only
/// stored properties are an immutable `DirectCardConnection` and an immutable
/// `@Sendable` closure, so there is no `@unchecked` here either.
///
/// `withTransport` FORWARDS. That single line is the whole reason the refusal
/// survives delegation, and `testADelegatingConnectionKeepsTheRefusal` is what
/// will notice if somebody "simplifies" it into holding its own transport.
private final class ReportingConnection: CardConnection {
    private let base: DirectCardConnection
    private let onStatus: @Sendable (CardSessionStatus) -> Void

    init(transport: CardTransport, onStatus: @escaping @Sendable (CardSessionStatus) -> Void) {
        self.base = DirectCardConnection(transport: transport)
        self.onStatus = onStatus
    }

    var statuses: [CardSessionStatus] { base.statuses }

    func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        try await base.withTransport(body)
    }

    func report(_ status: CardSessionStatus) {
        base.report(status)
        onStatus(status)
    }
}

/// Collects what the live callback was handed, from whichever task delivered it.
private final class StatusLog: Sendable {
    private let storage = OSAllocatedUnfairLock(initialState: [CardSessionStatus]())
    func append(_ status: CardSessionStatus) { storage.withLock { $0.append(status) } }
    var entries: [CardSessionStatus] { storage.withLock { $0 } }
}

/// Stands in for the host's own session object — the class the host document's
/// `SignChallengeSession` is.
///
/// `Sendable` and `final`, holding only immutable sendable state, so the
/// conformance is checked. It is here to make the `OperationContext` property
/// legal or not legal at COMPILE time: this declaration is what failed before
/// the conformance landed, and it is the smallest form of what a host writes.
private final class HostSession: Sendable {
    let context: OperationContext
    init(context: OperationContext) { self.context = context }
}

/// Holds a body open until the test releases it.
///
/// Every piece of mutable state is inside the lock's own generic parameter, so
/// this class stores nothing but immutable sendable values and its `Sendable`
/// conformance is CHECKED — there is no `@unchecked` here, for the same reason
/// there is none on `DirectCardConnection`. Continuations are resumed after the
/// lock is released, never under it.
private final class AsyncGate: Sendable {
    private struct State {
        var isOpen = false
        var waiters: [CheckedContinuation<Void, Never>] = []
    }
    private let state = OSAllocatedUnfairLock(initialState: State())

    func wait() async {
        await withCheckedContinuation { continuation in
            let alreadyOpen = state.withLock { state -> Bool in
                if state.isOpen { return true }
                state.waiters.append(continuation)
                return false
            }
            if alreadyOpen { continuation.resume() }
        }
    }

    /// Waits, but never forever. Returns false if the gate did not open in time.
    func wait(timeout: Duration) async -> Bool {
        await withTaskGroup(of: Bool.self) { group in
            group.addTask { await self.wait(); return true }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
    }

    func open() {
        let pending = state.withLock { state -> [CheckedContinuation<Void, Never>] in
            state.isOpen = true
            let waiters = state.waiters
            state.waiters = []
            return waiters
        }
        pending.forEach { $0.resume() }
    }
}
