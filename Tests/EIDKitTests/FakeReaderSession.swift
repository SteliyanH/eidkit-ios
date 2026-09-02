//
//  FakeReaderSession.swift
//  EIDKitTests
//
//  A reader a test drives by hand.
//
//  This is the other half of the `CardReaderSession` seam. `NFCTagReaderSession`
//  cannot be constructed on a simulator, so without something to substitute for
//  it not one of the seven delegate paths through `NFCCardConnection` could ever
//  be executed. Everything here is inert: it records what the connection asked
//  of it and delivers exactly the callbacks a test tells it to, in the order the
//  test chooses — including orders CoreNFC would never produce, because the
//  connection has to survive those too.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
@testable import EIDKit

/// A card the fake reader detected.
final class FakeCard: DetectedCard {
    let transport: CardTransport?
    private(set) var transportRequests = 0

    /// - Parameter transport: nil models a card that does not speak
    ///   ISO 7816-4.
    init(transport: CardTransport?) {
        self.transport = transport
    }

    func makeTransport() -> CardTransport? {
        transportRequests += 1
        return transport
    }
}

/// A reader session a test drives by hand.
///
/// It records what the connection asked of it and does nothing on its own.
/// The test plays the delegate callbacks in whatever order it wants to
/// examine, including orders CoreNFC would never produce, because the
/// connection must survive those too.
final class FakeReaderSession: CardReaderSession, @unchecked Sendable {
    enum Event: Hashable {
        case began
        case invalidated
        case invalidatedWithMessage(String)
        case alertMessage(String)
        case connectRequested
    }

    private let lock = NSLock()
    private var recorded: [Event] = []
    private var pendingConnect: ((Error?) -> Void)?

    weak var delegate: CardReaderSessionDelegate?
    /// Played from `begin()`, which is the earliest a real reader could
    /// deliver anything: by then the connection has adopted this session
    /// and attached itself as the delegate.
    var onBegin: ((FakeReaderSession, CardReaderSessionDelegate) -> Void)?

    var events: [Event] {
        lock.lock()
        defer { lock.unlock() }
        return recorded
    }

    private func record(_ event: Event) {
        lock.lock()
        recorded.append(event)
        lock.unlock()
    }

    var alertMessage: String = "" {
        didSet { record(.alertMessage(alertMessage)) }
    }

    func begin() {
        record(.began)
        guard let delegate else { return }
        onBegin?(self, delegate)
    }

    func invalidate() {
        record(.invalidated)
    }

    func invalidate(errorMessage: String) {
        record(.invalidatedWithMessage(errorMessage))
    }

    func connect(to card: DetectedCard, completionHandler: @escaping (Error?) -> Void) {
        record(.connectRequested)
        lock.lock()
        pendingConnect = completionHandler
        lock.unlock()
    }

    /// Completes a connect the connection asked for.
    func finishConnect(with error: Error?) {
        lock.lock()
        let handler = pendingConnect
        pendingConnect = nil
        lock.unlock()
        handler?(error)
    }

    var isConnectPending: Bool {
        lock.lock()
        defer { lock.unlock() }
        return pendingConnect != nil
    }

    var invalidationCount: Int {
        events.filter {
            if case .invalidated = $0 { return true }
            if case .invalidatedWithMessage = $0 { return true }
            return false
        }.count
    }
}

/// Hands out `FakeReaderSession`s, or refuses to.
final class FakeSessionFactory: CardReaderSessionFactory, @unchecked Sendable {
    private let lock = NSLock()
    private var _isReadingAvailable: Bool
    private var _refuseToMakeSession: Bool
    private var _sessions: [FakeReaderSession] = []
    /// The callbacks a test wants played. Delivered from the session's
    /// `begin()`, which is where a real reader starts talking.
    var onSessionCreated: ((FakeReaderSession, CardReaderSessionDelegate) -> Void)?

    init(isReadingAvailable: Bool = true, refuseToMakeSession: Bool = false) {
        self._isReadingAvailable = isReadingAvailable
        self._refuseToMakeSession = refuseToMakeSession
    }

    var isReadingAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isReadingAvailable
    }

    var sessions: [FakeReaderSession] {
        lock.lock()
        defer { lock.unlock() }
        return _sessions
    }

    func makeSession() -> CardReaderSession? {
        lock.lock()
        let refuse = _refuseToMakeSession
        lock.unlock()
        guard !refuse else { return nil }
        let session = FakeReaderSession()
        session.onBegin = onSessionCreated
        lock.lock()
        _sessions.append(session)
        lock.unlock()
        return session
    }
}

/// A one-shot gate, for holding one task open while another does something.
///
/// `XCTestExpectation` cannot be used for this: it is a non-`Sendable` class, so
/// capturing one inside a `Task` closure is exactly the race Swift 6 rejects.
/// This is the same idea with the synchronisation stated.
final class TestGate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    /// Lets every current and future waiter through.
    func open() {
        lock.lock()
        isOpen = true
        let pending = waiters
        waiters = []
        lock.unlock()
        // Resumed outside the lock: `resume` schedules another task.
        pending.forEach { $0.resume() }
    }

    /// Suspends until `open()` is called. Returns immediately if it already was.
    func wait() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            lock.lock()
            if isOpen {
                lock.unlock()
                continuation.resume()
            } else {
                waiters.append(continuation)
                lock.unlock()
            }
        }
    }
}
