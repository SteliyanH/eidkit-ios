//
//  CardConnection.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Obtains a transport, keeps it alive for the duration of a body, and tears
/// it down afterwards.
///
/// Separated from `CardTransport` because the two have different lifetimes: a
/// contactless connection involves a system sheet, user prompts and an
/// invalidation dance that has nothing to do with sending an APDU. Keeping them
/// apart is also what lets a test drive the whole library through
/// `DirectCardConnection` with no CoreNFC anywhere in the picture.
public protocol CardConnection: AnyObject {
    /// Connects, runs `body` with a live transport, and disconnects.
    ///
    /// PLAIN `throws`, and not a candidate for typing. `body` belongs to the
    /// CALLER, and its failures are in the caller's error domain, not this
    /// library's — a host that throws its own type out of the body must get it
    /// back unchanged. Annotating this would either force every host into
    /// `CardError` or require rewrapping their errors as ours, and both are
    /// worse than an honest `any Error`.
    ///
    /// ONE AT A TIME. An implementation holds one card session, and a second
    /// concurrent call must be refused with
    /// `TransportError.sessionAlreadyInProgress` rather than allowed to
    /// interleave with the first. Both platforms owe this: a card is
    /// single-session, and so is `IsoDep`.
    func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T
    /// Reports progress to the user, where the transport has somewhere to show it.
    func report(_ status: CardSessionStatus)
}

/// Progress a connection can surface while an operation runs.
///
/// Deliberately an enum of states rather than strings: the library does not own
/// the user's language, and a host that wants to localise needs something it
/// can switch over.
public enum CardSessionStatus: Hashable, Sendable {
    case waitingForCard
    case connected
    case establishingSecureChannel
    case readingCard
    case writingCard
    case success
    case failed(CardError)
}

/// A connection over a transport that is already open.
///
/// This is the host path: a host that owns the reader session builds a
/// transport over the handle it already holds and hands it here. It is also
/// what every test in this package drives the library through.
///
/// ONE OPERATION AT A TIME. A card is a single-session device — PACE, the
/// secure-messaging send-sequence counter and the PIN retry counter are all
/// card-side state that two interleaved operations would corrupt, and the
/// corruption would present as a card fault rather than as a programming
/// error. A second concurrent `withTransport` is therefore refused with
/// `TransportError.sessionAlreadyInProgress` rather than allowed to
/// interleave. `IsoDep` is equally single-session, so the Android counterpart
/// owes the same refusal.
public final class DirectCardConnection: CardConnection {
    private let transport: CardTransport

    /// Guards both the in-progress flag and the recorded statuses. A lock and
    /// a Bool: exclusion here has no session lifecycle, no continuation and no
    /// delegate to coordinate with, so it needs nothing beyond this.
    private let lock = NSLock()
    private var isBusy = false
    private var recordedStatuses: [CardSessionStatus] = []

    /// The statuses this connection has been given, oldest first.
    ///
    /// A snapshot. `report(_:)` arrives from whichever task runs the operation
    /// while a host may read this from another, so the array is copied out
    /// under the lock rather than handed out to be mutated underneath its
    /// reader.
    public var statuses: [CardSessionStatus] {
        lock.withLock { recordedStatuses }
    }

    public init(transport: CardTransport) {
        self.transport = transport
    }

    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        try claim()
        // The slot is released whether `body` returns or throws, so a failed
        // operation never leaves the connection unusable.
        defer { release() }
        return try await body(transport)
    }

    public func report(_ status: CardSessionStatus) {
        lock.withLock { recordedStatuses.append(status) }
    }

    private func claim() throws {
        try lock.withLock {
            guard !isBusy else { throw TransportError.sessionAlreadyInProgress }
            isBusy = true
        }
    }

    private func release() {
        lock.withLock { isBusy = false }
    }
}
