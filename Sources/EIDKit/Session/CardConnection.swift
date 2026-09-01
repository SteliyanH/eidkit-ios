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
/// Used by tests and by hosts that manage the reader themselves.
public final class DirectCardConnection: CardConnection {
    private let transport: CardTransport
    public private(set) var statuses: [CardSessionStatus] = []

    public init(transport: CardTransport) {
        self.transport = transport
    }

    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        try await body(transport)
    }

    public func report(_ status: CardSessionStatus) {
        statuses.append(status)
    }
}
