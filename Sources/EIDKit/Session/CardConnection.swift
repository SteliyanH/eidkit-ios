//
//  CardConnection.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import os

/// Obtains a transport, keeps it alive for the duration of a body, and tears
/// it down afterwards.
///
/// Separated from `CardTransport` because the two have different lifetimes: a
/// contactless connection involves a system sheet, user prompts and an
/// invalidation dance that has nothing to do with sending an APDU. Keeping them
/// apart is also what lets a test drive the whole library through
/// `DirectCardConnection` with no CoreNFC anywhere in the picture.
///
/// ## `Sendable`, for the same reason `CardTransport` is
///
/// A connection is constructed by the host — often on a delegate queue, from a
/// tag it has just been handed — and then handed to `EIDReader`, which runs
/// `async`. It crosses a domain boundary on the ONLY path this library
/// documents (`docs/HOST-NFC-SESSION.md`). A host that follows that document
/// exactly used to have to write `nonisolated(unsafe)` to get past the
/// compiler; that was the library making the host assert what the library
/// should have guaranteed.
///
/// What an implementation owes: no unsynchronised mutable state, and a
/// `withTransport` that is safe to CALL from any domain. It does not owe
/// correctness under overlap — on the contrary, it owes a REFUSAL under
/// overlap, which is the `sessionAlreadyInProgress` requirement below. That
/// refusal is what lets `CardTransport.transceive` decline to be reentrant.
public protocol CardConnection: AnyObject, Sendable {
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
///
/// EXACTLY WHAT THE LIBRARY EMITS, AND NOTHING ELSE. It carried five further
/// cases — `waitingForCard`, `connected`, `writingCard`, `success` and
/// `failed(CardError)` — which the deleted reader-session owner used to send.
/// Nothing in the library can produce them now: the host owns the sheet, so it
/// already knows when it is waiting for a card and when one connected, and the
/// outcome of an operation is the value `EIDReader` returns or the error it
/// throws, not a status. A case a host can switch over but never receive is a
/// promise the library does not keep, so they are gone rather than documented.
///
/// Adding one back is a two-platform change: it lands here, in the code that
/// emits it, and in the Android mirror at the same time.
public enum CardSessionStatus: Hashable, Sendable {
    /// PACE is running. The card is present and the secure channel is not up yet.
    case establishingSecureChannel
    /// The secure channel is up and the named profile operation is running.
    ///
    /// NAMES THE OPERATION RATHER THAN CATEGORISING IT. This case replaced
    /// `readingCard`, which was emitted for every operation — including
    /// `changePin` and `unblockCard`, which write. The obvious repair was to add
    /// `writingCard`, and it is the wrong one: THIS LIBRARY CANNOT KNOW WHETHER
    /// AN OPERATION WRITES. Operations are named by the PROFILE, which the host
    /// supplies and may define freely, so a read/write split would have to be
    /// declared in configuration and then trusted by the library for the sake of
    /// a progress message.
    ///
    /// The operation's own name is already at the call site, it is what the host
    /// asked for, and it stays true for operations this library has never heard
    /// of. The implementation this was extracted from agrees, which is the
    /// reason to trust the shape: it had `changingCardPin` and
    /// `validatingIdentity`, not a read/write pair.
    case running(operation: String)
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

    /// Everything this class can mutate, in one place, behind one lock.
    private struct State {
        var isBusy = false
        var recordedStatuses: [CardSessionStatus] = []
    }

    /// Guards both the in-progress flag and the recorded statuses. Exclusion
    /// here has no session lifecycle, no continuation and no delegate to
    /// coordinate with, so it needs nothing beyond a lock and a struct.
    ///
    /// `OSAllocatedUnfairLock` RATHER THAN AN `NSLock` BESIDE TWO BARE
    /// PROPERTIES, and the difference is the whole reason this file changed. An
    /// `NSLock` next to `var isBusy` tells the compiler nothing about the
    /// relationship between them, so the `Sendable` conformance this class now
    /// owes could only be ASSERTED with `@unchecked`. Putting the same two
    /// properties inside the lock's generic parameter makes that relationship a
    /// TYPE: every stored property of this class is then immutable and
    /// sendable, and the conformance is checked by the compiler rather than
    /// promised by a comment. Identical exclusion, identical semantics, one
    /// fewer thing taken on trust. iOS 16.0 / macOS 13.0, which is this
    /// package's floor exactly.
    private let state = OSAllocatedUnfairLock(initialState: State())

    /// The statuses this connection has been given, oldest first.
    ///
    /// A snapshot. `report(_:)` arrives from whichever task runs the operation
    /// while a host may read this from another, so the array is copied out
    /// under the lock rather than handed out to be mutated underneath its
    /// reader.
    public var statuses: [CardSessionStatus] {
        state.withLock { $0.recordedStatuses }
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
        state.withLock { $0.recordedStatuses.append(status) }
    }

    private func claim() throws {
        try state.withLock {
            guard !$0.isBusy else { throw TransportError.sessionAlreadyInProgress }
            $0.isBusy = true
        }
    }

    private func release() {
        state.withLock { $0.isBusy = false }
    }
}
