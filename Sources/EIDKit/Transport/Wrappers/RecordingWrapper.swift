//
//  RecordingWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import os

/// One recorded exchange: a command and the response it produced.
public struct TranscriptEntry: Hashable, Sendable, Codable {
    public let command: [UInt8]
    public let response: [UInt8]

    public init(command: [UInt8], response: [UInt8]) {
        self.command = command
        self.response = response
    }
}

/// Captures the logical APDU exchange for replay in tests.
///
/// Placed OUTSIDE `SecureMessagingWrapper` on purpose, so what it records is
/// the plain command and the unwrapped response. Recording below secure
/// messaging would capture ciphertext keyed to one ephemeral PACE session,
/// which replays to nothing.
///
/// A transcript recorded from a real card encodes exactly the file identifiers,
/// key references and status-word meanings this repository is forbidden from
/// carrying. Recordings belong in the private application repositories.
/// Fixtures committed here must be synthesised.
/// The recorded exchanges live inside the lock rather than beside one, so this
/// class's `Sendable` conformance — owed now that `CardTransport` refines
/// `Sendable` — is CHECKED by the compiler instead of asserted. See
/// `DirectCardConnection` for the same reasoning at length.
public final class RecordingWrapper: CardTransportWrapper {
    public let base: CardTransport
    private let entries = OSAllocatedUnfairLock(initialState: [TranscriptEntry]())

    public init(base: CardTransport) {
        self.base = base
    }

    public var transcript: [TranscriptEntry] { entries.withLock { $0 } }

    public func reset() {
        entries.withLock { $0.removeAll() }
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let response = try await base.transceive(command)
        // Serialised BEFORE the lock is taken: `serialize()` throws, and a
        // throwing call under a lock is a thing to avoid when it costs nothing
        // to avoid it. The recorded bytes are identical either way.
        let entry = TranscriptEntry(command: try command.serialize(),
                                    response: response.rawEncoding)
        entries.withLock { $0.append(entry) }
        return response
    }
}

/// Replays a recorded transcript. The counterpart of `RecordingWrapper`, and
/// the reason unit tests can exercise the full stack with no card present.
///
/// The cursor lives inside the lock for the same reason `RecordingWrapper`'s
/// transcript does: it is what makes this class's `Sendable` conformance
/// checked rather than asserted.
public final class ReplayTransport: CardTransport {
    public let capabilities: CardTransportCapabilities
    private let entries: [TranscriptEntry]
    private let position = OSAllocatedUnfairLock(initialState: 0)

    public init(transcript: [TranscriptEntry],
                capabilities: CardTransportCapabilities = .init(maxCommandLength: 65535,
                                                                maxResponseLength: 65536,
                                                                supportsExtendedLength: true,
                                                                isRemovable: false)) {
        self.entries = transcript
        self.capabilities = capabilities
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // Claim an index and advance the cursor as one step. The cursor still
        // advances before the divergence check below, exactly as it did when
        // this was a bare `var`, so a diverging transcript leaves the replay in
        // the same place it always did.
        let index = try position.withLock { (cursor: inout Int) -> Int in
            guard cursor < entries.count else {
                throw TransportError.notConnected
            }
            defer { cursor += 1 }
            return cursor
        }
        let entry = entries[index]
        guard try command.serialize() == entry.command else {
            throw TransportError.malformedCommand(
                reason: "transcript divergence at exchange \(index)"
            )
        }
        return try ResponseAPDU(rawEncoding: entry.response)
    }
}
