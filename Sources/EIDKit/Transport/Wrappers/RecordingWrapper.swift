//
//  RecordingWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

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
public final class RecordingWrapper: CardTransportWrapper {
    public let base: CardTransport
    private var entries: [TranscriptEntry] = []

    public init(base: CardTransport) {
        self.base = base
    }

    public var transcript: [TranscriptEntry] { entries }

    public func reset() {
        entries.removeAll()
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let response = try await base.transceive(command)
        entries.append(TranscriptEntry(command: try command.serialize(),
                                       response: response.rawEncoding))
        return response
    }
}

/// Replays a recorded transcript. The counterpart of `RecordingWrapper`, and
/// the reason unit tests can exercise the full stack with no card present.
public final class ReplayTransport: CardTransport {
    public let capabilities: CardTransportCapabilities
    private let entries: [TranscriptEntry]
    private var position = 0

    public init(transcript: [TranscriptEntry],
                capabilities: CardTransportCapabilities = .init(maxCommandLength: 65535,
                                                                maxResponseLength: 65536,
                                                                supportsExtendedLength: true,
                                                                isRemovable: false)) {
        self.entries = transcript
        self.capabilities = capabilities
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        guard position < entries.count else {
            throw TransportError.notConnected
        }
        let entry = entries[position]
        position += 1
        guard try command.serialize() == entry.command else {
            throw TransportError.malformedCommand(
                reason: "transcript divergence at exchange \(position - 1)"
            )
        }
        return try ResponseAPDU(rawEncoding: entry.response)
    }
}
