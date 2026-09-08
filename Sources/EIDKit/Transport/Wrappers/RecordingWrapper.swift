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
/// ## AND BECAUSE IT SITS THERE, IT SAW THE CREDENTIALS IN THE CLEAR
///
/// That position is what makes a transcript useful and it is also what made it
/// dangerous. VERIFY carries the PIN in its data field and CHANGE REFERENCE
/// DATA carries the NEW PIN in its. Above secure messaging both are plaintext,
/// so every recorded run put them into a public `Codable` value a host could
/// print, encode or upload — a transcript is a debugging artefact and is treated
/// as one, right up to the moment it contains a password.
///
/// **The data field of a credential-bearing instruction is BLANKED before the
/// entry is built.** The header, the parameters and the LENGTH survive, so the
/// transcript still shows what happened and how much of it there was; the octets
/// themselves are replaced with zeros. The length is deliberately kept: it is
/// already visible as Lc, it is what makes the transcript structurally faithful,
/// and hiding it would mean hiding the exchange.
///
/// A REDACTED ENTRY DOES NOT REPLAY, and cannot. `ReplayTransport` compares the
/// serialised command it is given against the one it recorded, and a blanked PIN
/// is not the PIN the card was sent. That is the correct outcome: a transcript
/// containing a credential is one this repository forbids committing anyway, and
/// a replay that needed the real value would be a recording of one.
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

    /// The instructions whose data field IS a credential.
    ///
    /// spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — the data field is the
    /// verification data, which for a password-protected card is the password.
    /// spec-cite ISO/IEC 7816-8 5.4 CHANGE REFERENCE DATA — the data field is
    /// the reference data being stored, which is the new password.
    /// spec-cite ISO/IEC 7816-8 5.5 RESET RETRY COUNTER — the data field carries
    /// the resetting code and, in the form that sets one, the new reference
    /// data.
    ///
    /// RESET RETRY COUNTER IS LISTED THOUGH THIS LIBRARY NEVER EMITS IT. The
    /// step vocabulary has no spelling for it, but a host may register a native
    /// operation that reaches `CardSession` directly, and "which instructions
    /// carry a password" is a fact about ISO 7816 rather than about this
    /// library's step kinds.
    private static let credentialBearingInstructions: Set<UInt8> = [
        // spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — the instruction byte, from the standard's table.
        0x20,
        // spec-cite ISO/IEC 7816-8 5.4 CHANGE REFERENCE DATA — the instruction byte, from the standard's table.
        0x24,
        // spec-cite ISO/IEC 7816-8 5.5 RESET RETRY COUNTER — the instruction byte, from the standard's table.
        0x2C
    ]

    public init(base: CardTransport) {
        self.base = base
    }

    public var transcript: [TranscriptEntry] { entries.withLock { $0 } }

    public func reset() {
        entries.withLock { $0.removeAll() }
    }

    /// The command as it will be RECORDED — identical to the one sent, unless it
    /// carries a credential, in which case the data field is zeroed.
    ///
    /// Rebuilt field-wise rather than patched in place. A command that arrived
    /// pre-encoded carries its own bytes and `serialize()` returns them
    /// verbatim, so blanking anything in the parsed view alone would record the
    /// password regardless; going back through the field-wise initialiser is
    /// what makes the redaction hold for both shapes.
    static func redacted(_ command: CommandAPDU) -> CommandAPDU {
        guard credentialBearingInstructions.contains(command.ins),
              let data = command.data, !data.isEmpty else {
            return command
        }
        return CommandAPDU(cla: command.cla,
                           ins: command.ins,
                           p1: command.p1,
                           p2: command.p2,
                           data: [UInt8](repeating: 0, count: data.count),
                           le: command.le)
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // THE CARD IS SENT THE REAL COMMAND. Only the recorded copy is redacted,
        // and it is built from the original rather than replacing it.
        let response = try await base.transceive(command)
        // Serialised BEFORE the lock is taken: `serialize()` throws, and a
        // throwing call under a lock is a thing to avoid when it costs nothing
        // to avoid it.
        let entry = TranscriptEntry(command: try Self.redacted(command).serialize(),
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
