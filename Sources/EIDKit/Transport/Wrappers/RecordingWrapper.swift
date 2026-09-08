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
/// ## AND BECAUSE IT SITS THERE, IT SEES THE CREDENTIALS IN THE CLEAR
///
/// That position is what makes a transcript useful and it is also what makes it
/// dangerous. Above secure messaging a password is plaintext, so every recorded
/// run would put it into a public `Codable` value a host could print, encode or
/// upload — a transcript is a debugging artefact and is treated as one, right up
/// to the moment it contains a password.
///
/// **The data field of a command that carries a credential is BLANKED before the
/// entry is built.** The header, the parameters and the LENGTH survive, so the
/// transcript still shows what happened and how much of it there was; the octets
/// themselves are replaced with zeros. The length is deliberately kept: it is
/// already visible as Lc, it is what makes the transcript structurally faithful,
/// and hiding it would mean hiding the exchange.
///
/// ## HOW IT KNOWS — PROVENANCE, AND IT USED TO BE A DENYLIST
///
/// THIS WAS A SET OF THREE INSTRUCTION BYTES, AND A DENYLIST IS THE SHAPE THIS
/// PROJECT'S LAW FORBIDS. It named VERIFY, CHANGE REFERENCE DATA and RESET RETRY
/// COUNTER, and it was wrong in both directions:
///
///   * IT MISSED WHAT THE PROFILE CAN DO. A profile may put `$pin` into the data
///     field of a `pso`, an `mse` or a `generalAuthenticate` step. Every one of
///     those is a different instruction, none was on the list, and the PIN was
///     recorded verbatim. The library was deciding what a command CONTAINS from
///     what a command IS — which is the same mistake, in a third place, as
///     deciding what an operation does from what it is named.
///   * IT MISSED WHAT THE STANDARD DOES. ISO 7816-4 gives VERIFY a second
///     instruction byte, for the form that supplies the data field differently,
///     and the list named only one of the two. A denylist catches the cases
///     somebody thought of.
///
/// It now redacts by PROVENANCE. The layers that KNOW a value is a credential
/// say so — `CardSession.verify` and `CardSession.changeReferenceData` know it by
/// CONSTRUCTION, because the argument they are handed IS the verification data
/// and IS the reference data; `StepInterpreter` knows it because the value came
/// out of the operation context under a credential's name. Each calls
/// `redactValue(_:)`, and any command whose data field carries one of those
/// octet strings is blanked, whatever its instruction byte is.
///
/// **This is strictly stronger and it is also the direction that fails safe.** A
/// credential this recorder has not been told about is recorded — but the three
/// paths that put one on the wire all tell it, and none of them can be reached
/// without going through a method that does. A false positive costs a blanked
/// entry, which is safe; a false negative costs a password, which is not.
///
/// ## WHAT IT COSTS, SAID PLAINLY
///
/// This object now HOLDS the credential octets for the life of the session, in
/// order to recognise them. That is a real cost and it is bounded: the same
/// octets are already resident in the `OperationContext` and in the very
/// `CommandAPDU` about to be sent, so no new lifetime is created, the set is
/// session-scoped, `reset()` clears it with the transcript, and nothing on this
/// type ever hands it back. The alternative — threading a provenance flag down
/// through every command-building method — was rejected because a flag is a
/// thing a new call site can forget, and forgetting is the failure this whole
/// change exists to remove.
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
///
/// The recorded exchanges and the credential set both live inside locks rather
/// than beside them, so this class's `Sendable` conformance — owed now that
/// `CardTransport` refines `Sendable` — is CHECKED by the compiler instead of
/// asserted. See `DirectCardConnection` for the same reasoning at length.
public final class RecordingWrapper: CardTransportWrapper {
    public let base: CardTransport
    private let entries = OSAllocatedUnfairLock(initialState: [TranscriptEntry]())

    /// The octet strings this recorder must never write down.
    ///
    /// Registered by the layers that know a value's PROVENANCE, never inferred
    /// from a command. See the note above on why this replaced an instruction
    /// denylist and what holding these costs.
    private let credentials = OSAllocatedUnfairLock(initialState: [[UInt8]]())

    public init(base: CardTransport) {
        self.base = base
    }

    public var transcript: [TranscriptEntry] { entries.withLock { $0 } }

    /// Clears the transcript AND the credentials it was told about.
    ///
    /// Both, and not just the transcript: the set exists to protect the entries,
    /// so a recorder holding credentials for a transcript that no longer exists
    /// is carrying a cost with nothing left to buy.
    public func reset() {
        entries.withLock { $0.removeAll() }
        credentials.withLock { $0.removeAll() }
    }

    /// Tells this recorder that `value` is a credential, so any command whose
    /// data field carries it is blanked in the transcript.
    ///
    /// CALLED BY THE LAYER THAT KNOWS, AND ONLY BY IT. `CardSession.verify` and
    /// `CardSession.changeReferenceData` know by construction; `StepInterpreter`
    /// knows because the value came out of the context under a credential's name.
    /// A host that reaches a `CardSession` command directly and puts a password
    /// somewhere this library did not expect can call it too — that is the seam
    /// for the case the library cannot see, and it is the same shape as every
    /// other seam here.
    ///
    /// An empty value is ignored: it is carried by every command, so registering
    /// one would blank the whole transcript and say nothing.
    public func redactValue(_ value: [UInt8]) {
        guard !value.isEmpty else { return }
        credentials.withLock { stored in
            if !stored.contains(value) {
                stored.append(value)
            }
        }
    }

    /// The command as it will be RECORDED — identical to the one sent, unless its
    /// data field carries a registered credential, in which case it is zeroed.
    ///
    /// Rebuilt field-wise rather than patched in place. A command that arrived
    /// pre-encoded carries its own bytes and `serialize()` returns them
    /// verbatim, so blanking anything in the parsed view alone would record the
    /// password regardless; going back through the field-wise initialiser is
    /// what makes the redaction hold for both shapes.
    func redacted(_ command: CommandAPDU) -> CommandAPDU {
        guard let data = command.data, !data.isEmpty else { return command }
        let secrets = credentials.withLock { $0 }
        guard secrets.contains(where: { Self.carries(data, $0) }) else { return command }
        return CommandAPDU(cla: command.cla,
                           ins: command.ins,
                           p1: command.p1,
                           p2: command.p2,
                           data: [UInt8](repeating: 0, count: data.count),
                           le: command.le)
    }

    /// Whether `data` contains `secret` anywhere in it.
    ///
    /// CONTAINS, NOT EQUALS, and that is the whole reason this works where the
    /// instruction list did not. A profile is free to wrap a credential in a
    /// template, prefix it, or pad it, and the resulting data field is not equal
    /// to the password but still carries it.
    private static func carries(_ data: [UInt8], _ secret: [UInt8]) -> Bool {
        guard !secret.isEmpty, data.count >= secret.count else { return false }
        for start in 0...(data.count - secret.count)
        where Array(data[start..<start + secret.count]) == secret {
            return true
        }
        return false
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // THE CARD IS SENT THE REAL COMMAND. Only the recorded copy is redacted,
        // and it is built from the original rather than replacing it.
        let response = try await base.transceive(command)
        // Serialised BEFORE the lock is taken: `serialize()` throws, and a
        // throwing call under a lock is a thing to avoid when it costs nothing
        // to avoid it.
        let entry = TranscriptEntry(command: try redacted(command).serialize(),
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
