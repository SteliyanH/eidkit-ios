//
//  CardTransport.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// What a transport can carry, advertised upward so no layer above has to guess.
///
/// The source implementation guessed: it hard-coded a read chunk size and, on
/// the Android side, branched on the concrete transport class inside card logic.
/// Both are transport facts, and they belong here.
public struct CardTransportCapabilities: Hashable, Sendable {
    /// Largest command APDU, in bytes, the link will carry.
    public var maxCommandLength: Int
    /// Largest response APDU, in bytes, the link will carry.
    public var maxResponseLength: Int
    /// Whether the link supports ISO 7816-4 extended length fields.
    public var supportsExtendedLength: Bool
    /// Whether this transport can be physically disconnected mid-session
    /// (contactless field loss, USB unplug).
    public var isRemovable: Bool

    public init(maxCommandLength: Int,
                maxResponseLength: Int,
                supportsExtendedLength: Bool,
                isRemovable: Bool = true) {
        self.maxCommandLength = maxCommandLength
        self.maxResponseLength = maxResponseLength
        self.supportsExtendedLength = supportsExtendedLength
        self.isRemovable = isRemovable
    }
}

/// The bottom of the stack: exchange one command APDU for one response APDU.
///
/// This protocol is the reason EIDKit is testable. CoreNFC compiles on the
/// simulator and never functions there, so if the only path to the card were a
/// concrete `NFCISO7816Tag` there could be no unit tests at all. Every layer
/// above talks to this protocol and nothing else.
///
/// A transport reports the card's status word faithfully. It never decides that
/// a status word is an error — that is the card session's job, because the
/// meaning of a status word depends on the loaded card profile.
///
/// ## `Sendable`, AND THAT IS A CONTRACT, NOT AN ANNOTATION
///
/// A transport is BORN IN ONE CONCURRENCY DOMAIN AND USED IN ANOTHER, in every
/// real integration and not merely in a test. The host is handed a tag on
/// CoreNFC's delegate queue, wraps it here, and passes it to `EIDReader`, which
/// runs `async`. `Task.init` takes a `sending` closure, so a non-`Sendable`
/// transport captured on that path is a hard error — the compiler is right, and
/// it was the API that was wrong. Xcode 26.3 rejects it where 26.6 did not,
/// which is how it was found; the defect predates both.
///
/// Refining `Sendable` moves the obligation to where it can be discharged. What
/// an implementation owes:
///
///   1. **No unsynchronised mutable state.** A conformer that stores nothing
///      but immutable, sendable values gets this checked by the compiler and
///      owes nothing further — which is what all four pure decorators are.
///      A conformer with mutable state puts it behind a lock.
///   2. **`transceive` may be CALLED from any domain.** It is not required to
///      be correct when two calls OVERLAP: a card is a single-session device
///      and the send-sequence counter is card-side state. Overlap is refused
///      one layer up, by `CardConnection`. `Sendable` here is a statement about
///      memory safety, not about protocol reentrancy, and the two must not be
///      confused.
///
/// Exactly one conformer in this package cannot prove requirement 1 to the
/// compiler — `NFCCardTransport`, because CoreNFC declares no `Sendable`
/// conformances at all. Its assertion, and the argument for it, are written at
/// that class. Nothing else in this package asserts.
public protocol CardTransport: AnyObject, Sendable {
    var capabilities: CardTransportCapabilities { get }

    /// PLAIN `throws`, AND THAT IS A DECISION. Everything else on the public
    /// surface that can be typed, is — the profile loader raises only
    /// `ProfileError`, the APDU codec only `TransportError`, PACE and secure
    /// messaging only `CardError`. This one requirement stays untyped, and the
    /// two candidate annotations were both rejected for a stated reason.
    ///
    /// `throws(TransportError)` is wrong because the decorator chain is not a
    /// transport-only stack. `SecureMessagingWrapper` sits inside it and raises
    /// `CardError.secureMessagingChecksumMismatch` when a card's DO'8E' does not
    /// verify. That is not a transport failure and must not be described as one.
    ///
    /// `throws(CardError)` is the domain that CONTAINS the other, so it is the
    /// widening the taxonomy would allow — but it changes the VALUES callers
    /// observe. Today `ExtendedLengthAdapter` throws
    /// `TransportError.commandTooLong` and it arrives at the caller as exactly
    /// that; under the annotation it would have to become
    /// `CardError.transport(.commandTooLong)`. `NegativeMatrixTests`
    /// deliberately asserts that a `TransportError` reaches the caller
    /// UNCHANGED through `CardSession` and `StepInterpreter` — that is the
    /// property those tests exist to hold — and a refactor may not quietly
    /// rewrite what a caller catches.
    ///
    /// So the chain, `CardSession`, `StepInterpreter` and `EIDReader` all stay
    /// plain `throws`, because they all sit above this call. Making them typed
    /// is a deliberate API change with its own migration, not a refactor.
    func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU
}

/// A transport that wraps another transport.
///
/// Each wrapper implements exactly one piece of ISO 7816-4 plumbing that would
/// otherwise be an `if` inside every call site. Wrapping order, outermost last:
///
/// ```
/// RawTransport                    NFCISO7816Tag / test double
///   ExtendedLengthAdapter         negotiates length against capabilities
///     GetResponseWrapper          61xx GET RESPONSE
///       WrongLengthRetryWrapper   6Cxx retry with the returned length
///         SecureMessagingWrapper  installed once, after PACE succeeds
///           RecordingWrapper      logical (post-unwrap) transcripts
/// ```
///
/// Secure messaging is deliberately OUTSIDE GET RESPONSE, because the source
/// implementation ran its 61xx loop against the raw link and only then
/// unwrapped. Reversing that would change the bytes on the wire.
///
/// `Sendable` IS INHERITED FROM `CardTransport` AND IS NOT RESTATED. A wrapper
/// is a transport; a chain of them is one value the host hands across a domain
/// boundary, so a wrapper that were not sendable would sink the whole stack.
/// Four of the six wrappers here store nothing but `let base` and are therefore
/// checked, free, by the compiler.
public protocol CardTransportWrapper: CardTransport {
    var base: CardTransport { get }
}

extension CardTransportWrapper {
    public var capabilities: CardTransportCapabilities { base.capabilities }
}
