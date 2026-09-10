//
//  EIDReader.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// The result of signing a challenge.
public struct SignedChallenge: Hashable, Sendable {
    /// The signature bytes the card produced.
    public let signature: [UInt8]
    /// The citizen certificate, DER encoded.
    public let certificate: [UInt8]
    /// The certificate chain, DER encoded, in the order the profile lists it.
    public let certificateChain: [[UInt8]]

    public init(signature: [UInt8], certificate: [UInt8], certificateChain: [[UInt8]]) {
        self.signature = signature
        self.certificate = certificate
        self.certificateChain = certificateChain
    }

    public var signatureBase64: String { Data(signature).base64EncodedString() }
    public var certificateBase64: String { Data(certificate).base64EncodedString() }
    public var certificateChainBase64: [String] { certificateChain.map { Data($0).base64EncodedString() } }
}

/// A certificate and its chain, as read from the card.
public struct CertificateChain: Hashable, Sendable {
    public let certificate: [UInt8]
    public let chain: [[UInt8]]

    public init(certificate: [UInt8], chain: [[UInt8]]) {
        self.certificate = certificate
        self.chain = chain
    }

    public var certificateBase64: String { Data(certificate).base64EncodedString() }
    public var chainBase64: [String] { chain.map { Data($0).base64EncodedString() } }
}

/// Layer 4: the public API.
///
/// Every operation follows the same shape — connect, run the profile's
/// `establishSession`, run the named operation, read the results out of the
/// context. The card-specific part of each is entirely in the profile.
///
/// `Sendable`, AND CHECKED. This is the type a host holds — in a view model, a
/// coordinator, a property — and then calls from a `Task`. Stopping the
/// sendable chain one layer below it would have left the host with the same
/// `sending`-parameter error the API defect produced in the first place, just
/// at a different line. Nothing is asserted to get here: every stored property
/// is a `let` of a sendable type, which is true only because `CardProfile` is a
/// sendable value and `CardConnection` now refines `Sendable`.
public final class EIDReader: Sendable {
    private let profile: CardProfile
    private let connection: CardConnection

    /// - Parameters:
    ///   - profile: the card description. Supplied by the host from its own
    ///     bundle; the library ships none and fetches none.
    ///   - connection: how to reach a card. `DirectCardConnection` over a
    ///     transport the caller already holds — an `NFCCardTransport` built
    ///     from a tag the host's own `NFCTagReaderSession` detected, or a stub
    ///     in a test. The library does not own a reader session; see
    ///     `docs/HOST-NFC-SESSION.md`.
    ///
    /// THERE IS NO `recordTranscripts:` ANY MORE, AND ITS REMOVAL IS A FIX
    /// RATHER THAN A TIDY-UP. It switched a `RecordingWrapper` into the chain,
    /// and `EIDReader` exposed no accessor for the transcript — so the flag
    /// produced nothing a caller could read and, because the recorder sits ABOVE
    /// secure messaging, captured the PIN and the new PIN in the clear on the
    /// way past. It could only cost; it could not pay. A host that genuinely
    /// wants a transcript builds `CardSession(profile:transport:recording:)`
    /// itself and holds the chain, which is where the recorder is reachable.
    public init(profile: CardProfile, connection: CardConnection) {
        self.profile = profile
        self.connection = connection
    }

    // MARK: - Operations

    /// Signs `challenge` with the card's signing key.
    ///
    /// - Parameters:
    ///   - challenge: the challenge text. The signature is over `digest` of its
    ///     UTF-8 octets, exactly as passed: nothing is prepended and this
    ///     library constructs no DigestInfo.
    ///   - pin: the PIN.
    ///   - can: the card access number, when the card requires one before the
    ///     PIN. The two PACE runs chain: the second travels inside the first.
    ///   - keyType: which signing key to use.
    ///
    ///     THIS IS A PARAMETER BECAUSE IT MUST BE. The source implementation
    ///     hard-coded RSA at both of its call sites, behind an enum whose raw
    ///     value was the card's key reference byte. A card that shipped
    ///     elliptic-curve keys would have failed with no diagnosis.
    ///   - digest: what the signature is OVER, and it is a parameter for the
    ///     same kind of reason `keyType` is.
    ///
    ///     THIS USED TO COME FROM THE CARD. The digest was derived from the PACE
    ///     cipher through ICAO 9303-11 §9.7.1 — a KEY-DERIVATION rule, where
    ///     SHA-1 is correct — and on the commonest configuration in the field
    ///     that rule selects SHA-1. So a qualified signing key was signing a
    ///     SHA-1 digest, chosen by an object identifier read out of
    ///     EF.CardAccess, which is the untrusted peer. It defaults to SHA-256
    ///     and `SigningDigest` has no SHA-1 case, so the floor is the type.
    ///
    ///     THAT FLOOR IS ONLY HALF OF ONE, AND THE OTHER HALF IS AT LOAD. The
    ///     type fixes what a caller may ASK for; it cannot fix what the card is
    ///     SENT, because that is the profile's step list. `CardProfileLoader`
    ///     therefore refuses a `signChallenge` that does not hash the challenge
    ///     and send exactly what it hashed.
    ///   - beforeWriting: an optional check, run inside the card session
    ///     immediately before the first step this library cannot promise leaves
    ///     the card as it found it, and allowed to abandon the operation.
    ///
    ///     THIS PARAMETER USED NOT TO EXIST, AND THE COMMENT IN ITS PLACE READ
    ///     "NO PRE-WRITE CHECK, AND NOT BY OVERSIGHT: signing mutates nothing."
    ///     That is an assertion about a step list the PROFILE writes, made by the
    ///     library that runs it. Half of it is now a checked claim — a known write
    ///     in this operation is refused at load — and the half that is not
    ///     decidable is this parameter. A signing ceremony reaches MANAGE SECURITY
    ///     ENVIRONMENT and PERFORM SECURITY OPERATION with parameters the profile
    ///     chose, and this library will not say what those do.
    ///
    ///     It is handed the same snapshot `changePin` gets, which for a profile
    ///     that reads the certificate before signing means the certificate is
    ///     already in it. Omitting it costs a caller nothing and changes nothing.
    ///     Supplying it for a profile whose `signChallenge` is decidably inert
    ///     from end to end is `ProfileError.noWriteStepToGuard`, before the
    ///     connection is taken.
    public func signChallenge(challenge: String,
                              pin: String,
                              can: String? = nil,
                              keyType: CardKeyType,
                              digest: SigningDigest = .default,
                              beforeWriting: PreWriteCheck? = nil) async throws -> SignedChallenge {
        var context = OperationContext(keyType: keyType,
                                       values: [
                                           ContextKey.pin: .text(pin),
                                           ContextKey.challenge: .text(challenge)
                                       ],
                                       signingDigest: digest)
        if let can {
            context[ContextKey.can] = .text(can)
        }
        try await run(operation: StandardOperation.signChallenge,
                      context: &context,
                      beforeWriting: beforeWriting)

        // THE GUARANTEE IS MADE HERE, SO IT IS CHECKED HERE, OUT OF WHAT RAN.
        //
        // Five reviews improved a load-time SCAN of the step list and each one
        // was evaded by something the scan could not see: an implicit `into`, a
        // dotted name that resolves against profile metadata, a second PERFORM
        // SECURITY OPERATION the profile parameterises. Those are runtime facts,
        // so this is where they are facts. The load-time refusals STAY — they
        // fail earlier, more cheaply, and without a card — and this is what they
        // could never be: evidence rather than prediction.
        //
        // IT CANNOT UN-ASK THE CARD. By the time this runs the card has already
        // done whatever the profile told it to; what this prevents is the CALLER
        // RECEIVING those octets under a promise this library cannot keep. That
        // is the correct division: the load refusal stops the ceremony from ever
        // being run, and this stops its result from ever being believed.
        let signature = try context.signatureThisLibraryCanVouchFor(digest: digest)
        return SignedChallenge(
            signature: signature,
            certificate: try context.cardFileValueThisLibraryCanVouchFor(
                forKey: ContextKey.certificate)?.bytesValue ?? [],
            certificateChain: try context.cardFileValueThisLibraryCanVouchFor(
                forKey: ContextKey.certificateChain)?.groupsValue ?? []
        )
    }

    /// Changes the card's PIN.
    ///
    /// - Parameter beforeWriting: an optional check, run INSIDE the card session,
    ///   immediately before the command that replaces the PIN is sent, and
    ///   allowed to abandon the operation.
    ///
    ///   THIS IS THE ANSWER TO A REAL GAP. Both applications this library is
    ///   extracted from read the certificate off the card, compared an identifier
    ///   in it against the signed-in user, and refused to change the PIN when the
    ///   two did not match. Without this parameter a host migrating here either
    ///   loses that check or rebuilds the whole operation out of `run`.
    ///
    ///   It is handed a snapshot of the operation context, so the certificate a
    ///   profile has read by that point is
    ///   `context[ContextKey.certificate]?.bytesValue`. Throwing ABANDONS THE
    ///   OPERATION AND SENDS NO WRITE COMMAND — the step is never dispatched, so
    ///   the card never sees it — and the error reaches the caller unchanged.
    ///
    ///   Supplying it for a profile whose `changePin` writes nothing is
    ///   `ProfileError.noWriteStepToGuard`, raised before the connection is taken.
    ///   Omitting it costs a host nothing.
    public func changePin(oldPin: String,
                          newPin: String,
                          can: String? = nil,
                          beforeWriting: PreWriteCheck? = nil) async throws {
        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.pin: .text(oldPin),
            ContextKey.newPin: .text(newPin)
        ])
        if let can {
            context[ContextKey.can] = .text(can)
        }
        try await run(operation: StandardOperation.changePin,
                      context: &context,
                      beforeWriting: beforeWriting)
    }

    /// Resets a blocked PIN using the PUK.
    ///
    /// - Parameter newPin: THE REPLACEMENT PIN, SUPPLIED BY THE CALLER. The
    ///   source implementation wrote a fixed literal into the card here, so
    ///   every unblocked card in the field ended up with the same PIN.
    /// - Parameter beforeWriting: the same seam `changePin` carries, and it is
    ///   here because THIS OPERATION SHARES THE GAP AND SHARES IT MORE ACUTELY.
    ///   `changePin` at least proves the caller knew the old PIN. An unblock
    ///   proves nothing about whose card is against the reader — the PIN is
    ///   blocked, so no PIN was presented — and it ends with a PIN of the
    ///   caller's choosing stored on it. If a host has a reason to check the
    ///   holder before a PIN is written, it has a stronger reason here.
    public func unblockCard(puk: String,
                            newPin: String,
                            can: String,
                            beforeWriting: PreWriteCheck? = nil) async throws {
        var context = OperationContext(keyType: .rsa, values: [
            ContextKey.puk: .text(puk),
            ContextKey.newPin: .text(newPin),
            ContextKey.can: .text(can)
        ])
        try await run(operation: StandardOperation.unblockCard,
                      context: &context,
                      beforeWriting: beforeWriting)
    }

    /// Reads the citizen certificate and its chain.
    ///
    /// - Parameter beforeWriting: the same seam every other operation carries, and
    ///   it is here for the same reason it is on `signChallenge`. The comment it
    ///   replaces read "Reads only, and hands back what it read. Nothing to
    ///   guard." — a statement about a step list the PROFILE writes. A known write
    ///   here is now refused at load; what is left is the steps whose effect the
    ///   profile decides, and this is how a host stops one.
    ///
    ///   FOR A PROFILE WHOSE `readCertificateChain` GENUINELY IS NOTHING BUT
    ///   READS, SUPPLYING THIS IS `ProfileError.noWriteStepToGuard`, and that is
    ///   the correct answer rather than an awkward one: the library is telling the
    ///   caller, truthfully and before the card is reached, that there was nothing
    ///   here to stop.
    public func readCertificateChain(pin: String,
                                     can: String? = nil,
                                     beforeWriting: PreWriteCheck? = nil) async throws -> CertificateChain {
        var context = OperationContext(keyType: .rsa, values: [ContextKey.pin: .text(pin)])
        if let can {
            context[ContextKey.can] = .text(can)
        }
        try await run(operation: StandardOperation.readCertificateChain,
                      context: &context,
                      beforeWriting: beforeWriting)
        // THE SAME MECHANISM, AT LOWER STAKES, AND IT COST NOTHING TO EXTEND.
        // This operation has the shape `signChallenge` had: its documentation
        // says it reads the certificate off the card, and what it returns is
        // whatever the profile left under that key — which a `pso`, a
        // `generalAuthenticate` or a host's native operation may equally have
        // written. `ValueProvenance` already knows which, so it is asked.
        guard let certificate = try context.cardFileValueThisLibraryCanVouchFor(
            forKey: ContextKey.certificate)?.bytesValue else {
            throw ProfileError.unresolvedVariable(ContextKey.certificate)
        }
        return CertificateChain(
            certificate: certificate,
            chain: try context.cardFileValueThisLibraryCanVouchFor(
                forKey: ContextKey.certificateChain)?.groupsValue ?? []
        )
    }

    /// Runs an operation the profile defines but this library has no named
    /// method for. The extension point for cards that do more than these four.
    ///
    /// ## THE CONTEXT IS `inout` HERE AND THE TWIN'S `run` RETURNS ONE — NOT A DRIFT, AND NOT TO BE "FIXED"
    ///
    /// This repository mirrors the twin name for name, so a future reader WILL
    /// meet a Kotlin `run` that takes a `context` parameter and RETURNS an
    /// `OperationContext` beside this `inout`, and will reach for the tidy-up.
    /// Read this first.
    ///
    /// **WHAT IS MIRRORED IS THE GUARANTEE, AND IT IS IDENTICAL ON BOTH
    /// PLATFORMS:** the interpreter never writes into an object the host can
    /// observe, so a host reading its own context WHILE `run` is suspended
    /// cannot see a partial state. That is impossible by CONSTRUCTION on both
    /// sides rather than requested in prose on either. The shapes differ
    /// because the idioms differ, and each side uses the one its language
    /// actually enforces:
    ///
    ///  * **SWIFT — this declaration.** `OperationContext` is a `Sendable`
    ///    VALUE. `inout` gives this call exclusive access to the caller's
    ///    variable for its whole duration, CHECKED BY THE COMPILER: a
    ///    concurrent access does not compile, and when the call returns the
    ///    caller's own variable holds the results. A return value would add
    ///    nothing the exclusivity rule does not already give.
    ///  * **KOTLIN — the twin.** `OperationContext` is a mutable CLASS and the
    ///    JVM has no exclusivity checking, so a parameter there is a shared
    ///    reference, and the twin's `run` used to write into the HOST'S OWN
    ///    OBJECT — a genuine data race while `run` was suspended, with no
    ///    annotation in the language that could name it. The twin therefore
    ///    SNAPSHOTS the context it is given — provenance map and kept-answer
    ///    ledger included, so its runtime signing refusals keep working — runs
    ///    against the copy, and returns it. The caller's object is never
    ///    written.
    ///
    /// Giving Swift a return it does not need, or Kotlin an `inout` it does
    /// not have, would delete the property both shapes exist to provide.
    /// Recorded in §1.1 and §6 of `docs/API-NAMES.md` on both platforms, and
    /// on both `run` declarations, for exactly that reason.
    ///
    /// - Parameter beforeWriting: the same seam every named convenience carries.
    ///   It is offered here so that a profile-defined operation this library has
    ///   never heard of gets the check on the same terms as the ones it has —
    ///   otherwise the escape hatch a host reaches for would be the one place the
    ///   check is unavailable, which is exactly backwards.
    ///
    ///   AND THIS IS ALSO WHERE THE CLAIMS THE LOADER MAKES STOP. The refusals
    ///   `CardProfileLoader` applies to `signChallenge` and `readCertificateChain`
    ///   bind those NAMES, because that is where this library's own conveniences
    ///   make a promise. An operation of the profile's own naming carries no such
    ///   promise, so it gets no such refusal — and it gets this barrier instead,
    ///   which is the whole of the trade.
    public func run(operationNamed name: String,
                    context: inout OperationContext,
                    beforeWriting: PreWriteCheck? = nil) async throws {
        try await run(operation: name, context: &context, beforeWriting: beforeWriting)
    }

    // MARK: - Private

    private func run(operation name: String,
                     context: inout OperationContext,
                     beforeWriting: PreWriteCheck?) async throws {
        // Fail before touching the card if the profile cannot do this at all.
        _ = try profile.operation(named: StandardOperation.establishSession)
        let operation = try profile.operation(named: name)

        // AND FAIL HERE TOO IF THE CHECK COULD NEVER RUN. A caller that supplies
        // a pre-write check for an operation that writes nothing believes it is
        // guarding something. Letting the operation proceed would leave that
        // belief intact and unearned, so it is refused before the connection is
        // taken and the card is never reached. `StepInterpreter` repeats the
        // check for an interpreter driven directly; the two answer to different
        // owners and neither is redundant.
        if beforeWriting != nil, !operation.steps.contains(where: { $0.kind.mayMutateCard }) {
            throw ProfileError.noWriteStepToGuard(operation: name)
        }

        var capturedContext = context
        try await connection.withTransport { transport in
            let session = CardSession(profile: profile, transport: transport)
            let interpreter = StepInterpreter(session: session)
            StandardNativeOperations.register(on: interpreter)

            connection.report(.establishingSecureChannel)
            // NO CHECK ON `establishSession`. It is the library's own preamble,
            // it is the same for every operation, and nothing it can read has
            // been read yet. The seam belongs to the operation the caller asked
            // for.
            try await interpreter.run(operationNamed: StandardOperation.establishSession,
                                      context: &capturedContext)
            connection.report(.running(operation: name))
            try await interpreter.run(operationNamed: name,
                                      context: &capturedContext,
                                      beforeWriting: beforeWriting)
        }
        context = capturedContext
    }
}
