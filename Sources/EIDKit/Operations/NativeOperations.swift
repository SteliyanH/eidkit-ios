//
//  NativeOperations.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// The native operations EIDKit registers with every interpreter.
///
/// Open eCard's CardInfo files name a protocol by URI and dispatch to a
/// registered implementation; this is the same arrangement. The profile
/// declares *that* PACE runs and *with which credential*. It cannot describe
/// how, and no amount of profile editing can change the ceremony.
public enum StandardNativeOperations {

    /// Registers all of them on `interpreter`.
    public static func register(on interpreter: StepInterpreter) {
        interpreter.register(NativeOperationName.parseCardAccess, parseCardAccess)
        interpreter.register(NativeOperationName.pace, performPACE)
        interpreter.register(NativeOperationName.hashChallenge, hashChallenge)
    }

    /// Parses EF.CardAccess and prepares the PACE engine from it.
    ///
    /// Everything PACE needs — mapping, key agreement, cipher, digest, key
    /// length, domain parameters — comes from here, from the card, at runtime.
    /// The profile neither supplies nor overrides any of it.
    static let parseCardAccess: NativeOperation = { session, step, context in
        let key = step.into ?? ContextKey.cardAccess
        guard let bytes = context[key]?.bytesValue else {
            throw ProfileError.unresolvedVariable(key)
        }
        let cardAccess = try CardAccess(bytes)
        session.paceHandler = try PACEHandler(cardAccess: cardAccess, channel: session)
        Logger.profile.debug("EF.CardAccess parsed: \(cardAccess.securityInfos.count) security info(s)")
    }

    /// Runs PACE with the credential the step names.
    ///
    /// The password reference comes from the profile's credential entry; the
    /// password value comes from the operation context under the credential's
    /// own name. Running this twice in one session is how card-access-number
    /// chaining works — the second run travels inside the first run's channel.
    static let performPACE: NativeOperation = { session, step, context in
        guard let credentialName = step.credential else {
            throw ProfileError.missingRequiredField(path: "step.credential")
        }
        guard let handler = session.paceHandler else {
            throw CardError.paceNotSupported
        }
        let credential = try session.profile.credential(named: credentialName)
        guard let password = context[credentialName]?.textValue else {
            // A credential the caller did not supply is not an error: a profile
            // may offer an optional card-access-number step that is skipped
            // when no number was given.
            Logger.profile.debug("PACE step for '\(credentialName)' skipped — no value supplied")
            return
        }
        if let expected = credential.length, password.count != expected {
            throw ProfileError.invalidValue(path: "credentials.\(credentialName)",
                                            reason: "expected \(expected) characters")
        }
        try await handler.doPACE(password: password, keyReference: credential.keyReference)
        session.markCredentialEstablished(credentialName)
    }

    /// Hashes the challenge with the digest THE CALLER CHOSE.
    ///
    /// It used to be the digest implied by the negotiated PACE cipher, which is
    /// a KEY-DERIVATION rule and selects SHA-1 on the commonest configuration —
    /// for a value a qualified signing key then signs, chosen by an object
    /// identifier the card supplied. It now comes from
    /// `OperationContext.signingDigest`, which defaults to SHA-256 and cannot
    /// name SHA-1 at all. See `SigningDigest`.
    /// AND IT RECORDS WHAT IT HASHED, UNDER THE KEY IT ACTUALLY WROTE.
    ///
    /// ## THE TWO IMPLICIT DEFAULTS ON THIS LINE ARE WHY THE RECORD IS MADE HERE
    ///
    /// Both `step.credential ?? ContextKey.challenge` and
    /// `step.into ?? ContextKey.hashedChallenge` are resolved HERE and nowhere
    /// else, and a load-time scan reading the profile sees `nil` for either.
    /// That is the fifth finding in its most direct form: a SECOND
    /// `hashChallenge` step with no `into` writes `hashedChallenge` implicitly,
    /// so a scan comparing declared `into` fields — `nil` against
    /// `"hashedChallenge"` — finds no second producer of the digest and passes.
    /// With `credential: "pin"` that second step replaces the digest of the
    /// challenge with a digest of the HOLDER'S PIN, the signing command sends it,
    /// and the card signs the PIN: an offline PIN-guessing oracle handed back
    /// through `SignedChallenge.signature`.
    ///
    /// The record made here is of the EFFECTIVE source and lands under the
    /// EFFECTIVE key, because this is the line where both are decided. A second
    /// step of this kind therefore does not merely overwrite the digest — it
    /// overwrites the digest's PROVENANCE with `librarysDigest(of:
    /// callerSupplied("pin"))`, which is not what `signChallenge` may hand back,
    /// and the boundary says so with the name in the message.
    ///
    /// The digest ALGORITHM is recorded too, so a value hashed with something
    /// other than what the caller asked for is refused even though it is a digest
    /// of the right thing.
    static let hashChallenge: NativeOperation = { session, step, context in
        guard let handler = session.paceHandler else {
            throw CardError.paceNotSupported
        }
        let source = step.credential ?? ContextKey.challenge
        guard let challenge = context[source]?.textValue else {
            throw ProfileError.unresolvedVariable(source)
        }
        let hashed = try handler.hashChallenge(challenge, digest: context.signingDigest)
        context.record(.bytes(hashed),
                       forKey: step.into ?? ContextKey.hashedChallenge,
                       from: .librarysDigest(of: context.provenance(of: source),
                                             using: context.signingDigest))
    }
}
