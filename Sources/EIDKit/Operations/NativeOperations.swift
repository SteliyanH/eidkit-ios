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
    static let hashChallenge: NativeOperation = { session, step, context in
        guard let handler = session.paceHandler else {
            throw CardError.paceNotSupported
        }
        let source = step.credential ?? ContextKey.challenge
        guard let challenge = context[source]?.textValue else {
            throw ProfileError.unresolvedVariable(source)
        }
        let hashed = try handler.hashChallenge(challenge, digest: context.signingDigest)
        context[step.into ?? ContextKey.hashedChallenge] = .bytes(hashed)
    }
}
