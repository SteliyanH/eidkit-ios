//
//  OperationNames.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// The operation names EIDKit looks for in a profile.
///
/// These strings are part of the public contract between the library and a
/// profile author, and are identical to the ones the Android library uses.
public enum StandardOperation {
    /// Reach the card, read EF.CardAccess, and establish a secure channel.
    public static let establishSession = "establishSession"
    /// Sign a challenge with the card's signing key.
    public static let signChallenge = "signChallenge"
    /// Change the card's PIN.
    public static let changePin = "changePin"
    /// Reset a blocked PIN using the PUK.
    public static let unblockCard = "unblockCard"
    /// Read the citizen certificate and its chain.
    public static let readCertificateChain = "readCertificateChain"

    public static let all = [
        establishSession, signChallenge, changePin, unblockCard, readCertificateChain
    ]
}

/// The native operations a profile step may name.
public enum NativeOperationName {
    /// Parse the bytes read from EF.CardAccess and prepare the PACE engine.
    public static let parseCardAccess = "parseCardAccess"
    /// Run the PACE ceremony with the step's credential.
    public static let pace = "pace"
    /// Hash a challenge with the digest the negotiated PACE cipher implies.
    public static let hashChallenge = "hashChallenge"

    public static let all = [parseCardAccess, pace, hashChallenge]
}

/// The context variables EIDKit reads and writes.
public enum ContextKey {
    /// Input: the card access number, when one is used.
    public static let can = "can"
    /// Input: the PIN.
    public static let pin = "pin"
    /// Input: the PUK.
    public static let puk = "puk"
    /// Input: the replacement PIN.
    public static let newPin = "newPin"
    /// Input: the challenge to sign.
    public static let challenge = "challenge"

    /// Produced by `readBinary` over the card access file.
    public static let cardAccess = "cardAccess"
    /// Produced by `hashChallenge`.
    public static let hashedChallenge = "hashedChallenge"
    /// Produced by the signing step.
    public static let signedChallenge = "signedChallenge"
    /// Produced by reading the citizen certificate.
    public static let certificate = "certificate"
    /// Produced by reading the certificate chain file group.
    public static let certificateChain = "certificateChain"
}
