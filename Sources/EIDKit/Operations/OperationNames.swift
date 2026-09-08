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

    /// The operations this library RUNS FOR A CALLER and states do not write.
    ///
    /// `EIDReader` has a convenience method for each of these, and each used to
    /// carry a comment asserting the operation was harmless — "signing mutates
    /// nothing", "Reads only. Nothing to guard." A comment is not a check, and a
    /// profile that put a write into either of them reached the card with no seam
    /// a host could touch, because neither method took one.
    ///
    /// The assertion is now a LOAD-TIME REFUSAL over exactly this list
    /// (`CardProfileLoader`), and both methods now take `beforeWriting` as well,
    /// for the steps whose effect the profile decides and the library will not
    /// guess at. `establishSession` is NOT here: it is the library's own preamble
    /// rather than an operation a caller asks for, it is held to a stricter rule,
    /// and it is named separately at the check.
    ///
    /// `changePin` and `unblockCard` are not here either, and obviously so: they
    /// exist in order to write, they have carried the seam from the start, and
    /// this library never claimed otherwise about them.
    public static let libraryVouchesNothingIsWritten = [signChallenge, readCertificateChain]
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

    /// THE CONTEXT KEYS WHOSE VALUE IS A CREDENTIAL.
    ///
    /// A value stored under one of these is a password, and this is the library's
    /// own list of the names it puts one under: `EIDReader`'s four conveniences
    /// fill exactly these. It is the PROVENANCE half of transcript redaction —
    /// `StepInterpreter` registers every value it finds under one of these names
    /// with the recorder, so a `$pin` a profile places in a `pso`, an `mse` or a
    /// `generalAuthenticate` step is blanked like any other.
    ///
    /// IT IS NOT THE WHOLE LIST AT RUN TIME, AND MUST NOT BE READ AS ONE. A
    /// profile names its own credentials, and the `verify` and `pace` steps look
    /// their password up under the CREDENTIAL'S name rather than under one of
    /// these. `StepInterpreter` therefore takes the union of this list and the
    /// profile's own `credentials` keys. This constant is here so that the names
    /// this library itself writes are stated once, in the same file as the names
    /// it reads.
    public static let credentialBearing = [can, pin, puk, newPin]
}
