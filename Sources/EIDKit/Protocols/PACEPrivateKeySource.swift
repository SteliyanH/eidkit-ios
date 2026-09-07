//
//  PACEPrivateKeySource.swift
//  EIDKit
//
//  THE SEAM THAT MAKES THE PACE CEREMONY REPLAYABLE.
//
//  spec-cite BSI TR-03110 part 3 3.2.2 and 3.2.3 — the terminal generates two
//  ephemeral key pairs during PACE: one for the nonce mapping and one over the
//  mapped domain parameters. Both private keys MUST be drawn afresh, at random,
//  for every run. That is not a detail; a PACE run with a reused or predictable
//  ephemeral key gives away the session.
//
//  WHY THIS TYPE EXISTS. Because those two keys are random, the published
//  worked example in TR-03110-3 / ICAO 9303-11 could not be driven through
//  `doPACE` at all. Every arithmetic and encoding step was pinned against the
//  document — the nonce, the mapping, the agreement, both tokens, the session
//  keys — but the ORDER the data objects are exchanged in, and the wiring
//  between the steps, was pinned by nothing. That was recorded as the single
//  largest gap in the specification corpus. This type closes it: a test can
//  supply the document's private keys and drive the real `doPACE` against a
//  scripted chip.
//
//  WHY IT IS SAFE, stated as the three things that make it so:
//
//    1. IT IS INTERNAL. `PACEHandler.privateKeySource` is not public. No
//       consumer of this package can reach it; only this module and its
//       `@testable` tests can. A seam that an application could set would be a
//       way to destroy PACE from outside the library, and this is not one.
//    2. THE DEFAULT IS THE CSPRNG, AND THE DEFAULT IS WHAT PRODUCTION USES.
//       `.random` returns nil for every role, which means "draw one" — the
//       code path is exactly the one that ran before this type existed.
//       `SpecReimplementationTests.theDefaultPrivateKeySourceDrawsFromTheCSPRNG`
//       asserts that, so the seam cannot silently become a behaviour change.
//    3. USING IT IS LOUD. Every supplied scalar is logged at error level, by
//       role, with no key material in the message. A build that somehow shipped
//       with a fixed key says so in the device log on every PACE run.
//
//  It supplies ONLY the two values the standard requires to be random. The
//  password key is NOT here and must not be: it is derived from the password by
//  a published function and is already pinned by the corpus, so there is
//  nothing about it that a seam would reveal and everything about it that a
//  seam would endanger.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// Supplies the private scalars the PACE ceremony would otherwise draw at
/// random. See the file header for why this exists and why it is internal.
struct PACEPrivateKeySource: Sendable {

    /// Which of the two random key pairs is being asked for.
    enum Role: String, Sendable {
        /// spec-cite BSI TR-03110 part 3 3.2.2 — the terminal's ephemeral key
        /// pair for the anonymous Diffie-Hellman that produces the mapping
        /// secret H.
        case mapping
        /// spec-cite BSI TR-03110 part 3 3.2.3 — the terminal's ephemeral key
        /// pair over the MAPPED domain parameters, whose public key is sent in
        /// the third GENERAL AUTHENTICATE and whose private key produces the
        /// shared secret the session keys come from.
        case keyAgreement
    }

    /// Returns the private scalar to use for `role`, as unsigned big-endian
    /// octets, or nil to draw one from the cryptographically secure random
    /// number generator. Production always returns nil.
    let scalar: @Sendable (Role) -> [UInt8]?

    /// The production source: nothing is fixed, everything is drawn at random.
    ///
    /// This is the default value of `PACEHandler.privateKeySource` and the only
    /// value anything outside the test target can cause to be used.
    static let random = PACEPrivateKeySource { _ in nil }

    /// The scalar for `role`, logging loudly if one was supplied.
    ///
    /// The message names the role and never the value. A fixed PACE ephemeral
    /// key is a total loss of the session's confidentiality, so a build that
    /// has one must be able to say so without printing it.
    func fixedScalar(for role: Role) -> [UInt8]? {
        guard let value = scalar(role) else { return nil }
        Logger.pace.error("""
            PACE is using an INJECTED \(role.rawValue, privacy: .public) private key rather than a \
            random one. This is a test path and must never be reached in production.
            """)
        return value
    }
}
