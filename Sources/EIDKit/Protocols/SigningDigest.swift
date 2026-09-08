//
//  SigningDigest.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// The digest a challenge is hashed with BEFORE the card's signing key signs it.
///
/// ## WHY THIS TYPE EXISTS, AND WHAT IT REPLACED
///
/// `hashChallenge` used to derive this digest from the PACE cipher, through
/// `inferDigestAlgorithmFromCipherAlgorithmForKeyDerivation`. That rule is
/// ICAO 9303-11 §9.7.1 and it is a KEY-DERIVATION rule: SHA-1 for Triple-DES
/// and for AES-128, SHA-256 above. SHA-1 is entirely correct there — the
/// derivation takes the leading octets of a digest of a shared secret, and
/// collision resistance is not what it needs.
///
/// It is not correct HERE. The value this digest produces is signed by a
/// QUALIFIED SIGNING KEY, where a collision is a second document with the same
/// signature. On the commonest configuration in the field — Triple-DES, or
/// AES-128 — the rule selected SHA-1, so a host's signature was over a SHA-1
/// digest and the host had no way to know.
///
/// **And the OID that drove it comes from EF.CardAccess, which is the untrusted
/// peer.** The card chose the digest its own signature would be checked against.
///
/// ## THE FLOOR IS THE TYPE, NOT A CHECK
///
/// There is no `sha1` case and there will not be one. A floor enforced by a
/// runtime rejection can be argued around, worked around by a spelling, or
/// simply not reached; a floor enforced by the absence of a case cannot be
/// expressed at all. `SigningDigest` is what a caller may ask for, and SHA-1 is
/// not among the things a caller may ask for.
///
/// ## WHAT A HOST'S SIGNATURE IS OVER
///
/// The card signs the digest, selected here, of the UTF-8 octets of the
/// challenge string exactly as the host passed it. Nothing is prepended, no
/// DigestInfo is constructed by this library, and no encoding is applied to the
/// challenge first. A verifier must compute the same digest over the same
/// octets.
///
/// ## WHY IT IS A PARAMETER AND NOT A PROFILE FIELD
///
/// A card profile describes the CARD. The digest a signature is over is the
/// HOST's policy — it is what the host's own verifier will check — and it is
/// also the thing this whole type exists to take out of the hands of untrusted
/// input. Putting it in the profile would hand it back to a file the library
/// treats as data.
public enum SigningDigest: String, Hashable, Sendable, CaseIterable {
    case sha256
    case sha384
    case sha512

    /// The digest a caller gets when it expresses no preference.
    public static let `default` = SigningDigest.sha256

    /// The specification spelling this digest is known by, as
    /// `SecureMessagingSessionKeyGenerator.getHash(algo:dataElements:)` takes
    /// it.
    public var specName: String {
        switch self {
        case .sha256: return "SHA256"
        case .sha384: return "SHA384"
        case .sha512: return "SHA512"
        }
    }

    /// The hashing primitive, so nothing has to resolve the name twice.
    var hashAlgorithm: HashAlgorithm {
        switch self {
        case .sha256: return .sha256
        case .sha384: return .sha384
        case .sha512: return .sha512
        }
    }
}
