//
//  CardError.swift
//  EIDKit
//
//  Descended from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Enums/NFCPassportReaderError.swift. See NOTICE.
//
//  Rewritten rather than transplanted: the upstream enum carried an English
//  sentence per case and callers compared against it. The case NAMES are
//  recognisably its descendants, so the attribution stands.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Every failure the caller of an EIDKit operation can observe.
///
/// This type exists to kill a specific pattern inherited from the source
/// implementation, which decoded a status word into an English sentence and
/// then compared that sentence against a literal to decide what to do next.
/// Nothing in this library may branch on an error's text.
public enum CardError: Error, Hashable, Sendable {

    // MARK: - Credential state, mapped from status words

    /// `63 Cx` — verification failed. `attemptsLeft` is the retry counter the
    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// card reported, so `63 C0` is `wrongPin(attemptsLeft: 0)`.
    case wrongPin(attemptsLeft: Int)
    /// `69 83` — the credential is blocked and no further attempts are possible.
    case authenticationMethodBlocked
    /// `69 85` — the command is refused in the card's current state.
    case conditionsOfUseNotSatisfied
    /// `69 82` — the required security condition has not been satisfied.
    case securityStatusNotSatisfied
    /// `6A 82` — the selected file does not exist.
    case fileNotFound
    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// `63 00` — verification failed with no retry counter.
    case verificationFailed
    /// The card answered the start of PACE with the PIN by saying the PIN is
    /// SUSPENDED: one attempt is left, and the card will not spend it until the
    /// holder has proved possession of the card with the CAN.
    ///
    /// NO PIN WAS SENT. This is raised from MSE:Set AT, before any password
    /// reaches the card, so it costs nothing. Supply the CAN as well and run the
    /// operation again: a profile that establishes PACE with the CAN before the
    /// PIN resumes the PIN, and a successful PIN then resets the counter.
    ///
    /// It is NOT `wrongPin`. Reporting it as one told the holder their PIN was
    /// wrong when the card had not been asked.
    case pinSuspended

    /// A status word the loaded card profile assigns a card-specific meaning to.
    ///
    /// This is the seam that keeps card knowledge out of the library. A status
    /// word has a generic ISO 7816-4 meaning, and a card is free to give it a
    /// narrower one in some context of its own. That reinterpretation belongs
    /// to the card's profile and is never written down here — the library has
    /// no opinion about what any particular card means by anything.
    case profileDefined(name: String, statusWord: StatusWord)

    /// A status word with no mapping in either the profile or the generic table.
    case unexpectedStatusWord(StatusWord)

    // MARK: - Structure of card-supplied data

    /// A response could not be parsed as the structure the protocol requires.
    /// Raised wherever the source implementation force-unwrapped card bytes.
    case malformedResponse(reason: String)
    /// A BER-TLV length field could not be decoded.
    case cannotDecodeASN1Length
    /// A BER-TLV object was absent, or carried an unexpected tag.
    case invalidASN1Value(expectedTag: UInt8?)
    /// The card returned data that is not a well-formed certificate.
    case malformedCertificate

    // MARK: - Secure messaging

    /// DO'87' was present but not correctly formed.
    case secureMessagingDataObjectMalformed(tag: UInt8)
    /// The DO'8E' checksum did not match the locally computed MAC.
    case secureMessagingChecksumMismatch
    /// A mandatory secure-messaging data object was missing from the response.
    case secureMessagingMissingMandatoryObject
    /// A command APDU could not be wrapped for secure messaging.
    case secureMessagingWrapFailed(reason: String)

    // MARK: - Protocol engines

    /// PACE failed. `step` names the ceremony stage for diagnosis only — it is
    /// never compared against.
    case paceFailed(step: PACEStep, reason: String)
    /// EF.CardAccess advertised no PACE security info, so PACE cannot run.
    case paceNotSupported
    /// EF.CardAccess advertised a cipher this library does not implement.
    case unsupportedCipherAlgorithm(String)
    /// EF.CardAccess advertised a key-agreement algorithm this library does not implement.
    case unsupportedKeyAgreementAlgorithm(String)
    /// EF.CardAccess advertised a PACE mapping this library does not implement.
    case unsupportedMappingType(String)
    /// EF.CardAccess advertised domain parameters this library cannot resolve.
    case unsupportedDomainParameters(Int)
    /// A digest algorithm named by the card is not implemented.
    case unsupportedDigestAlgorithm(String)
    /// A key length named by the card is not usable with the named cipher.
    case unsupportedKeyLength(cipher: String, keyLength: Int)

    // MARK: - Composition

    case transport(TransportError)
    case profile(ProfileError)
    case openSSL(OpenSSLError)
}

/// The stage of the PACE ceremony a failure occurred in. Diagnostic only.
public enum PACEStep: String, Hashable, Sendable {
    case setAuthenticationTemplate
    case encryptedNonce
    case mapNonce
    case keyExchange
    case keyAgreement
    case completion
}

extension CardError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .wrongPin(let attemptsLeft):
            return "Incorrect PIN. Attempts remaining: \(attemptsLeft)."
        case .authenticationMethodBlocked:
            return "The credential is blocked."
        case .pinSuspended:
            return "The PIN is suspended. Supply the CAN and try again."
        case .conditionsOfUseNotSatisfied:
            return "Conditions of use not satisfied."
        case .securityStatusNotSatisfied:
            return "Security status not satisfied."
        case .fileNotFound:
            return "File not found."
        case .verificationFailed:
            return "Verification failed."
        case .profileDefined(let name, let statusWord):
            return "\(name) (status word \(statusWord))."
        case .unexpectedStatusWord(let statusWord):
            return "Unexpected status word \(statusWord)."
        case .malformedResponse(let reason):
            return "Malformed response from card: \(reason)."
        case .cannotDecodeASN1Length:
            return "Unable to decode a BER-TLV length field."
        case .invalidASN1Value(let expectedTag):
            if let expectedTag {
                return String(format: "Expected BER-TLV tag 0x%02X was not present.", expectedTag)
            }
            return "Invalid BER-TLV value."
        case .malformedCertificate:
            return "The certificate read from the card could not be parsed."
        case .secureMessagingDataObjectMalformed(let tag):
            return String(format: "Secure messaging data object 0x%02X is malformed.", tag)
        case .secureMessagingChecksumMismatch:
            return "Secure messaging checksum mismatch."
        case .secureMessagingMissingMandatoryObject:
            return "A mandatory secure messaging data object is missing."
        case .secureMessagingWrapFailed(let reason):
            return "Unable to apply secure messaging: \(reason)."
        case .paceFailed(let step, let reason):
            return "PACE failed at \(step.rawValue): \(reason)."
        case .paceNotSupported:
            return "The card does not advertise PACE support."
        case .unsupportedCipherAlgorithm(let name):
            return "Unsupported cipher algorithm: \(name)."
        case .unsupportedKeyAgreementAlgorithm(let name):
            return "Unsupported key agreement algorithm: \(name)."
        case .unsupportedMappingType(let name):
            return "Unsupported PACE mapping type: \(name)."
        case .unsupportedDomainParameters(let identifier):
            return "Unsupported standardised domain parameter set: \(identifier)."
        case .unsupportedDigestAlgorithm(let name):
            return "Unsupported digest algorithm: \(name)."
        case .unsupportedKeyLength(let cipher, let keyLength):
            return "Unsupported key length \(keyLength) for cipher \(cipher)."
        case .transport(let error):
            return error.errorDescription
        case .profile(let error):
            return error.errorDescription
        case .openSSL(let error):
            return error.errorDescription
        }
    }
}

// MARK: - OpenSSL

/// Failures raised by the OpenSSL-backed helpers.
public enum OpenSSLError: Error, Hashable, Sendable {
    case unableToReadCertificateFromCard(String)
    case unableToReadCertificateFromPEM(String)
    case unableToReadPublicKey(String)
    case unableToParseASN1(String)
    case unableToAllocate(String)
}

extension OpenSSLError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .unableToReadCertificateFromCard(let reason):
            return "Unable to read the certificate from the card: \(reason)."
        case .unableToReadCertificateFromPEM(let reason):
            return "Unable to read the PEM certificate: \(reason)."
        case .unableToReadPublicKey(let reason):
            return "Unable to read the public key: \(reason)."
        case .unableToParseASN1(let reason):
            return "Unable to parse ASN.1: \(reason)."
        case .unableToAllocate(let reason):
            return "OpenSSL allocation failed: \(reason)."
        }
    }
}
