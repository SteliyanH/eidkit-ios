//
//  TransportError.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Failures originating below the card session — the physical link, the APDU
/// encoding, or a transport capability the caller asked to exceed.
public enum TransportError: Error, Hashable, Sendable {
    /// No transport has been connected, or the connection was never established.
    case notConnected
    /// The link dropped mid-exchange (card moved out of the field, reader unplugged).
    case connectionLost
    /// The reader hardware or OS refused the exchange.
    case communicationFailed
    /// More than one card was presented to the reader.
    case moreThanOneCardFound
    /// The presented card does not speak ISO 7816.
    case unsupportedCard
    /// The command exceeds what this transport can carry and cannot be chunked.
    case commandTooLong(length: Int, maximum: Int)
    /// A response APDU was shorter than the two mandatory status bytes.
    case truncatedResponse(byteCount: Int)
    /// The command APDU could not be encoded as ISO 7816-4 bytes.
    case malformedCommand(reason: String)
    /// The user dismissed the system reader sheet.
    case cancelled
    /// Contactless reading is unavailable on this device or in this build.
    case readingUnavailable
    /// The card kept answering `61 xx` past the wrapper's chain limit.
    case getResponseChainTooLong(exchanges: Int)
    /// A session is already open on this connection and a second was requested.
    case sessionAlreadyInProgress
}

extension TransportError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notConnected:
            return "No card transport is connected."
        case .connectionLost:
            return "The connection to the card was lost."
        case .communicationFailed:
            return "Communication with the card failed."
        case .moreThanOneCardFound:
            return "More than one card was detected."
        case .unsupportedCard:
            return "The detected card does not support ISO 7816."
        case .commandTooLong(let length, let maximum):
            return "Command of \(length) bytes exceeds the transport maximum of \(maximum) bytes."
        case .truncatedResponse(let byteCount):
            return "Response of \(byteCount) bytes is shorter than a status word."
        case .malformedCommand(let reason):
            return "Command APDU could not be encoded: \(reason)."
        case .cancelled:
            return "The card session was cancelled."
        case .getResponseChainTooLong(let exchanges):
            return "The card kept requesting further reads after \(exchanges) exchanges."
        case .readingUnavailable:
            return "Contactless card reading is not available on this device."
        case .sessionAlreadyInProgress:
            return "A card session is already in progress on this connection."
        }
    }
}
