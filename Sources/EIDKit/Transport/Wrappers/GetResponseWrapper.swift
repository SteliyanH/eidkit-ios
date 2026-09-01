//
//  GetResponseWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// Handles `61 xx` by issuing GET RESPONSE until the card stops asking.
///
/// Both platforms implemented this loop inline in their send methods; this is
/// the one place it now lives (architecture §2.4 item 6).
public final class GetResponseWrapper: CardTransportWrapper {
    public let base: CardTransport

    /// GET RESPONSE, ISO 7816-4 §7.6.1. Generic to every ISO 7816 card.
    private static let getResponseInstruction: UInt8 = 0xC0

    /// The longest `61 xx` chain this wrapper will follow before giving up.
    ///
    /// Without a cap the loop below has no reason to stop: a card that keeps
    /// answering `61 xx` hangs the read forever. The cap belongs HERE rather
    /// than being left to the caller, because the library cannot assume the
    /// transport imposes a deadline of its own — CoreNFC eventually ends a
    /// stalled session, but a USB CCID reader does not, and the Android twin
    /// of this library speaks CCID.
    ///
    /// 256 is chosen to sit beyond any legitimate card: an extended-length
    /// response caps at 65,536 bytes, which even 256-byte chunks reach in 256
    /// exchanges. A card still asking after that is malfunctioning, not verbose.
    public static let defaultMaximumChainLength = 256

    private let maximumChainLength: Int

    public init(base: CardTransport,
                maximumChainLength: Int = GetResponseWrapper.defaultMaximumChainLength) {
        self.base = base
        self.maximumChainLength = maximumChainLength
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        var response = try await base.transceive(command)
        var accumulated = response.data
        var exchanges = 0

        while response.statusWord.hasMoreDataAvailable {
            guard exchanges < maximumChainLength else {
                Logger.transport.error("GET RESPONSE chain exceeded its limit; abandoning the read")
                throw TransportError.getResponseChainTooLong(exchanges: exchanges)
            }
            exchanges += 1

            let getResponse = CommandAPDU(cla: 0x00,
                                          ins: Self.getResponseInstruction,
                                          p1: 0x00,
                                          p2: 0x00,
                                          data: nil,
                                          le: Int(response.statusWord.sw2))
            response = try await base.transceive(getResponse)
            accumulated += response.data
            Logger.transport.debug(
                "GET RESPONSE: accumulated \(accumulated.count) bytes, \(response.statusWord.sw2) still indicated"
            )
        }
        return ResponseAPDU(data: accumulated, statusWord: response.statusWord)
    }
}
