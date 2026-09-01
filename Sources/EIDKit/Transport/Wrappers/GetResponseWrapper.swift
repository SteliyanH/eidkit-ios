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

    public init(base: CardTransport) {
        self.base = base
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        var response = try await base.transceive(command)
        var accumulated = response.data

        while response.statusWord.hasMoreDataAvailable {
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
