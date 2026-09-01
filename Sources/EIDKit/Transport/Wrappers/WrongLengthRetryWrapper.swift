//
//  WrongLengthRetryWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// Handles `6C xx` by resending the command with the length the card asked for.
///
/// ISO 7816-4 §5.3.4 prescribes this retry. Neither source implementation did
/// it — both decoded the status word into a sentence and threw (architecture
/// §2.4 item 5). A command that already carries no Le field, or that arrived
/// pre-encoded from secure messaging, is passed through untouched.
public final class WrongLengthRetryWrapper: CardTransportWrapper {
    public let base: CardTransport

    public init(base: CardTransport) {
        self.base = base
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let response = try await base.transceive(command)
        guard response.statusWord.indicatesWrongLength,
              command.rawEncoding == nil,
              command.le != nil else {
            return response
        }
        let corrected = Int(response.statusWord.sw2)
        Logger.transport.debug("6C\(response.statusWord.sw2, format: .hex): retrying with Le \(corrected)")
        let retry = CommandAPDU(cla: command.cla,
                                ins: command.ins,
                                p1: command.p1,
                                p2: command.p2,
                                data: command.data,
                                le: corrected == 0 ? 256 : corrected)
        return try await base.transceive(retry)
    }
}
