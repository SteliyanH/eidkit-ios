//
//  LoggingWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// Logs each exchange at debug level.
///
/// Command data is NOT logged. A command APDU on this stack can carry a PIN, a
/// PUK or a CAN in clear before secure messaging is established, and OSLog
/// debug output is readable by anyone with the device attached.
public final class LoggingWrapper: CardTransportWrapper {
    public let base: CardTransport

    public init(base: CardTransport) {
        self.base = base
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        Logger.transport.debug("""
            -> CLA \(command.cla, format: .hex) INS \(command.ins, format: .hex) \
            P1 \(command.p1, format: .hex) P2 \(command.p2, format: .hex) \
            Lc \(command.data?.count ?? 0) Le \(command.le ?? -1)
            """)
        do {
            let response = try await base.transceive(command)
            Logger.transport.debug("<- \(response.data.count) bytes, SW \(response.statusWord.hexString)")
            return response
        } catch {
            Logger.transport.error("<- failed: \(error.localizedDescription)")
            throw error
        }
    }
}
