//
//  ExtendedLengthAdapter.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Guards commands against the transport's advertised limits, and clamps an
/// extended-length Le request on a link that cannot carry one.
///
/// This is the layer that stops the card session from having to know whether it
/// is speaking over a contactless field or a USB reader.
public final class ExtendedLengthAdapter: CardTransportWrapper {
    public let base: CardTransport

    public init(base: CardTransport) {
        self.base = base
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let limits = base.capabilities

        if let body = command.data, body.count > limits.maxCommandLength {
            throw TransportError.commandTooLong(length: body.count, maximum: limits.maxCommandLength)
        }
        if command.rawEncoding == nil,
           let le = command.le,
           le > 256,
           !limits.supportsExtendedLength {
            let clamped = CommandAPDU(cla: command.cla,
                                      ins: command.ins,
                                      p1: command.p1,
                                      p2: command.p2,
                                      data: command.data,
                                      le: min(le, 256))
            return try await base.transceive(clamped)
        }
        return try await base.transceive(command)
    }
}
