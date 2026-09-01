//
//  SecureMessagingWrapper.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Applies secure messaging to every command once PACE has installed the keys.
///
/// In the source implementation both `EIDReader.send` and `TagReader.send`
/// carried `if let sm = secureMessaging { … }` — an optional check repeated on
/// every single call, and one that could be forgotten by any new call site. As
/// a wrapper it is structurally impossible to forget: the wrapper is in the
/// chain from the moment the session is built, inert until `install` is called
/// exactly once, and every command after that point is protected.
public final class SecureMessagingWrapper: CardTransportWrapper {
    public let base: CardTransport
    private var secureMessaging: SecureMessaging?

    public init(base: CardTransport) {
        self.base = base
    }

    /// Whether secure messaging is currently established.
    public var isEstablished: Bool { secureMessaging != nil }

    /// Installs session keys. Called once, by PACE, on success.
    ///
    /// Re-installing is legitimate: PACE may be run twice in one session, first
    /// with a card access number and then, over that channel, with a PIN. The
    /// second run replaces the first channel's keys.
    public func install(_ secureMessaging: SecureMessaging) {
        self.secureMessaging = secureMessaging
    }

    /// Tears the channel down.
    public func remove() {
        secureMessaging = nil
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        guard let secureMessaging else {
            return try await base.transceive(command)
        }
        let protected = try secureMessaging.protect(apdu: command)
        let response = try await base.transceive(protected)
        return try secureMessaging.unprotect(rapdu: response)
    }
}
