//
//  CardTransportChain.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Assembles the decorator stack over a raw transport.
///
/// Built once, at session start. The secure messaging wrapper is present from
/// the beginning and inert until PACE installs keys into it, which is what
/// makes "protect every command after PACE" a structural property rather than a
/// convention every call site has to remember.
public struct CardTransportChain {
    /// The outermost transport — what the card session talks to.
    public let transport: CardTransport
    /// The secure messaging stage, retained so PACE can install keys.
    public let secureMessaging: SecureMessagingWrapper
    /// The recording stage, present only when recording was requested.
    public let recorder: RecordingWrapper?

    /// - Parameters:
    ///   - raw: the physical transport.
    ///   - recording: capture a transcript of logical exchanges. Transcripts
    ///     from a real card must never be committed to this repository.
    ///   - logging: emit per-exchange debug logs. Command bodies are not logged.
    public init(raw: CardTransport, recording: Bool = false, logging: Bool = true) {
        let extended = ExtendedLengthAdapter(base: raw)
        let getResponse = GetResponseWrapper(base: extended)
        let wrongLength = WrongLengthRetryWrapper(base: getResponse)
        let secureMessaging = SecureMessagingWrapper(base: wrongLength)
        self.secureMessaging = secureMessaging

        var top: CardTransport = secureMessaging
        if logging {
            top = LoggingWrapper(base: top)
        }
        if recording {
            let recorder = RecordingWrapper(base: top)
            self.recorder = recorder
            top = recorder
        } else {
            self.recorder = nil
        }
        self.transport = top
    }
}
