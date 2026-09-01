//
//  APDU.swift
//  EIDKit
//
//  ResponseAPDU is derived from github.com/AndyQ/NFCPassportReader (MIT),
//  file Sources/NFCPassportReader/ResponseAPDU.swift. See NOTICE.
//
//  CommandAPDU is original: upstream passes CoreNFC's own NFCISO7816APDU
//  around, which cannot exist without a card and so cannot be tested.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// An ISO 7816-4 command APDU.
///
/// A command is normally described by its five logical fields. Secure messaging
/// is the exception: it produces a finished byte string, and re-deriving fields
/// from those bytes only to re-encode them would put a second encoder in the
/// path of the one byte sequence that must not change. So a command may instead
/// carry `rawEncoding`, which every transport sends verbatim.
public struct CommandAPDU: Hashable, Sendable {
    public let cla: UInt8
    public let ins: UInt8
    public let p1: UInt8
    public let p2: UInt8
    public let data: [UInt8]?

    /// The expected response length. `nil` means the command carries no Le
    /// field at all — CoreNFC spells that `-1`.
    public let le: Int?

    /// A finished command byte string, sent as-is when present.
    public let rawEncoding: [UInt8]?

    public init(cla: UInt8, ins: UInt8, p1: UInt8, p2: UInt8, data: [UInt8]? = nil, le: Int? = nil) {
        self.cla = cla
        self.ins = ins
        self.p1 = p1
        self.p2 = p2
        // CoreNFC normalises an empty command body to nil. Verified on
        // iOS 26.0: NFCISO7816APDU(… data: Data() …).data == nil. Secure
        // messaging branches on exactly this nil-ness when deciding whether to
        // build DO'87', so an empty array must not survive as "present" here or
        // every chunked read would gain a DO'87' the card never saw before.
        let body = data ?? []
        self.data = body.isEmpty ? nil : body
        self.le = le
        self.rawEncoding = nil
    }

    /// Wraps an already-encoded command, parsing its ISO 7816-4 case so that
    /// the wrappers above can inspect it. The original bytes are retained and
    /// are what actually reaches the card.
    ///
    /// The parse reproduces CoreNFC's, including the detail that a short-form
    /// `Le` of `0x00` is reported as 0 rather than 256, and an extended-form
    /// `Le` of `0x0000` as 65536. Both were measured on iOS 26.0.
    public init(rawEncoding: [UInt8]) throws(TransportError) {
        guard rawEncoding.count >= 4 else {
            throw TransportError.malformedCommand(reason: "fewer than four header bytes")
        }
        self.cla = rawEncoding[0]
        self.ins = rawEncoding[1]
        self.p1 = rawEncoding[2]
        self.p2 = rawEncoding[3]
        self.rawEncoding = rawEncoding

        var parsedData: [UInt8]?
        var parsedLe: Int?
        let total = rawEncoding.count

        if total == 4 {
            // Case 1: header only.
        } else if total == 5 {
            // Case 2S.
            parsedLe = Int(rawEncoding[4])
        } else if rawEncoding[4] != 0x00 {
            let lc = Int(rawEncoding[4])
            if total == 5 + lc {
                parsedData = [UInt8](rawEncoding[5..<5 + lc])                 // Case 3S
            } else if total == 5 + lc + 1 {
                parsedData = [UInt8](rawEncoding[5..<5 + lc])                 // Case 4S
                parsedLe = Int(rawEncoding[total - 1])
            } else {
                throw TransportError.malformedCommand(reason: "short-form length does not match body")
            }
        } else if total >= 7 {
            let extended = Int(rawEncoding[5]) << 8 | Int(rawEncoding[6])
            if total == 7 {
                parsedLe = extended == 0 ? 65536 : extended                   // Case 2E
            } else if total == 7 + extended {
                parsedData = [UInt8](rawEncoding[7..<7 + extended])           // Case 3E
            } else if total == 7 + extended + 2 {
                parsedData = extended == 0 ? nil : [UInt8](rawEncoding[7..<7 + extended])
                let tail = Int(rawEncoding[total - 2]) << 8 | Int(rawEncoding[total - 1])
                parsedLe = tail == 0 ? 65536 : tail                           // Case 4E
            } else {
                throw TransportError.malformedCommand(reason: "extended-form length does not match body")
            }
        } else {
            throw TransportError.malformedCommand(reason: "truncated extended-form command")
        }

        self.data = parsedData
        self.le = parsedLe
    }

    /// Encodes the command as ISO 7816-4 bytes.
    ///
    /// On device the CoreNFC transport does not use this: it hands the logical
    /// fields to `NFCISO7816APDU` and lets CoreNFC encode, which is exactly
    /// what the source implementation did, so the bytes on the wire are
    /// unchanged. This encoder exists for the mock, recording and replay
    /// transports, and is covered by its own tests.
    public func serialize() throws(TransportError) -> [UInt8] {
        if let rawEncoding {
            return rawEncoding
        }
        var out: [UInt8] = [cla, ins, p1, p2]
        let body = data ?? []
        let wantsExtended = body.count > 255 || (le ?? 0) > 256

        if !body.isEmpty {
            if wantsExtended {
                guard body.count <= 0xFFFF else {
                    throw TransportError.commandTooLong(length: body.count, maximum: 0xFFFF)
                }
                out += [0x00, UInt8(truncatingIfNeeded: body.count >> 8), UInt8(truncatingIfNeeded: body.count)]
            } else {
                out += [UInt8(body.count)]
            }
            out += body
        }

        if let le {
            if wantsExtended {
                if body.isEmpty {
                    out += [0x00]
                }
                let value = (le >= 65536) ? 0 : le
                out += [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
            } else {
                out += [UInt8(truncatingIfNeeded: le == 256 ? 0 : le)]
            }
        }
        return out
    }
}

/// An ISO 7816-4 response APDU: a data field and a status word.
public struct ResponseAPDU: Hashable, Sendable {
    public var data: [UInt8]
    public var statusWord: StatusWord

    public init(data: [UInt8], statusWord: StatusWord) {
        self.data = data
        self.statusWord = statusWord
    }

    public init(data: [UInt8], sw1: UInt8, sw2: UInt8) {
        self.init(data: data, statusWord: StatusWord(sw1: sw1, sw2: sw2))
    }

    /// Splits a raw response, whose last two bytes are the status word.
    public init(rawEncoding: [UInt8]) throws(TransportError) {
        guard rawEncoding.count >= 2 else {
            throw TransportError.truncatedResponse(byteCount: rawEncoding.count)
        }
        self.data = [UInt8](rawEncoding.dropLast(2))
        self.statusWord = StatusWord(sw1: rawEncoding[rawEncoding.count - 2],
                                     sw2: rawEncoding[rawEncoding.count - 1])
    }

    public var sw1: UInt8 { statusWord.sw1 }
    public var sw2: UInt8 { statusWord.sw2 }

    /// The data field followed by the status word — the form secure messaging
    /// verification operates on.
    public var rawEncoding: [UInt8] { data + [statusWord.sw1, statusWord.sw2] }
}
