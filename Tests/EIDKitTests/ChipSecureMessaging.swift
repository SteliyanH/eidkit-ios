//
//  ChipSecureMessaging.swift
//  EIDKitTests
//
//  PART OF THE SIMULATED CARD. See SimulatedCard.swift for the whole argument:
//  what this thing is, what it proves, what it deliberately does not prove, and
//  why it carries no card value.
//
//  ONE DIVERGENCE FROM THE TWIN'S FILE LAYOUT, and it is layout only. The
//  Android original holds `SimulatedCard`, `PACEChip` and `ChipSecureMessaging`
//  in one file; Swift's own convention here is one type per file and
//  `.swiftlint.yml` enforces a 600-line ceiling that the ported comments
//  exceed. THE TYPE NAMES ARE IDENTICAL, which is what docs/API-NAMES.md binds.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
@testable import EIDKit

// MARK: - Secure messaging, from the card's side

/// SECURE MESSAGING FROM THE CARD'S SIDE — the inverse of the library's,
/// written against the same clauses rather than over the library's code.
///
/// `SecureMessaging` protects commands and unprotects responses, because that
/// is the TERMINAL'S half. A card does the other half, and there is no way to
/// exercise the terminal's half end to end without something that performs it.
/// This does.
///
/// spec-cite ICAO Doc 9303 part 11 9.8 — the whole of secure messaging, which
/// is what this performs from the other side.
///
/// IT IS EVIDENCE PRECISELY BECAUSE IT IS THE OTHER DIRECTION. A test that used
/// `SecureMessaging` to check `SecureMessaging` would be the
/// symmetric-agreement shape war-council.yaml names — two implementations
/// computing the same wrong answer and agreeing. This recomputes the checksum
/// from the clause and REFUSES a command whose checksum does not verify, so a
/// terminal that authenticated the wrong octets, or advanced its counter at the
/// wrong moment, cannot get past it.
final class ChipSecureMessaging {

    private let ksenc: [UInt8]
    private let ksmac: [UInt8]
    private var ssc: [UInt8]

    init(encryptionKey: [UInt8], checksumKey: [UInt8]) {
        self.ksenc = encryptionKey
        self.ksmac = checksumKey
        self.ssc = [UInt8](repeating: 0, count: Self.blockSize)
    }

    /// Verifies and opens a protected command.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.3 and 9.8.5.1 — the checksum covers
    /// the send sequence counter, the masked and padded header, DO'87' and
    /// DO'97', the whole concatenation padded again.
    func unprotectCommand(_ command: CommandAPDU) throws -> CommandAPDU {
        advance()
        let body = command.data ?? []
        let header = pad([command.cla, command.ins, command.p1, command.p2], blockSize: Self.blockSize)

        let do87 = try Self.objectAt(body, tag: Self.tagDO87)
        let do97 = try Self.objectAt(body, tag: Self.tagDO97)
        guard let do8e = try Self.objectAt(body, tag: Self.tagDO8E) else {
            throw SimulatedCardFault.protectedCommandCarriesNoChecksum
        }

        let authenticated = pad(ssc + header + (do87 ?? []) + (do97 ?? []), blockSize: Self.blockSize)
        let computed = mac(algorithm: .aes, key: ksmac, msg: authenticated)
        guard computed.count >= Self.checksumLength else {
            throw SimulatedCardFault.terminalCommandChecksumDoesNotVerify
        }
        guard constantTimeEquals([UInt8](computed[0..<Self.checksumLength]), try Self.valueOf(do8e)) else {
            throw SimulatedCardFault.terminalCommandChecksumDoesNotVerify
        }

        var data: [UInt8]?
        if let do87 {
            // spec-cite ICAO Doc 9303 part 11 9.8.4 — the value of DO'87' opens
            // with the padding-content indicator, which is not part of the
            // cryptogram.
            let value = try Self.valueOf(do87)
            data = try unpad(aesDecrypt(key: ksenc,
                                        message: [UInt8](value.dropFirst()),
                                        iv: initialisationVector()))
        }
        return CommandAPDU(
            // spec-cite ICAO Doc 9303 part 11 9.8.5.1 — bits b4 and b3 of the
            // class byte signal secure messaging, and are cleared to recover the
            // command the terminal meant.
            cla: command.cla & ~Self.secureMessagingClassBits,
            ins: command.ins,
            p1: command.p1,
            p2: command.p2,
            data: data,
            le: try do97.map { try Self.decodeExpectedLength(try Self.valueOf($0)) }
        )
    }

    /// spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response carries
    /// an optional DO'87', a mandatory DO'99' and a mandatory DO'8E'. Its OUTER
    /// status word reports the secure messaging outcome, never the command's.
    func protectResponse(_ response: ResponseAPDU) throws -> ResponseAPDU {
        advance()
        var do87: [UInt8] = []
        if !response.data.isEmpty {
            // spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content
            // indicator opens the value of DO'87'.
            let cryptogram = aesEncrypt(key: ksenc,
                                        message: pad(response.data, blockSize: Self.blockSize),
                                        iv: initialisationVector())
            do87 = wrapDO(b: Self.tagDO87, arr: [Self.paddingContentIndicator] + cryptogram)
        }
        let do99 = wrapDO(b: Self.tagDO99, arr: [response.sw1, response.sw2])
        let checksum = mac(algorithm: .aes, key: ksmac, msg: pad(ssc + do87 + do99, blockSize: Self.blockSize))
        guard checksum.count >= Self.checksumLength else {
            throw SimulatedCardFault.chipArithmeticFailed("no response checksum")
        }
        let do8e = wrapDO(b: Self.tagDO8E, arr: [UInt8](checksum[0..<Self.checksumLength]))
        return ResponseAPDU(data: do87 + do99 + do8e, statusWord: .success)
    }

    /// spec-cite ICAO Doc 9303 part 11 9.8.7 — the counter advances before every
    /// command and before every response, carrying across its FULL width.
    private func advance() {
        for index in stride(from: ssc.count - 1, through: 0, by: -1) {
            let (sum, carried) = ssc[index].addingReportingOverflow(1)
            ssc[index] = sum
            if !carried { break }
        }
    }

    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the AES initialisation vector.
    private func initialisationVector() -> [UInt8] {
        aesECBEncrypt(key: ksenc, message: ssc)
    }

    /// The whole data object carrying `tag`, tag and length included, or nil.
    private static func objectAt(_ body: [UInt8], tag: UInt8) throws -> [UInt8]? {
        var index = 0
        while index < body.count {
            let here = body[index]
            let (length, fieldSize) = try asn1Length([UInt8](body[(index + 1)...]))
            let end = index + 1 + fieldSize + length
            guard end <= body.count else { return nil }
            if here == tag {
                return [UInt8](body[index..<end])
            }
            index = end
        }
        return nil
    }

    private static func valueOf(_ dataObject: [UInt8]) throws -> [UInt8] {
        let (length, fieldSize) = try asn1Length([UInt8](dataObject.dropFirst()))
        return [UInt8](dataObject[(1 + fieldSize)..<(1 + fieldSize + length)])
    }

    /// spec-cite ISO/IEC 7816-4 5.1 — a one-octet Le of zero means 256 and a
    /// two-octet one of zero means 65536.
    private static func decodeExpectedLength(_ encoded: [UInt8]) throws -> Int {
        switch encoded.count {
        case 1:
            return encoded[0] == 0 ? shortExpectedLengthCeiling : Int(encoded[0])
        case 2:
            let value = Int(encoded[0]) << 8 | Int(encoded[1])
            return value == 0 ? extendedExpectedLengthCeiling : value
        default:
            throw SimulatedCardFault.expectedLengthIsNeitherOneOctetNorTwo
        }
    }

    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the AES block, which is also
    /// the padding boundary and the width of the send sequence counter.
    static let blockSize = 16
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the enciphered data object.
    private static let tagDO87: UInt8 = 0x87
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the expected length object.
    private static let tagDO97: UInt8 = 0x97
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the processing status object.
    private static let tagDO99: UInt8 = 0x99
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the checksum object.
    private static let tagDO8E: UInt8 = 0x8E
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content indicator.
    private static let paddingContentIndicator: UInt8 = 0x01
    /// spec-cite ICAO Doc 9303 part 11 9.8.5.1 — the secure messaging class bits.
    private static let secureMessagingClassBits: UInt8 = 0x0C
    /// spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is eight octets.
    private static let checksumLength = 8
    /// spec-cite ISO/IEC 7816-4 5.1 — the short and extended Le ceilings.
    private static let shortExpectedLengthCeiling = 256
    private static let extendedExpectedLengthCeiling = 65536
}
