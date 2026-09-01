//
//  SecureMessaging.swift
//  EIDKit
//
//  ICAO Doc 9303 / BSI TR-03110 secure messaging: DO'87', DO'97', DO'8E' and
//  the send sequence counter.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/SecureMessaging.swift. See NOTICE.
//
//  TRANSPLANTED, NOT REWRITTEN. The wrap and unwrap below are the source's,
//  step for step. Only three classes of edit were made, none of which touch the
//  byte flow on well-formed input:
//
//    1. The APDU type is EIDKit's `CommandAPDU` rather than CoreNFC's
//       `NFCISO7816APDU`, so that secure messaging can be exercised without a
//       card. `CommandAPDU` reproduces CoreNFC's field semantics exactly,
//       including normalising an empty body to nil — which this file branches on.
//    2. Every index into card-supplied bytes is bounds-checked and throws a
//       typed error instead of trapping. Those buffers arrive from a card this
//       process does not control, so each removed trap was a remote crash.
//    3. Error cases are the typed `CardError` rather than the source's enum.
//
//  ONE EDIT DOES change behaviour, deliberately: the DO'8E' verification in
//  `unprotect` truncated the CARD's checksum instead of the locally computed
//  one, so under AES it compared a value to itself and never failed. It now
//  verifies, in constant time. See the comment at the guard.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import CryptoTokenKit

/// Applies and removes ICAO 9303 secure messaging.
///
/// Instances are stateful: the send sequence counter advances on every command
/// and every response, and a counter that falls out of step ends the session.
public final class SecureMessaging {
    private var ksenc: [UInt8]
    private var ksmac: [UInt8]
    private var ssc: [UInt8]
    private let algorithm: SecureMessagingAlgorithm
    private let padLength: Int

    public init(algorithm: SecureMessagingAlgorithm, ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {
        self.ksenc = ksenc
        self.ksmac = ksmac
        self.ssc = ssc
        self.algorithm = algorithm
        self.padLength = algorithm == .des ? 8 : 16
    }

    // MARK: - Protect

    /// Wraps a command APDU for secure messaging.
    public func protect(apdu: CommandAPDU) throws -> CommandAPDU {
        ssc = incSSC()
        let paddedSSC = algorithm == .des ? ssc : [UInt8](repeating: 0, count: 8) + ssc
        let cmdHeader = maskClassAndPad(apdu: apdu)
        var do87: [UInt8] = []
        var do97: [UInt8] = []
        if apdu.data != nil {
            do87 = try buildDO87(apdu: apdu)
        }
        let expectedResponseLength = apdu.le ?? -1
        let isMSE = apdu.ins == 0x22
        if expectedResponseLength > 0 && (isMSE ? expectedResponseLength < 256 : true) {
            do97 = try buildDO97(apdu: apdu)
        }
        // Named M, N and K after the specification text; see .swiftlint.yml.
        let M = cmdHeader + do87 + do97
        let N = pad(paddedSSC + M, blockSize: padLength)
        var CC = mac(algorithm: algorithm, key: ksmac, msg: N)
        if CC.count > 8 {
            CC = [UInt8](CC[0..<8])
        }
        let do8e = try buildDO8E(mac: CC)
        // If dataSize > 255 it is encoded in three bytes, the first being 0x00;
        // otherwise a single length byte.
        let size = do87.count + do97.count + do8e.count
        var dataSize: [UInt8]
        if expectedResponseLength - 2 > 255 {
            dataSize = [0x00] + intToBin(size, pad: 4)
        } else {
            dataSize = intToBin(size)
        }
        var protectedAPDU = [UInt8](cmdHeader[0..<4]) + dataSize
        protectedAPDU += do87 + do97 + do8e
        // Signal extended length when the response will not fit a short field.
        if expectedResponseLength - 2 > 255 {
            protectedAPDU += [0x00, 0x00]
        } else {
            protectedAPDU += [0x00]
        }
        Logger.secureMessaging.debug("protected APDU is \(protectedAPDU.count) bytes")
        return try CommandAPDU(rawEncoding: protectedAPDU)
    }

    // MARK: - Unprotect

    /// Unwraps a response APDU, verifying its checksum.
    public func unprotect(rapdu: ResponseAPDU) throws -> ResponseAPDU {
        var needCC = false
        var do87: [UInt8] = []
        var do87Data: [UInt8] = []
        var do99: [UInt8] = []
        var offset = 0
        ssc = incSSC()
        let paddedSSC = algorithm == .des ? ssc : [UInt8](repeating: 0, count: 8) + ssc

        // A secure messaging error is reported in the clear; pass it straight up.
        guard rapdu.statusWord.isSuccess else {
            return rapdu
        }
        let rapduBin = rapdu.rawEncoding

        // DO'87' — mandatory when data is returned, otherwise absent.
        if rapduBin[0] == 0x87 {
            let (encDataLength, o) = try asn1Length([UInt8](rapduBin[1...]))
            offset = 1 + o
            guard offset < rapduBin.count else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            guard rapduBin[offset] == 0x01 else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            guard offset + Int(encDataLength) <= rapduBin.count, Int(encDataLength) >= 1 else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            do87 = [UInt8](rapduBin[0..<offset + Int(encDataLength)])
            do87Data = [UInt8](rapduBin[offset + 1..<offset + Int(encDataLength)])
            offset += Int(encDataLength)
            needCC = true
        }

        // DO'99' — mandatory, absent only when a secure messaging error occurred.
        guard rapduBin.count >= offset + 5 else {
            let returnSw1 = (rapduBin.count >= offset + 3) ? rapduBin[offset + 2] : 0
            let returnSw2 = (rapduBin.count >= offset + 4) ? rapduBin[offset + 3] : 0
            return ResponseAPDU(data: [], sw1: returnSw1, sw2: returnSw2)
        }
        do99 = [UInt8](rapduBin[offset..<offset + 4])
        let sw1 = rapduBin[offset + 2]
        let sw2 = rapduBin[offset + 3]
        offset += 4
        needCC = true
        if do99[0] != 0x99 && do99[1] != 0x02 {
            return ResponseAPDU(data: [], sw1: sw1, sw2: sw2)
        }

        // DO'8E' — mandatory when DO'87' and/or DO'99' is present.
        if rapduBin[offset] == 0x8E {
            guard offset + 2 <= rapduBin.count else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x8E)
            }
            let ccLength = Int(rapduBin[offset + 1])
            guard offset + 2 + ccLength <= rapduBin.count else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x8E)
            }
            let CC = [UInt8](rapduBin[offset + 2..<offset + 2 + ccLength])
            let K = pad(paddedSSC + do87 + do99, blockSize: padLength)
            var CCb = mac(algorithm: algorithm, key: ksmac, msg: K)
            // WAS A SECURITY DEFECT. The transplanted source truncated the
            // CARD's checksum, `CC`, and assigned the slice to `CCb` — so the
            // comparison below tested `CC` against a copy of itself. Under AES
            // the CMAC is 16 bytes, so that branch always ran and response
            // integrity was never verified. Truncation belongs on the LOCALLY
            // COMPUTED value; the card's checksum is evidence and is never
            // rewritten.
            //
            // The `CC.count == 8` condition mirrors the Android implementation
            // (CardSecureMessaging.checkMac), so a card returning a full
            // 16-byte CMAC is checked against all 16 bytes on both platforms.
            if CCb.count > 8 && CC.count == 8 {
                CCb = [UInt8](CCb[0..<8])
            }
            // Constant time: `CC` is attacker-influenced and an early-exit
            // comparison would leak the expected checksum one byte at a time.
            guard constantTimeEquals(CC, CCb) else {
                Logger.secureMessaging.error("response checksum mismatch")
                throw CardError.secureMessagingChecksumMismatch
            }
        } else if needCC {
            throw CardError.secureMessagingMissingMandatoryObject
        }

        var data: [UInt8] = []
        if !do87Data.isEmpty {
            let decrypted: [UInt8]
            if algorithm == .des {
                decrypted = tripleDESDecrypt(key: ksenc,
                                             message: do87Data,
                                             iv: [0, 0, 0, 0, 0, 0, 0, 0])
            } else {
                // For AES the IV is the encrypted SSC, AES/ECB/NoPadding.
                let paddedssc = [UInt8](repeating: 0, count: 8) + ssc
                let iv = aesECBEncrypt(key: ksenc, message: paddedssc)
                decrypted = aesDecrypt(key: ksenc, message: do87Data, iv: iv)
            }
            data = try unpad(decrypted)
        }
        return ResponseAPDU(data: data, sw1: sw1, sw2: sw2)
    }

    // MARK: - Private

    private func maskClassAndPad(apdu: CommandAPDU) -> [UInt8] {
        pad([apdu.cla | 0x0C, apdu.ins, apdu.p1, apdu.p2], blockSize: padLength)
    }

    private func buildDO87(apdu: CommandAPDU) throws -> [UInt8] {
        let cipher = [0x01] + padAndEncryptData(apdu)
        return try [0x87] + toAsn1Length(cipher.count) + cipher
    }

    private func padAndEncryptData(_ apdu: CommandAPDU) -> [UInt8] {
        // Only reached when `apdu.data` is non-nil, which the caller checks.
        let paddedData = pad(apdu.data ?? [], blockSize: padLength)
        if algorithm == .des {
            return tripleDESEncrypt(key: ksenc,
                                    message: paddedData,
                                    iv: [0, 0, 0, 0, 0, 0, 0, 0])
        }
        // For AES the IV is the encrypted SSC, AES/ECB/NoPadding.
        let paddedssc = [UInt8](repeating: 0, count: 8) + ssc
        let iv = aesECBEncrypt(key: ksenc, message: paddedssc)
        return aesEncrypt(key: ksenc, message: paddedData, iv: iv)
    }

    private func buildDO8E(mac: [UInt8]) throws -> [UInt8] {
        try [0x8E] + toAsn1Length(mac.count) + mac
    }

    private func buildDO97(apdu: CommandAPDU) throws -> [UInt8] {
        let le = apdu.le ?? -1
        var binLe = [intToBin(le).last ?? 0x00]
        if le == 256 || le == 65536 {
            binLe = [0x00] + (le > 256 ? [0x00] : [])
        }
        return [UInt8](TKBERTLVRecord(tag: 0x97, value: Data(binLe)).data)
    }

    /// Increments the send sequence counter, zero-padded to eight bytes.
    private func incSSC() -> [UInt8] {
        let val = binToHex(ssc) &+ 1
        return withUnsafeBytes(of: val.bigEndian, Array.init)
    }
}
