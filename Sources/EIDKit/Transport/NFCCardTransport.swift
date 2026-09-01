//
//  NFCCardTransport.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

#if canImport(CoreNFC) && !os(macOS)
import Foundation
import CoreNFC

/// The contactless transport: one `NFCISO7816Tag`, one exchange at a time.
///
/// CoreNFC is the only card transport iOS offers. USB CCID readers exist only
/// on Android, which is why removability and length limits are advertised
/// through `capabilities` rather than assumed by the layers above.
///
/// The command bytes this class puts on the wire are produced by CoreNFC from
/// the same two initialisers the source implementation used — field-wise for
/// composed commands, `NFCISO7816APDU(data:)` for the finished byte strings
/// secure messaging emits. EIDKit's own encoder is deliberately not in this
/// path, so extraction cannot have changed what a card sees.
public final class NFCCardTransport: CardTransport {
    private let tag: NFCISO7816Tag
    public let capabilities: CardTransportCapabilities

    public init(tag: NFCISO7816Tag, capabilities: CardTransportCapabilities = .contactlessDefault) {
        self.tag = tag
        self.capabilities = capabilities
    }

    public func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let apdu: NFCISO7816APDU
        if let rawEncoding = command.rawEncoding {
            guard let parsed = NFCISO7816APDU(data: Data(rawEncoding)) else {
                throw TransportError.malformedCommand(reason: "CoreNFC rejected the encoded command")
            }
            apdu = parsed
        } else {
            apdu = NFCISO7816APDU(instructionClass: command.cla,
                                  instructionCode: command.ins,
                                  p1Parameter: command.p1,
                                  p2Parameter: command.p2,
                                  data: Data(command.data ?? []),
                                  expectedResponseLength: command.le ?? -1)
        }
        do {
            let (data, sw1, sw2) = try await tag.sendCommand(apdu: apdu)
            return ResponseAPDU(data: [UInt8](data), sw1: sw1, sw2: sw2)
        } catch let error as NFCReaderError {
            switch error.code {
            case .readerTransceiveErrorTagConnectionLost, .readerTransceiveErrorTagNotConnected:
                throw TransportError.connectionLost
            case .readerSessionInvalidationErrorUserCanceled:
                throw TransportError.cancelled
            default:
                throw TransportError.communicationFailed
            }
        } catch {
            throw TransportError.communicationFailed
        }
    }
}

extension CardTransportCapabilities {
    /// Limits for a contactless ISO 14443 link.
    ///
    /// CoreNFC, unlike Android's `IsoDep`, exposes neither a maximum transceive
    /// length nor an extended-length flag, so these cannot be interrogated and
    /// are stated instead. Extended length is claimed because the source
    /// implementation issued extended-length reads over this exact transport in
    /// production. A card that disagrees answers `6C xx` or `67 00`, which the
    /// wrappers above handle.
    public static let contactlessDefault = CardTransportCapabilities(
        maxCommandLength: 0xFFFF,
        maxResponseLength: 65536,
        supportsExtendedLength: true,
        isRemovable: true
    )
}
#endif
