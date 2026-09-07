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
///
/// ## ONE OF THE TWO `@unchecked Sendable` IN THIS PACKAGE
///
/// TWO HERE, THREE IN THE ANDROID TWIN, AND THE COUNT IS PER REPOSITORY. The
/// twin's third is `UsbCCIDBulkLink`, holding a `UsbDeviceConnection` that has
/// no thread-safety documentation — the same platform fact this class argues
/// about `NFCISO7816Tag`, applied to a transport iOS does not have. It was
/// raised as a review question and approved on 2026-09-07; see
/// `docs/API-NAMES.md` §1.1. **This package must not grow a third to match a
/// number**: there is no CCID here to carry one, and mirroring the count rather
/// than the reason would mean asserting over nothing. A FOURTH, in either
/// repository, is the next review question.
///
/// The other is `SecureMessagingWrapper`, and the two are not the same kind of
/// claim: that one guards a type this library has DECIDED must not be
/// shareable, and could be removed by changing that decision. This one cannot
/// be removed at all, by anybody, and the reason is not this class.
///
/// `CardTransport` refines `Sendable` because a transport crosses a concurrency
/// domain on the only integration path this library documents. Every other
/// conformer discharges that obligation to the compiler's satisfaction. This
/// one cannot:
///
/// **CoreNFC declares no `Sendable` conformances, on any type, at all.**
/// `NFCISO7816Tag` is an `@objc` protocol that predates the annotation and has
/// never been audited for it. There is no supported way to obtain a sendable
/// handle to a detected tag, no `@preconcurrency` import that helps, and no
/// wrapper that can manufacture a guarantee the framework does not make. This
/// is the same irreducible limit the deleted reader-session code hit, and it is
/// the reason `docs/HOST-NFC-SESSION.md` used to instruct every host to write
/// `nonisolated(unsafe)` with their own hand. The limit does not go away; the
/// only question is WHERE the assertion is written and WHO has to justify it.
/// It is written here, once, by the people who know what it rests on, instead
/// of in every host application by people who do not.
///
/// What makes it safe, precisely — three claims, each independently checkable:
///
///   1. **This class adds no mutable state of its own.** Both stored properties
///      are `let`, and `capabilities` is a sendable value type. There is
///      nothing here for two threads to race over. The assertion covers the
///      `tag` reference and nothing else.
///   2. **The tag has exactly one user from the moment it is wrapped.** The
///      host receives it in `didDetect`, connects, and hands it here; CoreNFC
///      does not touch it again, and the documented host never reads it after
///      `NFCCardTransport.init` stores it. `init` sends nothing to the card.
///   3. **At most one `transceive` is in flight.** `DirectCardConnection`
///      refuses a second concurrent `withTransport`, so the library never
///      issues overlapping `sendCommand` calls on one tag. This is a card
///      requirement before it is a threading one — a card is single-session —
///      so it is enforced regardless of what CoreNFC would tolerate.
///
/// The residual risk this assertion carries is therefore exactly one thing: a
/// host that keeps its own reference to the tag and uses it concurrently with
/// an EIDKit operation. That host has a bug against CoreNFC's own single-tag
/// model too, and no annotation on this class could have saved it.
public final class NFCCardTransport: CardTransport, @unchecked Sendable {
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
        // THE TWO `communicationFailed` SITES BELOW CANNOT CARRY A REASON, AND
        // THAT WAS DETERMINED RATHER THAN ASSUMED. The Android twin added
        // `TransportError.ProtocolViolation(reason:)` because its CCID transport
        // PARSES the link's framing — message type, sequence number, slot,
        // declared length, chain parameter — and can name the field a broken
        // reader contradicted. Whether iOS had an equivalent site was reviewed
        // and the answer is no: `sendCommand` returns an already-decoded
        // `(Data, UInt8, UInt8)`, and the ISO 14443-4 block framing, the block
        // numbering that is CCID's `bSeq` by another name, the chaining and the
        // waiting-time extension all happen below a closed CoreNFC API. Nothing
        // in this package inspects a link-level frame, so there is nothing here
        // for a link to contradict in this library's sight; when the framing IS
        // violated, what arrives is an opaque `NFCReaderError` code with nothing
        // to fill a reason in from. That is exactly what `communicationFailed`
        // means, and a reasonless case is the honest value for it.
        //
        // SO THE CASE IS NOT MIRRORED HERE. A case a host can switch over and
        // never receive is a promise the library does not keep — the reasoning
        // that deleted five `CardSessionStatus` cases. See docs/API-NAMES.md §3.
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
    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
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
