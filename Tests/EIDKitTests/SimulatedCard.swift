//
//  SimulatedCard.swift
//  EIDKitTests
//
//  A CARD, SIMULATED AT THE TRANSPORT — the thing that made an end-to-end
//  ceremony test impossible on this platform until now.
//
//  `SpecPACECeremonyReplayTests`, and its twin on Android, drives the real
//  `doPACE` against a `PACEChannel` double. That proves the ceremony's
//  ARITHMETIC and its ORDER against the published worked example, and it stops
//  ONE LAYER ABOVE THE WIRE: nothing in it encodes an APDU, nothing selects a
//  file, and nothing is ever protected. This answers `transceive`, so
//  everything between `EIDReader` and the octets is in the path — the step
//  interpreter, the card session's commands, the APDU codec, and the whole
//  decorator chain with secure messaging inside it.
//
//  PORTED FROM THE ANDROID TWIN, 2026-09-07, file
//  eidkit-core/src/test/kotlin/io/github/steliyanh/eidkit/SimulatedCard.kt. The twin wrote
//  it first; this is the mirror running in the direction nobody planned for.
//
//  ## IT IS A PEER, NOT A SCRIPT
//
//  `PACEChip` runs the OTHER HALF of PACE for real: it draws its own ephemeral
//  keys, computes the mapping from the terminal's point, agrees a shared
//  secret, derives the session keys and both authentication tokens, and REFUSES
//  a terminal whose token does not verify. That is why the terminal here takes
//  the PRODUCTION random-scalar path — `PACEPrivateKeySource.random` — rather
//  than the replayable seam: the two sides agree because the protocol worked,
//  not because both read the same script.
//
//  ## WHAT IT PROVES, SAID AS PLAINLY AS THE TWIN SAID IT
//
//  Because the chip is a real peer, BOTH SIDES DRAW RANDOM SCALARS, so no value
//  in the ceremony is a published one. The arithmetic is anchored elsewhere and
//  deliberately: the specification corpus pins every step against the published
//  worked example, and `SpecPACECeremonyReplayTests` pins the ORDER against it.
//  What this is evidence about is the WIRING, which no known-answer vector can
//  reach.
//
//  ## IT DOES NOT DUPLICATE PRODUCTION CRYPTOGRAPHY
//
//  The key derivation, the cipher, the message authentication code, the
//  authentication token, the BER-TLV codec and the ISO padding are all the
//  library's own, called from here. What is written out by hand is exactly what
//  the twin writes out by hand: the chip's side of the Generic Mapping equation
//  and the card's direction of secure messaging, both from the clause. Anything
//  else would be the symmetric-agreement shape — two copies of one mistake,
//  agreeing.
//
//  ## NOT A RECORDING, AND IT CANNOT BECOME ONE
//
//  war-council.yaml forbids a transcript captured from a real card, because a
//  recording encodes exactly the identifiers the constants gate forbids. NO
//  FILE IDENTIFIER, KEY REFERENCE OR STATUS WORD IS WRITTEN IN THIS FILE. The
//  files this card serves are keyed by identifiers read out of the profile
//  fixture at run time, so changing the fixture changes the card and neither
//  can drift away from the other.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
@testable import EIDKit

// MARK: - The card

/// A card that answers `transceive`, backed by a chip that runs PACE for real.
///
/// `@unchecked Sendable`, for the same reason `SecureMessagingWrapper` is: the
/// state it guards — a `PACEChip` holding OpenSSL handles and a
/// `ChipSecureMessaging` holding a send sequence counter — is deliberately not
/// sendable, so the conformance cannot be discharged to the compiler by moving
/// it inside a lock's generic parameter. What makes it safe is the library's
/// own one-operation-at-a-time rule: `DirectCardConnection` refuses a second
/// concurrent `withTransport`, and `doPACE` awaits each round trip before
/// beginning the next, so at most one `transceive` is ever in flight.
final class SimulatedCard: CardTransport, @unchecked Sendable {

    /// One exchange as the CARD saw it, after unprotecting.
    struct Observed {
        let plain: CommandAPDU
        let wasProtected: Bool
    }

    /// File contents, keyed by the identifier the profile selects them with.
    private let files: [String: [UInt8]]
    /// The PACE half of the chip.
    private let chip: PACEChip
    /// What a PERFORM SECURITY OPERATION answers, given the length asked for.
    private let signature: (Int) -> [UInt8]

    let capabilities: CardTransportCapabilities

    private let lock = NSLock()
    private var observed: [Observed] = []
    private var completed = 0
    private var announced: [UInt8] = []

    private var selected = ""
    private var session: ChipSecureMessaging?
    private var pendingSession: ChipSecureMessaging?

    init(files: [String: [UInt8]],
         chip: PACEChip,
         signature: @escaping (Int) -> [UInt8],
         capabilities: CardTransportCapabilities = .init(maxCommandLength: 65535,
                                                         maxResponseLength: 65536,
                                                         supportsExtendedLength: true,
                                                         isRemovable: false)) {
        self.files = files
        self.chip = chip
        self.signature = signature
        self.capabilities = capabilities
    }

    /// A snapshot, oldest first.
    var exchanges: [Observed] { lock.withLock { observed } }

    /// How many PACE ceremonies this card has completed.
    var completedPACERuns: Int { lock.withLock { completed } }

    /// The credential references MSE:Set AT announced, in the order it did.
    var announcedCredentials: [UInt8] { lock.withLock { announced } }

    func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let live = session
        let plain = try live.map { try $0.unprotectCommand(command) } ?? command
        lock.withLock { observed.append(Observed(plain: plain, wasProtected: live != nil)) }

        let answer = try dispatch(plain)
        let protectedAnswer = try live.map { try $0.protectResponse(answer) } ?? answer

        // THE ORDER IS THE PROTOCOL'S. The terminal unprotects the fourth
        // GENERAL AUTHENTICATE's answer with the OLD session and installs the
        // new one only afterwards, so this card must too — which is also what
        // makes a second PACE run travel inside the first one's channel.
        if let pending = pendingSession {
            session = pending
            pendingSession = nil
        }
        return protectedAnswer
    }

    // MARK: - Instruction dispatch

    private func dispatch(_ command: CommandAPDU) throws -> ResponseAPDU {
        switch command.ins {
        case Self.instructionSelect:
            selected = Self.hexOf(command.data ?? [])
            return ResponseAPDU(data: [], statusWord: .success)
        case Self.instructionReadBinary:
            return try readBinary(command)
        case Self.instructionManageSecurityEnvironment:
            return try manageSecurityEnvironment(command)
        case Self.instructionGeneralAuthenticate:
            return try generalAuthenticate(command)
        case Self.instructionPerformSecurityOperation:
            return ResponseAPDU(data: signature(command.le ?? 0), statusWord: .success)
        case Self.instructionVerify, Self.instructionChangeReferenceData:
            return ResponseAPDU(data: [], statusWord: .success)
        default:
            throw SimulatedCardFault.unimplementedInstruction(command.ins)
        }
    }

    /// spec-cite ISO/IEC 7816-4 11.2.3 — with bit 8 of P1 at zero, P1 and P2 are
    /// the offset into the file, most significant octet first.
    private func readBinary(_ command: CommandAPDU) throws -> ResponseAPDU {
        guard let file = files[selected] else {
            throw SimulatedCardFault.readOfAnUnselectedFile(selected)
        }
        let offset = Int(command.p1) << 8 | Int(command.p2)
        guard offset < file.count else {
            return ResponseAPDU(data: [], statusWord: .success)
        }
        let wanted = command.le ?? 0
        let end = min(file.count, wanted <= 0 ? file.count : offset + wanted)
        return ResponseAPDU(data: [UInt8](file[offset..<end]), statusWord: .success)
    }

    private func manageSecurityEnvironment(_ command: CommandAPDU) throws -> ResponseAPDU {
        let body = command.data ?? []
        // spec-cite BSI TR-03110 part 3 B.11.1 — the password reference data
        // object of an MSE:Set AT for PACE. Its PRESENCE is what distinguishes a
        // PACE template from the signing one, which carries a key reference
        // under a different tag.
        if let reference = try Self.dataObject(body, tag: Self.tagPasswordReference), let first = reference.first {
            try chip.beginCeremony(passwordReference: first)
            lock.withLock { announced.append(first) }
        }
        return ResponseAPDU(data: [], statusWord: .success)
    }

    private func generalAuthenticate(_ command: CommandAPDU) throws -> ResponseAPDU {
        let sent = try unwrapDO(tag: Self.tagDynamicAuthenticationData, wrappedData: command.data ?? [])
        let answer = try chip.answer(sent)
        if let keys = chip.establishedKeys {
            pendingSession = ChipSecureMessaging(encryptionKey: keys.encryption, checksumKey: keys.checksum)
            lock.withLock { completed += 1 }
            chip.clearEstablishedKeys()
        }
        return ResponseAPDU(data: wrapDO(b: Self.tagDynamicAuthenticationData, arr: answer),
                            statusWord: .success)
    }

    // MARK: - Constants of the STANDARDS, not of any card

    /// The identifier a file is keyed by, which is what SELECT carries.
    static func hexOf(_ identifier: [UInt8]) -> String { bytesToHex(identifier) }

    /// spec-cite ISO/IEC 7816-4 11.2.2 — the SELECT instruction byte.
    private static let instructionSelect: UInt8 = 0xA4
    /// spec-cite ISO/IEC 7816-4 11.2.3 — the READ BINARY instruction byte.
    private static let instructionReadBinary: UInt8 = 0xB0
    /// spec-cite ISO/IEC 7816-4 11.5.11 — MANAGE SECURITY ENVIRONMENT.
    private static let instructionManageSecurityEnvironment: UInt8 = 0x22
    /// spec-cite ISO/IEC 7816-4 11.5.6 — VERIFY.
    private static let instructionVerify: UInt8 = 0x20
    /// spec-cite ISO/IEC 7816-8 5.4 — CHANGE REFERENCE DATA.
    private static let instructionChangeReferenceData: UInt8 = 0x24
    /// spec-cite ISO/IEC 7816-8 5.2 — PERFORM SECURITY OPERATION.
    private static let instructionPerformSecurityOperation: UInt8 = 0x2A
    /// spec-cite ISO/IEC 7816-8 5.9 — GENERAL AUTHENTICATE.
    private static let instructionGeneralAuthenticate: UInt8 = 0x86

    /// spec-cite BSI TR-03110 part 3 B.11.1 — the password reference tag.
    static let tagPasswordReference: UInt8 = 0x83
    /// spec-cite BSI TR-03110 part 3 B.11 — the dynamic authentication data
    /// container every GENERAL AUTHENTICATE of PACE travels inside.
    static let tagDynamicAuthenticationData: UInt8 = 0x7C

    /// The value of the first data object carrying `tag`, or nil.
    ///
    /// TOLERANT ON PURPOSE, unlike the library's own `unwrapDO`: this reads a
    /// buffer whose shape is part of what is under test, so it walks past the
    /// objects it was not asked for rather than refusing the whole thing.
    static func dataObject(_ body: [UInt8], tag: UInt8) throws -> [UInt8]? {
        var index = 0
        while index < body.count {
            let here = body[index]
            let (length, fieldSize) = try asn1Length([UInt8](body[(index + 1)...]))
            let start = index + 1 + fieldSize
            guard start + length <= body.count else { return nil }
            if here == tag {
                return [UInt8](body[start..<start + length])
            }
            index = start + length
        }
        return nil
    }
}

/// What this card refuses to pretend it can do.
///
/// A card that answered something plausible to an instruction it does not
/// implement would let a wiring defect pass as a passing test.
enum SimulatedCardFault: Error, CustomStringConvertible {
    case unimplementedInstruction(UInt8)
    case readOfAnUnselectedFile(String)
    case terminalTokenDoesNotVerify
    case terminalCommandChecksumDoesNotVerify
    case protectedCommandCarriesNoChecksum
    case unknownCredentialAnnounced
    case aFifthRoundTrip
    case expectedLengthIsNeitherOneOctetNorTwo
    case chipArithmeticFailed(String)

    var description: String {
        switch self {
        case .unimplementedInstruction(let ins):
            return "the card was sent an instruction it does not implement: \(binToHexRep(ins))"
        case .readOfAnUnselectedFile(let selected):
            return "a read of an unselected or unknown file (selected: '\(selected)')"
        case .terminalTokenDoesNotVerify:
            return "the terminal's authentication token does not verify"
        case .terminalCommandChecksumDoesNotVerify:
            return "the terminal's command checksum does not verify"
        case .protectedCommandCarriesNoChecksum:
            return "a protected command arrived carrying no checksum"
        case .unknownCredentialAnnounced:
            return "the terminal announced a credential this card does not know"
        case .aFifthRoundTrip:
            return "the terminal made a fifth round trip"
        case .expectedLengthIsNeitherOneOctetNorTwo:
            return "DO'97' is neither one octet nor two"
        case .chipArithmeticFailed(let what):
            return "the chip could not perform its half of the ceremony: \(what)"
        }
    }
}
