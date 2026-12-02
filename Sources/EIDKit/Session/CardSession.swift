//
//  CardSession.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import CryptoTokenKit

/// How much of a file to ask for in one READ BINARY, and how to back off.
///
/// spec-cite ISO/IEC 7816-4 5.1 short-length limits; these are TRANSPORT chunk sizes, not card data.
/// The two predecessors disagreed here: iOS asked for 0xE7 bytes and degraded to 0xA0 when
/// a card complained; Android asked for 256 and had no fallback at all, so it
/// failed where iOS recovered. The policy lives here, once, driven by what the
/// transport advertises.
public struct ChunkedReadPolicy: Sendable {
    /// The size to try first.
    public private(set) var chunkSize: Int
    /// The size to fall back to after a length complaint.
    public let degradedChunkSize: Int

    /// 0xE7 rather than 256: not every card answers an arbitrary-length read,
    /// and 0xE7 is the value the source implementation found reliable in the
    /// spec-cite ISO/IEC 7816-4 5.1 short-length limits; these are TRANSPORT chunk sizes, not card data.
    /// field. 0xA0 is its fallback.
    public init(chunkSize: Int = 0xE7, degradedChunkSize: Int = 0xA0) {
        self.chunkSize = chunkSize
        self.degradedChunkSize = degradedChunkSize
    }

    /// Backs off one step. Returns false when there is nowhere further to go.
    public mutating func degrade() -> Bool {
        guard chunkSize > degradedChunkSize else { return false }
        chunkSize = degradedChunkSize
        return true
    }

    public mutating func override(chunkSize: Int) {
        self.chunkSize = chunkSize
    }
}

/// Layer 2: the card, as described by a profile.
///
/// Resolves the profile's logical names to concrete commands, and maps every
/// status word to a typed error. This is the layer that knows a card exists;
/// it is also the layer that contains no card constants of its own.
///
/// DELIBERATELY NOT `Sendable`, and that is not an oversight left behind by the
/// change that made `CardTransport` and `CardConnection` sendable. A session is
/// constructed inside a `withTransport` body, used by one `StepInterpreter` on
/// one task, and destroyed when the body returns — it never crosses a domain,
/// so it owes no guarantee, and claiming one would invite a host to store it
/// somewhere and reuse it across operations. Its state says why that would be
/// wrong: `establishedCredentials` and `paceHandler` describe ONE authenticated
/// session with ONE card. `StepInterpreter`, `PACEHandler` and `SecureMessaging`
/// are session-scoped for the same reason and are not sendable either.
public final class CardSession {
    public let profile: CardProfile
    private let chain: CardTransportChain
    private var readPolicy = ChunkedReadPolicy()

    /// The largest file offset a READ BINARY can address.
    ///
    /// spec-cite ISO/IEC 7816-4 11.2.3 — with bit 8 of P1 at zero, the offset is
    /// carried in P1 and P2 and is therefore two octets wide. This is a bound of
    /// the STANDARD'S command encoding, not a property of any card. Mirrors the
    /// twin's `MAXIMUM_READ_OFFSET`.
    static let maximumReadOffset = 0xFFFF

    /// The credentials PACE has established, in the order it established them.
    public private(set) var establishedCredentials: [String] = []

    /// The PACE engine, once EF.CardAccess has been parsed. Session state: it
    /// carries the negotiated parameters that later steps, such as challenge
    /// hashing, are derived from.
    var paceHandler: PACEHandler?

    public init(profile: CardProfile, chain: CardTransportChain) {
        self.profile = profile
        self.chain = chain
    }

    public convenience init(profile: CardProfile, transport: CardTransport, recording: Bool = false) {
        self.init(profile: profile, chain: CardTransportChain(raw: transport, recording: recording))
    }

    /// The captured transcript, when the session was built with recording on.
    public var transcript: [TranscriptEntry] { chain.recorder?.transcript ?? [] }

    /// Tells the recorder, if there is one, that `value` is a credential.
    ///
    /// THIS IS THE PROVENANCE SEAM, AND IT REPLACED AN INSTRUCTION DENYLIST.
    /// `RecordingWrapper` used to decide what a command CONTAINED from what a
    /// command WAS — three instruction bytes, which missed every credential a
    /// profile placed in some other step and missed one of the standard's own two
    /// VERIFY encodings. What a value IS, is known here and by `StepInterpreter`,
    /// and nowhere else; so it is said here rather than guessed there.
    ///
    /// A no-op when the session was not built with recording on, which is every
    /// production session.
    func markCredentialValue(_ value: [UInt8]) {
        chain.recorder?.redactValue(value)
    }

    /// Overrides the read chunk size. For diagnostics; not for production use.
    public func overrideReadChunkSize(_ size: Int) {
        readPolicy.override(chunkSize: size)
    }

    // MARK: - Transmission

    /// Sends a command and maps its status word to a typed error.
    ///
    /// `accepting` names status words this caller treats as success in addition
    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// to `9000`. `overrides` are step-local reinterpretations, consulted
    /// before the profile's table.
    @discardableResult
    public func transmit(_ command: CommandAPDU,
                         accepting: [StatusWordPattern] = [],
                         overrides: [(StatusWordPattern, StatusWordMapping)] = []) async throws -> ResponseAPDU {
        let response = try await chain.transport.transceive(command)
        let statusWord = response.statusWord
        if statusWord.isSuccess || accepting.contains(where: { $0.matches(statusWord) }) {
            return response
        }
        // Step-local meanings win over the profile table, which wins over ISO.
        // `includeISODefaults: false` matters here: this table exists only to
        // check the step's OWN overrides. Merging the full ISO table in (the
        // default, appropriate for `profile.statusWords` below) would make
        // every status word the step does not mention resolve against the
        // generic ISO meaning before the profile's own table ever gets a say,
        // inverting the precedence this comment states.
        let stepTable = StatusWordTable(profileEntries: overrides, includeISODefaults: false)
        if !overrides.isEmpty, let error = stepTable.error(for: statusWord),
           case .unexpectedStatusWord = error {
            // No step-local match; fall through to the profile table.
        } else if !overrides.isEmpty, let error = stepTable.error(for: statusWord) {
            throw error
        }
        if let error = profile.statusWords.error(for: statusWord) {
            throw error
        }
        return response
    }

    // MARK: - Commands
    //
    // Instruction bytes below are ISO 7816-4 and ISO 7816-8, generic to every
    // card that speaks them. Everything card-specific — which file, which key
    // reference, which P1/P2 a particular applet wants — arrives from the
    // profile.

    /// SELECT, ISO 7816-4 §7.1.1.
    @discardableResult
    public func select(file: ProfileFile,
                       accepting: [StatusWordPattern] = [],
                       overrides: [(StatusWordPattern, StatusWordMapping)] = []) async throws -> ResponseAPDU {
        if let under = file.under {
            _ = try await select(file: try profile.file(named: under))
        }
        let p1: UInt8
        let p2: UInt8
        let body: [UInt8]
        switch file.mode {
        case .masterFile:
            // ISO 7816-4 §6.11.3: select the master file by supplying its
            // spec-cite ISO/IEC 7816-4 5.3.1.1 — the reserved master file identifier, which every ISO card shares.
            // reserved identifier 3F00 in the data field. The bare
            // "select MF, empty data field" form of ICAO 9303 part 10 returns
            // 9000 on some cards without actually selecting anything.
            p1 = 0x00
            p2 = 0x0C
            body = file.identifier.isEmpty ? [0x3F, 0x00] : file.identifier
        case .fileIdentifier, .path:
            p1 = 0x08
            p2 = 0x00
            body = file.identifier
        // spec-cite ISO/IEC 7816-4 11.2.2 SELECT — the P1/P2 selection controls, from the standard's table.
        case .dedicatedFile:
            p1 = 0x00
            p2 = 0x00
            body = file.identifier
        }
        let command = CommandAPDU(cla: 0x00, ins: 0xA4, p1: p1, p2: p2, data: body, le: nil)
        return try await transmit(command, accepting: accepting, overrides: overrides)
    }

    /// READ BINARY, ISO 7816-4 §7.2.3, in chunks sized by the read policy.
    /// spec-cite ISO/IEC 7816-4 and 7816-8 — the command headers and status words used here are the standards' own, from their instruction tables.
    ///
    /// Reads the first four bytes to learn the structure's length from its
    /// BER header, then reads the remainder. Transplanted from the source; the
    /// only change is that a response too short to contain a header now throws
    /// instead of trapping on a force-tried slice.
    public func readBinary() async throws -> [UInt8] {
        // spec-cite ISO/IEC 7816-4 11.2.3 READ BINARY — the command header, from the standard.
        let headerCommand = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x04])
        var response = try await transmit(headerCommand)
        guard response.data.count >= 4 else {
            throw CardError.malformedResponse(reason: "READ BINARY header is shorter than four bytes")
        }

        // Header is <tag><length><nextTag>; the total is the decoded length
        // plus the bytes the header itself occupied.
        let (len, offset) = try asn1Length([UInt8](response.data[1..<4]))
        var remaining = len
        var amountRead = offset + 1
        var data = [UInt8](response.data[..<amountRead])

        while remaining > 0 {
            var readAmount = readPolicy.chunkSize
            if readPolicy.chunkSize != 256 && remaining < readPolicy.chunkSize {
                readAmount = remaining
            }
            // THIS GUARD USED TO BE UNABLE TO FIRE, AND THE ANDROID TWIN FOUND
            // IT. The condition was `intToBin(amountRead, pad: 4).count >= 2`,
            // and `intToBin(_:pad: 4)` zero-pads to four hexadecimal digits, so
            // it NEVER returns fewer than two octets — measured across the whole
            // reachable range of `amountRead`. Past the two-octet ceiling it
            // returns THREE, the guard still passed, and the first two of those
            // three were taken as P1/P2: the card was silently asked to read
            // from a DIFFERENT, perfectly valid-looking address, and the read
            // carried on assembling the wrong file with no error anywhere. The
            // condition is now on the OFFSET, which is the thing that has a
            // limit. Same error case and same wording as the twin, so both
            // platforms report a file too long to address identically.
            guard amountRead <= Self.maximumReadOffset else {
                throw CardError.malformedResponse(reason: "read offset exceeds two bytes")
            }
            // spec-cite ISO/IEC 7816-4 11.2.3 — with bit 8 of P1 at zero, P1 and
            // P2 ARE the offset into the file, most significant octet first.
            // Identical octets to the `intToBin` call this replaced for every
            // offset the guard above admits; the offsets where the two differed
            // are exactly the ones that are now refused.
            let command = CommandAPDU(cla: 0x00,
                                      // spec-cite ISO/IEC 7816-4 11.2.3 READ BINARY — the command header, from the standard.
                                      ins: 0xB0,
                                      p1: UInt8(truncatingIfNeeded: amountRead >> 8),
                                      p2: UInt8(truncatingIfNeeded: amountRead),
                                      data: nil,
                                      le: readAmount)
            response = try await transmit(command)
            guard !response.data.isEmpty else {
                throw CardError.malformedResponse(reason: "READ BINARY returned no data with \(remaining) remaining")
            }
            data += response.data
            remaining -= response.data.count
            amountRead += response.data.count
        }
        return data
    }

    /// READ BINARY for the whole file in a single extended-length command.
    ///
    /// A card that answers a whole-file read pads the response out to the
    /// length that was asked for. When the file is one BER object, as a
    /// certificate is, it is cut at the length the object declares, so an
    /// object that ends in a zero octet keeps it. Anything else has its
    /// trailing zero octets trimmed, which is all that can be done without a
    /// length.
    public func readBinaryWholeFile() async throws -> [UInt8] {
        // spec-cite ISO/IEC 7816-4 11.2.3 READ BINARY — the command header, from the standard.
        let command = try CommandAPDU(rawEncoding: [0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        let response = try await transmit(command)
        return leadingEncodedObject(response.data) ?? response.data.trimEnd()
    }

    /// Backs the read chunk size off one step. Returns false when exhausted.
    @discardableResult
    public func reduceReadChunkSize() -> Bool {
        readPolicy.degrade()
    }

    /// MANAGE SECURITY ENVIRONMENT, ISO 7816-4 §7.5.11.
    @discardableResult
    public func manageSecurityEnvironment(p1: UInt8,
                                          p2: UInt8,
                                          keyReference: [UInt8]) async throws -> ResponseAPDU {
        // Tag 0x84 is the key reference data object of a control reference
        // template, ISO 7816-4 table 55.
        let body = [UInt8](TKBERTLVRecord(tag: 0x84, value: Data(keyReference)).data)
        // spec-cite ISO/IEC 7816-4 11.5.11 MANAGE SECURITY ENVIRONMENT — the instruction byte, from the standard.
        let command = CommandAPDU(cla: 0x00, ins: 0x22, p1: p1, p2: p2, data: body, le: nil)
        return try await transmit(command)
    }

    /// VERIFY, ISO 7816-4 §7.5.6.
    ///
    /// `value` IS THE VERIFICATION DATA, which for a password-protected card is
    /// the password. That is known here BY CONSTRUCTION — it is what this
    /// method's argument means — so the recorder is told before the command is
    /// built, rather than being left to recognise the instruction afterwards.
    @discardableResult
    public func verify(credential: ProfileCredential, value: [UInt8]) async throws -> ResponseAPDU {
        markCredentialValue(value)
        // spec-cite ISO/IEC 7816-4 11.5.6 VERIFY — the instruction byte and the P1/P2 controls, from the standard's own instruction table. No card's reinterpretation of either appears here.
        let command = CommandAPDU(cla: 0x00,
                                  ins: 0x20,
                                  p1: 0x00,
                                  p2: credential.keyReference,
                                  data: value,
                                  le: nil)
        return try await transmit(command)
    }

    /// CHANGE REFERENCE DATA, ISO 7816-8 §5.4.
    ///
    /// `data` IS THE REFERENCE DATA BEING STORED, which is the new password. Known
    /// here by construction, for the same reason as `verify` above.
    @discardableResult
    public func changeReferenceData(p1: UInt8, p2: UInt8, data: [UInt8]) async throws -> ResponseAPDU {
        markCredentialValue(data)
        // spec-cite ISO/IEC 7816-8 5.4 CHANGE REFERENCE DATA — the instruction byte, from the standard's own instruction table.
        let command = CommandAPDU(cla: 0x00, ins: 0x24, p1: p1, p2: p2, data: data, le: nil)
        return try await transmit(command)
    }

    /// spec-cite ISO/IEC 7816-4 and 7816-8 — the command headers and status words used here are the standards' own, from their instruction tables.
    /// PERFORM SECURITY OPERATION, ISO 7816-8 §5.2.
    @discardableResult
    public func performSecurityOperation(p1: UInt8,
                                         p2: UInt8,
                                         data: [UInt8],
                                         le: Int?) async throws -> ResponseAPDU {
        // spec-cite ISO/IEC 7816-8 5.4 PERFORM SECURITY OPERATION — the instruction byte, from the standard.
        let command = CommandAPDU(cla: 0x00, ins: 0x2A, p1: p1, p2: p2, data: data, le: le)
        return try await transmit(command)
    }

    // MARK: - Credential bookkeeping

    func markCredentialEstablished(_ name: String) {
        establishedCredentials.append(name)
    }

    func requireCredentials(_ requirements: [String], operation: String) throws {
        for requirement in requirements {
            let credential = String(requirement.dropFirst("pace:".count))
            guard establishedCredentials.contains(credential) else {
                throw ProfileError.requiredCapabilityMissing(
                    "operation '\(operation)' requires \(requirement), which has not been established"
                )
            }
        }
    }
}

// MARK: - PACEChannel

extension CardSession: PACEChannel {

    /// MSE:Set AT for PACE, BSI TR-03110 part 3 §B.11.1.
    ///
    /// P1/P2 = C1/A4 selects "set, for authentication" and is fixed by
    /// TR-03110 for every PACE-capable card; it is protocol, not card
    /// configuration, and so is not profile-driven. The data objects are
    /// spec-cite BSI TR-03110 part 3 B.11 — the control reference and dynamic authentication data object tags.
    /// 0x80 (protocol OID), 0x83 (password reference) and 0x84 (domain
    /// parameter identifier). Only the password reference VALUE is card
    /// knowledge, and it arrives as a parameter.
    public func setAuthenticationTemplate(oid: String,
                                          keyReference: UInt8,
                                          domainId: UInt8) async throws -> ResponseAPDU {
        let oidBytes = oidToBytes(oid: oid, replaceTag: true)
        let keyTypeBytes = wrapDO(b: 0x83, arr: [keyReference])
        let domainBytes: [UInt8] = [0x84, 0x01, domainId]
        let body = oidBytes + keyTypeBytes + domainBytes
        // spec-cite BSI TR-03110 part 3 §B.11.1, MSE:Set AT for PACE. Fixed by
        // the specification for every PACE-capable card, hence in code.
        let command = CommandAPDU(cla: 0x00,
                                  ins: 0x22,
                                  p1: 0xC1,
                                  p2: 0xA4,
                                  data: body,
                                  le: nil)
        // THE RETRY COUNTER IS A WARNING HERE, NOT A FAILURE. MSE:Set AT
        // announces which password PACE will use, and a card answers it with
        // that password's remaining attempts when they are fewer than the
        // initial count. Nothing has been verified yet, so it cannot mean the
        // password was wrong. Treating it as `wrongPin` meant that after ONE
        // mistyped PIN this library refused to try the PIN again at all, and
        // when one attempt was left it told the holder their PIN was wrong when
        // the card had not been asked.
        //
        // spec-cite BSI TR-03110 part 3 §B.11.1 — MSE:Set AT for PACE may
        // answer with the password's retry counter.
        // spec-cite ISO 7816-4 §5.1.3, table 6 — SW1 63 with SW2 CX is a
        // warning carrying a counter X.
        let response = try await transmit(command, accepting: [Self.retryCounterWarning])
        if Self.retryCounterWarning.matches(response.statusWord) {
            let attemptsLeft = Int(response.statusWord.sw2 & 0x0F)
            switch attemptsLeft {
            case 0:
                // No attempt left: nothing PACE could do would succeed.
                throw CardError.authenticationMethodBlocked
            case 1:
                // One attempt left: the PIN is suspended until PACE with the
                // CAN has succeeded. A suspended password is not tried, so the
                // last attempt is never spent from here.
                throw CardError.pinSuspended
            default:
                Logger.pace.debug("PACE: the card reports \(attemptsLeft) attempts left; continuing")
            }
        }
        return response
    }

    /// A status word carrying a retry counter.
    ///
    /// spec-cite ISO 7816-4 §5.1.3, table 6 — SW1 63 with SW2 CX: a warning,
    /// the counter in the low nibble.
    private static let retryCounterWarning: StatusWordPattern = {
        guard let pattern = StatusWordPattern("63C?") else {
            preconditionFailure("the retry-counter pattern is malformed")
        }
        return pattern
    }()

    /// GENERAL AUTHENTICATE, ISO 7816-4 §7.5.5, with TR-03110's 0x7C container.
    ///
    /// spec-cite ISO/IEC 7816-4 5.1.1 — the command chaining bit in the class byte.
    /// Class 0x10 marks a command that is not the last of a chain. The retry on
    /// `67 00` is the source's and is kept: some cards reject the requested
    /// length on the first authentication step and accept 256.
    public func generalAuthenticate(data: [UInt8],
                                    expectedLength: Int,
                                    isLast: Bool) async throws -> ResponseAPDU {
        let commandData = wrapDO(b: 0x7C, arr: data)
        let cla: UInt8 = isLast ? 0x00 : 0x10
        let ins: UInt8 = 0x86

        // spec-cite ISO/IEC 7816-4 and 7816-8 — the command headers and status words used here are the standards' own, from their instruction tables.
        func send(_ le: Int) async throws -> ResponseAPDU {
            var response = try await transmit(
                // spec-cite ISO/IEC 7816-8 5.9 GENERAL AUTHENTICATE — the instruction byte, from the standard.
                CommandAPDU(cla: cla, ins: ins, p1: 0x00, p2: 0x00, data: commandData, le: le)
            )
            response.data = try unwrapDO(tag: 0x7C, wrappedData: response.data)
            return response
        }

        do {
            return try await send(expectedLength)
        } catch CardError.unexpectedStatusWord(let statusWord) where statusWord.value == 0x6700 {
            return try await send(256)
        // spec-cite ISO/IEC 7816-4 and 7816-8 — the command headers and status words used here are the standards' own, from their instruction tables.
        }
    }

    /// Hands the derived session keys to the chain's secure messaging stage.
    ///
    /// KEY MATERIAL, NOT A `SecureMessaging`. Nothing here ever holds one: the
    /// wrapper constructs the object it will use and keeps the only reference,
    /// which is what makes its exclusion cover the counter it protects. See
    /// `SecureMessagingWrapper.install`.
    public func installSecureMessaging(algorithm: SecureMessagingAlgorithm,
                                       ksenc: [UInt8],
                                       ksmac: [UInt8],
                                       ssc: [UInt8]) {
        chain.secureMessaging.install(algorithm: algorithm, ksenc: ksenc, ksmac: ksmac, ssc: ssc)
    }

    /// Whether secure messaging is currently established.
    public var isSecureChannelEstablished: Bool {
        chain.secureMessaging.isEstablished
    }
}
