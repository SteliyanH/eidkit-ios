//
//  SecureMessaging.swift
//  EIDKit
//
//  ICAO 9303 secure messaging: protecting a command APDU and unprotecting the
//  response.
//
//  spec-cite ICAO Doc 9303 part 11 9.8 — secure messaging. The data object tags
//  DO'87', DO'97', DO'99' and DO'8E' are the standard's and are identical for
//  every card in the world.
//
//  REIMPLEMENTED FROM THE SPECIFICATION, 2026-09-07. The previous version was
//  transplanted step for step, helper for helper. This one follows §9.8's own
//  order — increment the counter, mask and pad the header, build DO'87', build
//  DO'97', compute the checksum over the concatenation, assemble — and each
//  step names the clause it performs.
//
//  THE BYTES OF EVERY COMMAND THIS LIBRARY SENDS TODAY ARE UNCHANGED, and the
//  published ICAO Appendix D transcript still passes end to end, in both
//  directions, at every value of the counter. THREE ENCODING RULES DO CHANGE,
//  each on a path this library does not currently reach and each answering a
//  clause the transplanted code contradicted. They are listed at
//  `assembleProtectedCommand`, `encodedExpectedLength` and
//  `expectedResponseLength`, at the code that implements them, and summarised
//  in .war-council/architecture/phase-two-crypto-reimplementation.md.
//
//  THE SECURITY PROPERTIES ESTABLISHED BEFORE THIS REWRITE ARE PRESERVED
//  DELIBERATELY AND MUST NOT BE TRADED FOR TIDINESS:
//    * no successful response leaves `unprotect` unverified — every malformed
//      path throws instead of returning a synthesised status word,
//    * the DO'8E' length is checked as a FORMAT rule before any comparison,
//    * the comparison itself is constant-time, over the card's checksum and a
//      locally computed one, and it is the LOCAL value that is truncated,
//    * the send sequence counter is stored at its cipher's width and carries.
//
//  Attribution to github.com/AndyQ/NFCPassportReader (MIT) is RETAINED and
//  recorded in NOTICE, conservatively: this file's history contains derived
//  code, and reimplementing it does not retroactively clear the record.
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
    // `var` RATHER THAN `let`, AND ONLY SO THEY CAN BE WIPED. Nothing assigns
    // to either after `init`; the deinitialiser below is the whole reason they
    // are mutable. See `wipe` for what that is worth and what it is not.
    private var ksenc: [UInt8]
    private var ksmac: [UInt8]
    private var ssc: [UInt8]
    private let algorithm: SecureMessagingAlgorithm

    /// The cipher's block length, which is also the padding boundary.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — eight octets for Triple-DES,
    /// sixteen for AES.
    private let blockSize: Int

    /// The length of the DO'8E' cryptographic checksum, in octets.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.3 — eight, for the Triple-DES retail
    /// MAC whose output is already eight and for the AES-CMAC that is truncated
    /// to it. It is a constant of the format, not a preference.
    static let checksumLength = 8

    // MARK: - The send sequence counter

    /// The width of the send sequence counter, in octets.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.7 — eight octets for Triple-DES,
    /// SIXTEEN for AES. The counter is stored at this width and the increment
    /// carries across all of it, so the field wraps where the standard says it
    /// wraps and nowhere earlier.
    static func counterWidth(for algorithm: SecureMessagingAlgorithm) -> Int {
        algorithm == .des ? 8 : 16
    }

    /// The counter a session starts from when PACE completes: zero, at the
    /// width the cipher requires. spec-cite ICAO Doc 9303 part 11 9.8.7.
    public static func zeroedCounter(for algorithm: SecureMessagingAlgorithm) -> [UInt8] {
        [UInt8](repeating: 0, count: counterWidth(for: algorithm))
    }

    /// Brings a caller-supplied counter to the width its cipher specifies.
    ///
    /// A short value is a big-endian number and is zero-extended on the LEFT; a
    /// value wider than the field keeps its low-order octets. Callers that want
    /// the starting value should ask `zeroedCounter(for:)` for it rather than
    /// assume a width.
    private static func normalised(counter: [UInt8],
                                   for algorithm: SecureMessagingAlgorithm) -> [UInt8] {
        let width = counterWidth(for: algorithm)
        if counter.count == width {
            return counter
        }
        if counter.count > width {
            return [UInt8](counter.suffix(width))
        }
        return [UInt8](repeating: 0, count: width - counter.count) + counter
    }

    public init(algorithm: SecureMessagingAlgorithm, ksenc: [UInt8], ksmac: [UInt8], ssc: [UInt8]) {
        self.ksenc = ksenc
        self.ksmac = ksmac
        self.ssc = Self.normalised(counter: ssc, for: algorithm)
        self.algorithm = algorithm
        self.blockSize = algorithm == .des ? 8 : 16
    }

    /// The session keys do not outlive the session.
    ///
    /// A `SecureMessaging` is constructed inside a `withTransport` body, used by
    /// one interpreter, and destroyed when the body returns — that is already
    /// stated in docs/API-NAMES.md §1.1 as the reason it is deliberately not
    /// shareable. This makes the keys' lifetime the same as the object's rather
    /// than the allocator's, which is the most a deterministic deinitialiser can
    /// buy. The Kotlin twin CANNOT DO THIS AT ALL and says so where the keys are
    /// declared: the JVM offers no deterministic destruction, and a finaliser is
    /// not one.
    ///
    /// What it does not do is at `wipe`, and is not repeated here in softer
    /// words.
    deinit {
        wipe(&ksenc)
        wipe(&ksmac)
        wipe(&ssc)
    }

    /// The counter as it currently stands, at its cipher's width.
    ///
    /// Internal, and it exists because the width is otherwise unobservable: a
    /// counter that wraps at the eighth octet and one that carries into the
    /// ninth produce identical bytes for the first 2^64 exchanges, so no test
    /// written against `protect` alone can tell them apart until the boundary.
    var sendSequenceCounter: [UInt8] { ssc }

    /// Increments the send sequence counter, carrying across its full width.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.7 — the counter is incremented
    /// before every command and before every response.
    ///
    /// It increments THE STORED OCTETS. Folding it into a `UInt64` is an
    /// eight-octet counter whatever the cipher: under AES the upper half of the
    /// sixteen-octet field can never be reached, and at 2^64 exchanges the
    /// counter returns to zero instead of carrying — repeating every
    /// initialisation vector and every checksum input from the start of the
    /// session, which is the one failure a counter exists to prevent.
    private func incrementedCounter() -> [UInt8] {
        var counter = ssc
        for index in stride(from: counter.count - 1, through: 0, by: -1) {
            let (sum, carried) = counter[index].addingReportingOverflow(1)
            counter[index] = sum
            if !carried {
                break
            }
        }
        return counter
    }

    // MARK: - Protecting a command

    /// Protects a command APDU, following §9.8.5.1 in its own order.
    ///
    /// PLAIN `throws`, AND THAT IS DELIBERATE. Every failure this method raises
    /// itself is a `CardError`, but the last statement re-encodes the protected
    /// bytes through `CommandAPDU(rawEncoding:)`, which is
    /// `throws(TransportError)`. Widening to `CardError` would mean wrapping
    /// that as `CardError.transport(...)`, changing the value a caller catches;
    /// a refactor may not do that. Narrowing is not available either, because
    /// the secure messaging failures genuinely are `CardError`.
    ///
    /// `unprotect` below IS typed: it raises nothing but `CardError`.
    public func protect(apdu: CommandAPDU) throws -> CommandAPDU {
        // Step 1 — §9.8.7. The counter advances before the command is built,
        // because it is the first thing the checksum is computed over.
        ssc = incrementedCounter()

        // Step 2 — §9.8.5.1. Mask the class byte and pad the header.
        let commandHeader = paddedCommandHeader(of: apdu)

        // Step 3 — §9.8.4 and §9.8.6.1. DO'87' carries the enciphered command
        // data and is present only when the command has a data field.
        var do87: [UInt8] = []
        if let commandData = apdu.data {
            do87 = try buildDO87(commandData: commandData)
        }

        // Step 4 — §9.8.4. DO'97' carries the expected response length and is
        // present only when the command has an Le field.
        let expectedLength = expectedResponseLength(of: apdu)
        var do97: [UInt8] = []
        if let expectedLength {
            do97 = try buildDO97(expectedLength: expectedLength)
        }

        // Step 5 — §9.8.3. The checksum is computed over the send sequence
        // counter followed by the padded header and the data objects, the whole
        // concatenation padded again. Named M and N after the specification
        // text; see .swiftlint.yml on ISO vocabulary.
        let M = commandHeader + do87 + do97
        let N = pad(ssc + M, blockSize: blockSize)
        let do8e = try buildDO8E(over: N)

        // Step 6 — §9.8.5.1. Assemble.
        let protectedAPDU = try assembleProtectedCommand(header: commandHeader,
                                                         objects: do87 + do97 + do8e,
                                                         expectedLength: expectedLength)
        Logger.secureMessaging.debug("protected APDU is \(protectedAPDU.count) octets")
        return try CommandAPDU(rawEncoding: protectedAPDU)
    }

    /// The command header, with secure messaging signalled in the class byte and
    /// the four octets padded to a block.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.5.1 — bits b4 and b3 of the class
    /// byte are set to indicate secure messaging with a header that is
    /// authenticated, and the four-octet header is then padded with ISO/IEC
    /// 7816-4 padding method 2.
    ///
    /// The mask is an OR, not an assignment: bit b5 of the class byte is
    /// ISO/IEC 7816-4's command-chaining bit and belongs to the command, not to
    /// secure messaging. GENERAL AUTHENTICATE sets it on every step of PACE but
    /// the last, and overwriting the class byte would silently un-chain them.
    private func paddedCommandHeader(of apdu: CommandAPDU) -> [UInt8] {
        pad([apdu.cla | 0x0C, apdu.ins, apdu.p1, apdu.p2], blockSize: blockSize)
    }

    /// DO'87' — the enciphered command data.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — the command data is padded
    /// with ISO/IEC 7816-4 padding method 2 and enciphered under KSenc: with
    /// Triple-DES in CBC mode under a zero initialisation vector, or with AES in
    /// CBC mode under an initialisation vector derived from the counter.
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the value of DO'87' is the
    /// padding-content indicator 0x01 followed by the cryptogram.
    private func buildDO87(commandData: [UInt8]) throws(CardError) -> [UInt8] {
        let cryptogram = encipher(pad(commandData, blockSize: blockSize))
        // The cipher signals failure with an empty result. Building a data
        // object around nothing would send the card a well-formed command with
        // no command data in it, and the failure would surface as a status word
        // from an operation that never happened.
        guard !cryptogram.isEmpty else {
            throw CardError.secureMessagingWrapFailed(reason: "unable to encipher the command data")
        }
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — the tag of DO'87' and the
        // padding-content indicator that opens its value, from the standard.
        let value = [0x01] + cryptogram
        return try [0x87] + toAsn1Length(value.count) + value
    }

    /// DO'97' — the expected response length.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — DO'97' carries the Le field of
    /// the unprotected command.
    private func buildDO97(expectedLength: Int) throws(CardError) -> [UInt8] {
        let value = try encodedExpectedLength(expectedLength)
        return try [0x97] + toAsn1Length(value.count) + value
    }

    /// DO'8E' — the cryptographic checksum.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is computed with
    /// the algorithm the cipher implies and carried in DO'8E', truncated to
    /// eight octets.
    private func buildDO8E(over authenticatedData: [UInt8]) throws(CardError) -> [UInt8] {
        let checksum = mac(algorithm: algorithm, key: ksmac, msg: authenticatedData)
        // TRUNCATION IS ONLY VALID DOWNWARDS. A checksum shorter than eight
        // octets means the MAC could not be computed; padding it out would
        // manufacture a checksum, and sending one is worse than sending none.
        guard checksum.count >= Self.checksumLength else {
            throw CardError.secureMessagingWrapFailed(reason: "unable to compute the command checksum")
        }
        let truncated = [UInt8](checksum[0..<Self.checksumLength])
        return try [0x8E] + toAsn1Length(truncated.count) + truncated
    }

    /// The expected response length of the unprotected command, or nil when it
    /// carries no Le field at all.
    ///
    /// spec-cite ISO/IEC 7816-4 5.1 — a short Le field of 0x00 means 256 octets
    /// are expected, and an extended one of 0x0000 means 65536. Zero is not
    /// "expect nothing"; the encoding cannot express that, and a command that
    /// expects nothing simply has no Le field.
    ///
    /// INTENTIONAL BEHAVIOUR CHANGE, on a path this library does not reach.
    /// The transplanted code tested `le > 0` and so treated an Le of zero as
    /// ABSENT, dropping DO'97' from a command that had asked for the maximum.
    /// The card would then be told nothing about the expected length, and
    /// §9.8.4 makes DO'97' mandatory when Le is present. `CommandAPDU` reports a
    /// short-form `0x00` as 0 rather than 256, reproducing CoreNFC's own parse,
    /// so this is the layer that has to apply the ISO meaning. Nothing in this
    /// library builds such a command today; a host that supplies one gets the
    /// standard's answer instead of a silently truncated command.
    ///
    /// A NEGATIVE value is CoreNFC's spelling of "no Le field" and is treated
    /// as absent, which is what the transplanted code did and what the rest of
    /// this package assumes.
    private func expectedResponseLength(of apdu: CommandAPDU) -> Int? {
        guard let le = apdu.le, le >= 0 else { return nil }
        return le == 0 ? 256 : le
    }

    /// The Le value as DO'97' encodes it.
    ///
    /// spec-cite ISO/IEC 7816-4 5.1 — Le is one octet for 1…256, with 0x00
    /// meaning 256, and two octets for larger values, with 0x0000 meaning 65536.
    ///
    /// INTENTIONAL BEHAVIOUR CHANGE, on a path this library does not reach with
    /// its default read policy. The transplanted code built DO'97' from the LAST
    /// OCTET of the length and special-cased only 256 and 65536, so any expected
    /// length between 257 and 65535 was silently truncated to its low octet: a
    /// read of 1024 asked the card for 0 — that is, for 256 — and the DO'97' the
    /// checksum covered did not describe the command that had been sent. It is
    /// reachable through the public `CardSession.overrideChunkSize`.
    private func encodedExpectedLength(_ expectedLength: Int) throws(CardError) -> [UInt8] {
        // spec-cite ISO/IEC 7816-4 5.1 — the short and extended Le field
        // boundaries and their two "means the maximum" encodings, from the
        // standard's length-field table and not from any card.
        switch expectedLength {
        case 1...255:
            return [UInt8(expectedLength)]
        case 256:
            return [0x00]
        case 257...65535:
            return [UInt8(truncatingIfNeeded: expectedLength >> 8),
                    UInt8(truncatingIfNeeded: expectedLength)]
        case 65536:
            return [0x00, 0x00]
        default:
            throw CardError.secureMessagingWrapFailed(
                reason: "an expected length of \(expectedLength) cannot be encoded in an Le field"
            )
        }
    }

    /// Assembles the protected command APDU.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.5.1 — the protected command carries
    /// the masked header, the data objects as its data field, and an Le field.
    /// The protected command is ALWAYS a case 4 command: even a plain command
    /// that expected nothing back now expects DO'99' and DO'8E', so an Le field
    /// is always appended and set to the maximum the chosen form can express.
    ///
    /// INTENTIONAL BEHAVIOUR CHANGE, on a path this library does not reach with
    /// its default read policy. The transplanted code decided between the short
    /// and extended length forms from the EXPECTED RESPONSE LENGTH alone — `le -
    /// 2 > 255` — and never looked at how long the data objects it had just
    /// built actually were. A protected command whose data objects exceeded 255
    /// octets therefore got a SHORT Lc field, into which the helper wrote two
    /// octets: a malformed APDU, produced silently, for any command carrying
    /// more than about 247 octets of data without a large Le. That is reachable
    /// through the public `CardSession.performSecurityOperation`.
    ///
    /// spec-cite ISO/IEC 7816-4 5.1 — an APDU uses extended length fields when
    /// its data field exceeds 255 octets or it expects more than 256 octets
    /// back, and the two length fields cannot take different forms in one APDU.
    /// The rule now reads both, which also corrects an off-by-one: an expected
    /// length of exactly 257 needs the extended form and used to get the short.
    private func assembleProtectedCommand(header: [UInt8],
                                          objects: [UInt8],
                                          expectedLength: Int?) throws(CardError) -> [UInt8] {
        let usesExtendedFields = objects.count > 255 || (expectedLength ?? 0) > 256
        guard objects.count <= 0xFFFF else {
            throw CardError.secureMessagingWrapFailed(
                reason: "the protected data field is \(objects.count) octets, which no Lc field can express"
            )
        }
        var protectedAPDU = [UInt8](header[0..<4])
        if usesExtendedFields {
            protectedAPDU += [0x00,
                              UInt8(truncatingIfNeeded: objects.count >> 8),
                              UInt8(truncatingIfNeeded: objects.count)]
        } else {
            protectedAPDU += [UInt8(objects.count)]
        }
        protectedAPDU += objects
        protectedAPDU += usesExtendedFields ? [0x00, 0x00] : [0x00]
        return protectedAPDU
    }

    // MARK: - Unprotecting a response

    /// Unprotects a response APDU, verifying its checksum before returning
    /// anything from it.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response carries
    /// an optional DO'87', a mandatory DO'99' holding the processing status, and
    /// a mandatory DO'8E' holding the checksum over them.
    ///
    /// NO SUCCESSFUL RESPONSE LEAVES THIS METHOD UNVERIFIED, AND THAT IS THE
    /// WHOLE POINT OF THE THROWS. Two paths in the transplanted version returned
    /// a synthesised `ResponseAPDU` on a malformed response and jumped clean
    /// over the checksum verification:
    ///
    ///   - the length guard returned two octets of the body as a status word.
    ///     A two-octet body under a success status produced a FORGED,
    ///     UNAUTHENTICATED SUCCESS, and with a DO'87' present those two octets
    ///     are anywhere in the body — so the forged status word was
    ///     attacker-chosen outright. Any operation whose result the caller reads
    ///     from the status word could be faked: PIN changed, card unblocked.
    ///   - the DO'99' tag check returned early, again unauthenticated and with
    ///     attacker-chosen status octets. Its `&&` was wrong on its own terms
    ///     too: it fired only when the tag AND the length were both wrong.
    ///
    /// Once secure messaging is established there is no such thing as a valid
    /// unauthenticated response. A protected response that cannot be verified is
    /// a card that has already failed, not a success to pass upward. THE STATUS
    /// RETURNED IS THE AUTHENTICATED DO'99' — the shape guard below says why.
    public func unprotect(rapdu: ResponseAPDU) throws(CardError) -> ResponseAPDU {
        ssc = incrementedCounter()

        let body = rapdu.rawEncoding // the data field plus the two outer status octets
        let outerStatusWordOctets = 2 // and those two are the trailer

        // A secure messaging error is reported in the clear, outside the
        // channel; pass it straight up rather than trying to verify it.
        //
        // "IN THE CLEAR" IS A SHAPE, NOT A STATUS WORD, AND THE STATUS WORD
        // IS THE TEST THIS GUARD USED TO APPLY. spec-cite ISO/IEC 7816-4 5.1.3
        // — 62xx and 63xx are WARNINGS from a COMPLETED process (6282, end of
        // file before Ne octets; 63Cx, x retries left), and many cards MIRROR
        // the authenticated DO'99' status into the outer, unauthenticated
        // trailer. Requiring success outside routed fully verifiable responses
        // AROUND their own verification — the first real card this library met
        // (2026-09-12, through a host) lost its mirrored-warning signature to
        // exactly that, and no profile statusWords mapping of a warning ever
        // took effect on a verified value until this guard changed.
        // spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the data objects live in
        // the response data field: an EMPTY data field, and that alone, is the
        // cleartext secure messaging error (spec-cite ISO/IEC 7816-4 5.1.3 —
        // 6987, 6988), and a response carrying ANYTHING is verified below,
        // whatever its trailer says: a status word can never bypass the checksum.
        if body.count == outerStatusWordOctets && !rapdu.statusWord.isSuccess {
            return rapdu
        }

        // DO'87' — present when the response returns data.
        var do87: [UInt8] = []
        var cryptogram: [UInt8] = []
        var offset = 0
        if body[0] == 0x87 {
            let (valueLength, lengthFieldSize) = try asn1Length([UInt8](body[1...]))
            offset = 1 + lengthFieldSize
            guard offset < body.count else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            // spec-cite ICAO Doc 9303 part 11 9.8.4 — the value of DO'87'
            // begins with the padding-content indicator 0x01.
            guard body[offset] == 0x01 else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            guard valueLength >= 1, offset + valueLength <= body.count else {
                throw CardError.secureMessagingDataObjectMalformed(tag: 0x87)
            }
            do87 = [UInt8](body[0..<offset + valueLength])
            cryptogram = [UInt8](body[offset + 1..<offset + valueLength])
            offset += valueLength
        }

        // DO'99' — MANDATORY. Past the shape guard above, the response carries
        // a data field, so it is protected and must carry both DO'99' and
        // DO'8E'. The guard leaves at least one octet beyond DO'99' for the
        // DO'8E' tag.
        guard body.count >= offset + 5 else {
            Logger.secureMessaging.error("protected response is too short to carry DO'99' and DO'8E'")
            throw CardError.secureMessagingDataObjectMalformed(tag: 0x99)
        }
        let do99 = [UInt8](body[offset..<offset + 4])
        let sw1 = body[offset + 2]
        let sw2 = body[offset + 3]
        offset += 4
        // spec-cite ICAO Doc 9303 part 11 9.8.4 — DO'99' is the tag 0x99, a
        // length of two, and the two status octets.
        guard do99[0] == 0x99, do99[1] == 0x02 else {
            Logger.secureMessaging.error("malformed DO'99'")
            throw CardError.secureMessagingDataObjectMalformed(tag: 0x99)
        }

        // DO'8E' — MANDATORY.
        guard body[offset] == 0x8E else {
            throw CardError.secureMessagingMissingMandatoryObject
        }
        guard offset + 2 <= body.count else {
            throw CardError.secureMessagingDataObjectMalformed(tag: 0x8E)
        }
        let declaredLength = Int(body[offset + 1])
        // THE LENGTH IS PART OF THE FORMAT, NOT A CONSEQUENCE OF THE COMPARE.
        // §9.8.3 makes the checksum eight octets, for the Triple-DES retail MAC
        // and the truncated AES-CMAC alike. Relying on the constant-time
        // comparison to reject a length mismatch as a side effect left the
        // accepted set undefined — a full 16-octet CMAC was waved through — and
        // meant no test could distinguish rejection-for-length from
        // rejection-for-content.
        guard declaredLength == Self.checksumLength else {
            Logger.secureMessaging.error("DO'8E' is \(declaredLength) octets; \(Self.checksumLength) required")
            throw CardError.secureMessagingDataObjectMalformed(tag: 0x8E)
        }
        // NOTHING MAY FOLLOW THE CHECKSUM, AND THIS USED TO BE `<=`.
        //
        // spec-cite ICAO Doc 9303 part 11 9.8.5.2 — the protected response is
        // DO'87' (optional), DO'99', DO'8E', and then the response's own status
        // word. DO'8E' is the LAST data object; the standard leaves no room
        // after it.
        //
        // With `<=`, anything a card — or whoever holds the link — appended
        // after the checksum was silently discarded. The checksum is computed
        // over the counter, DO'87' and DO'99' only, so those trailing octets
        // were never authenticated by anything, and "everything after the
        // authenticated region is dropped" and "the response is authenticated"
        // cannot both be true of the same bytes. Length is the only thing that
        // distinguishes them, so length is checked.
        //
        // The comparison is against `body.count - 2`: `body` is the data field
        // FOLLOWED BY the two status octets (`ResponseAPDU.rawEncoding`) — the
        // outer, unauthenticated status word, OUTSIDE the checksum's coverage.
        // The caller receives DO'99''s status; see the note at the return.
        guard offset + 2 + declaredLength == body.count - outerStatusWordOctets else {
            Logger.secureMessaging.error("data follows DO'8E' in a protected response")
            throw CardError.secureMessagingDataObjectMalformed(tag: 0x8E)
        }
        let cardChecksum = [UInt8](body[offset + 2..<offset + 2 + declaredLength])

        // spec-cite ICAO Doc 9303 part 11 9.8.3 — the response checksum is
        // computed over the counter followed by DO'87' and DO'99', padded.
        let authenticated = pad(ssc + do87 + do99, blockSize: blockSize)
        let computed = mac(algorithm: algorithm, key: ksmac, msg: authenticated)
        // TRUNCATION BELONGS ON THE LOCALLY COMPUTED VALUE. The transplanted
        // code truncated the CARD'S checksum and compared it against itself, so
        // under AES — where the CMAC is sixteen octets and that branch always
        // ran — response integrity was never verified at all. The card's
        // checksum is evidence and is never rewritten.
        guard computed.count >= Self.checksumLength else {
            Logger.secureMessaging.error("unable to compute the response checksum")
            throw CardError.secureMessagingChecksumMismatch
        }
        let expected = [UInt8](computed[0..<Self.checksumLength])
        // Constant time: the card's checksum is attacker-influenced and an
        // early-exit comparison leaks the expected value one octet at a time.
        guard constantTimeEquals(cardChecksum, expected) else {
            Logger.secureMessaging.error("response checksum mismatch")
            throw CardError.secureMessagingChecksumMismatch
        }

        // Only now, with the response authenticated, is any of it decoded.
        var data: [UInt8] = []
        if !cryptogram.isEmpty {
            let plaintext = decipher(cryptogram)
            guard !plaintext.isEmpty else {
                throw CardError.secureMessagingWrapFailed(reason: "unable to decipher the response data")
            }
            data = try unpad(plaintext)
        }
        // THE STATUS RETURNED IS THE AUTHENTICATED DO'99'. A DISAGREEING
        // OUTER TRAILER IS DELIBERATELY NOT A REFUSAL: it sits outside
        // DO'8E''s coverage, so refusing on a mismatch would hand two
        // rewritable, unauthenticated octets a veto over a fully verified
        // response. No clause binds the two — spec-cite ICAO Doc 9303 part 11
        // 9.8.5.2 puts the status in DO'99', not the trailer — and once the
        // checksum verifies, the trailer is not read at all.
        return ResponseAPDU(data: data, sw1: sw1, sw2: sw2)
    }

    // MARK: - The cipher, and the initialisation vector it takes

    /// spec-cite ICAO Doc 9303 part 11 9.8.6.1 — under Triple-DES the
    /// initialisation vector is zero; under AES it is the send sequence counter
    /// enciphered in ECB mode under KSenc.
    ///
    /// The counter is already the sixteen octets §9.8.7 requires and is not
    /// widened here. It used to be stored eight octets wide and zero-extended at
    /// each point of use, which is where the wrapping counter came from.
    private func initialisationVector() -> [UInt8] {
        algorithm == .des ? [UInt8](repeating: 0, count: 8) : aesECBEncrypt(key: ksenc, message: ssc)
    }

    private func encipher(_ paddedData: [UInt8]) -> [UInt8] {
        switch algorithm {
        case .des:
            return tripleDESEncrypt(key: ksenc, message: paddedData, iv: initialisationVector())
        case .aes:
            return aesEncrypt(key: ksenc, message: paddedData, iv: initialisationVector())
        }
    }

    private func decipher(_ cryptogram: [UInt8]) -> [UInt8] {
        switch algorithm {
        case .des:
            return tripleDESDecrypt(key: ksenc, message: cryptogram, iv: initialisationVector())
        case .aes:
            return aesDecrypt(key: ksenc, message: cryptogram, iv: initialisationVector())
        }
    }
}
