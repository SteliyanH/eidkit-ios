//
//  SecureMessagingWarningStatusTests.swift
//  EIDKitTests
//
//  A PROTECTED RESPONSE UNDER A WARNING STATUS WORD IS STILL A PROTECTED
//  RESPONSE.
//
//  THE PROOF THAT THE WARNING-STATUS DEFECT WAS REAL. `unprotect` used to open
//  with a guard that passed EVERY non-success outer status word straight up,
//  unverified — written for the secure messaging errors a card reports in the
//  clear, but tested with `isSuccess`, which is strictly "equals normal
//  processing". spec-cite ISO/IEC 7816-4 5.1.3 — 62xx and 63xx are WARNINGS:
//  the process completed. Many cards mirror the authenticated DO'99' status
//  into the outer, unauthenticated trailer, and against those cards every
//  warning-status answer — a signature shorter than the profile asked for, a
//  retry counter — was routed AROUND its own verification and discarded
//  upstream as an unexplained status word.
//
//  FOUND BY THE FIRST REAL CARD THIS LIBRARY EVER MET, 2026-09-12, through a
//  host, after every test on both platforms passed: the suites drove
//  `unprotect` only with the outer trailer a simulated card writes, which is
//  the success the guard expected. The octets in this file are INVENTED
//  equivalents of that card's shape; no value here came off a card.
//
//  These tests build the data objects with the same primitives the
//  implementation uses, which is deliberate: they are not known-answer tests —
//  SpecSecureMessagingVectorTests owns those — they are tests of WHICH PATH a
//  response takes through `unprotect`. The Android twin carries this suite
//  under the same name, test for test.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
@testable import EIDKit

@Suite
struct SecureMessagingWarningStatusTests {

    // Invented key material, BUILT rather than spelled, mirroring the twin:
    // these tests care only that the two keys differ. Nothing here came off a
    // card.
    private let ksenc = (0..<Self.aesKeyOctets).map { UInt8($0) }
    private let ksmac = (0..<Self.aesKeyOctets).map { UInt8($0 + Self.aesKeyOctets) }

    private func session() -> SecureMessaging {
        SecureMessaging(algorithm: .aes,
                        ksenc: ksenc,
                        ksmac: ksmac,
                        ssc: SecureMessaging.zeroedCounter(for: .aes))
    }

    /// The counter a fresh session holds when it verifies its first response.
    private func counterAtOne() -> [UInt8] {
        var counter = SecureMessaging.zeroedCounter(for: .aes)
        counter[counter.count - 1] = 1
        return counter
    }

    /// spec-cite ISO/IEC 7816-4 5.1.3, table 6 — 6282, "end of file or record
    /// reached before reading Ne bytes". A WARNING from the standard's generic
    /// interindustry table, not any card's reinterpretation of one.
    private func endOfFileWarning() -> StatusWord { StatusWord(0x6282) }

    /// spec-cite ISO/IEC 7816-4 5.1.3, table 6 — 63Cx, verification failed
    /// with x retries remaining. The retry count here is invented.
    private func retriesRemainingWarning() -> StatusWord { StatusWord(0x63C2) }

    /// Assembles a protected response the way a card does, at the counter a
    /// fresh session holds when it verifies its first response.
    ///
    /// spec-cite ICAO Doc 9303 part 11 9.8.4 and 9.8.5.2 — DO'87' is the
    /// padding-content indicator and the cryptogram, DO'99' is the two status
    /// octets, DO'8E' is the checksum over the counter, DO'87' and DO'99'. The
    /// tags and the indicator are the standard's own, identical for every card.
    private func protectedResponse(plaintext: [UInt8]?,
                                   inner: StatusWord,
                                   outer: StatusWord,
                                   corruptChecksum: Bool = false) throws -> ResponseAPDU {
        let counter = counterAtOne()
        var do87: [UInt8] = []
        if let plaintext {
            let cryptogram = aesEncrypt(key: ksenc,
                                        message: pad(plaintext, blockSize: Self.aesBlockOctets),
                                        iv: aesECBEncrypt(key: ksenc, message: counter))
            do87 = try [Self.tagDO87] + toAsn1Length(cryptogram.count + 1)
                + [Self.paddingContentIndicator] + cryptogram
        }
        let do99: [UInt8] = [Self.tagDO99, 2, inner.sw1, inner.sw2]
        let macInput = pad(counter + do87 + do99, blockSize: Self.aesBlockOctets)
        var checksum = [UInt8](mac(algorithm: .aes, key: ksmac, msg: macInput)[0..<Self.checksumOctets])
        if corruptChecksum { checksum[0] ^= 1 }
        let do8e = [Self.tagDO8E, UInt8(Self.checksumOctets)] + checksum
        return ResponseAPDU(data: do87 + do99 + do8e, statusWord: outer)
    }

    /// THE DISCOVERY, AS A FIXTURE. A signature shorter than the profile asked
    /// for arrives in DO'87' under a DO'99' carrying the end-of-file warning,
    /// checksummed in DO'8E', with the card mirroring the authenticated status
    /// into the outer trailer. A fully protected, fully verifiable response —
    /// it must be verified, decrypted and returned, not passed up raw.
    @Test
    func aProtectedResponseWithAWarningStatusIsVerifiedAndDecrypted() throws {
        // An invented stand-in for the signature: a counting pattern, no card's.
        let signature = (0..<Self.signatureOctets).map { UInt8(truncatingIfNeeded: $0 * Self.signatureStride) }
        let warning = endOfFileWarning()
        let response = try protectedResponse(plaintext: signature, inner: warning, outer: warning)
        let recovered = try session().unprotect(rapdu: response)
        #expect(recovered.data == signature, "the data must be decrypted and returned")
        #expect(recovered.statusWord == warning, "the status must be the authenticated DO'99'")
    }

    /// THE SAME DEFECT ON THE PIN PATH. A card that mirrors 63Cx outward had
    /// its retry report passed up raw: never authenticated, never decrypted,
    /// and a profile's statusWords mapping of it never took effect on a
    /// verified value. The retry counter must survive verification.
    @Test
    func aProtectedWrongPinReportIsVerifiedAndItsRetryCounterSurvives() throws {
        let warning = retriesRemainingWarning()
        let response = try protectedResponse(plaintext: nil, inner: warning, outer: warning)
        let recovered = try session().unprotect(rapdu: response)
        #expect(recovered.data.isEmpty, "a DO'99'-only response decrypts to no data")
        #expect(recovered.statusWord == warning, "the retry counter is DO'99''s, authenticated")
    }

    /// A WARNING STATUS MUST NEVER BECOME A WAY AROUND THE CHECKSUM. A
    /// response that carries DO'8E' is verified whatever its outer trailer
    /// says, and a checksum that fails is a throw — otherwise this fix would
    /// be a hole: anyone on the link could exempt a forged response from
    /// verification by writing a warning into the two unauthenticated trailer
    /// octets.
    @Test
    func aChecksumFailureUnderAWarningStatusStillThrows() throws {
        let warning = endOfFileWarning()
        let forged = try protectedResponse(plaintext: [UInt8](repeating: 0xAA, count: 4),
                                           inner: warning,
                                           outer: warning,
                                           corruptChecksum: true)
        let error = #expect(throws: CardError.self) {
            try session().unprotect(rapdu: forged)
        }
        #expect(error == .secureMessagingChecksumMismatch)
    }

    /// THE AUTHENTICATED STATUS WINS, IN BOTH DIRECTIONS. The outer trailer
    /// sits outside DO'8E''s coverage, so whoever holds the link can rewrite
    /// it freely; nothing it says may change what a verified response means.
    /// A disagreement is deliberately NOT a refusal — refusing would hand two
    /// unauthenticated octets a veto over a response whose every authenticated
    /// octet verified. The decision is argued at the return in `unprotect`.
    @Test
    func theAuthenticatedStatusWinsOverTheOuterTrailer() throws {
        let warning = endOfFileWarning()
        // A card that does not mirror: success outside, warning inside.
        let insideOnly = try session().unprotect(
            rapdu: try protectedResponse(plaintext: nil, inner: warning, outer: .success)
        )
        #expect(insideOnly.statusWord == warning)
        // The other direction: a trailer rewritten to a warning around an
        // authenticated success changes nothing.
        let outsideOnly = try session().unprotect(
            rapdu: try protectedResponse(plaintext: nil, inner: .success, outer: warning)
        )
        #expect(outsideOnly.statusWord == .success)
    }

    /// A GENUINE SECURE MESSAGING ERROR STILL PASSES THROUGH UNTOUCHED. It
    /// arrives with NO data objects at all — that shape, not the status word,
    /// is what marks a response as reported outside the channel.
    ///
    /// spec-cite ISO/IEC 7816-4 5.1.3 — 6987 "expected secure messaging data
    /// objects missing" and 6988 "secure messaging data objects incorrect",
    /// the two failures a card cannot answer through the channel that just
    /// failed.
    @Test
    func aCleartextSecureMessagingErrorStillPassesThroughUntouched() throws {
        for failure in [ResponseAPDU(data: [], statusWord: StatusWord(0x6987)),
                        ResponseAPDU(data: [], statusWord: StatusWord(0x6988))] {
            let passed = try session().unprotect(rapdu: failure)
            #expect(passed.statusWord == failure.statusWord)
            #expect(passed.data.isEmpty, "nothing is decoded on the cleartext path")
        }
    }

    /// THE COUNTER ADVANCES EXACTLY ONCE ON EVERY PATH OUT OF `unprotect` —
    /// the verified success, the verified warning, the cleartext pass-through
    /// and the checksum refusal alike. spec-cite ICAO Doc 9303 part 11 9.8.7 —
    /// the counter is incremented for every response, whatever happens to it;
    /// a counter that skipped or doubled on one path would desynchronise every
    /// exchange that follows.
    @Test
    func theCounterAdvancesExactlyOnceOnEveryUnprotectPath() throws {
        let warning = endOfFileWarning()
        let paths: [(name: String, run: (SecureMessaging) throws -> Void)] = [
            ("verified success", {
                _ = try $0.unprotect(rapdu: try self.protectedResponse(plaintext: nil,
                                                                       inner: .success,
                                                                       outer: .success))
            }),
            ("verified warning", {
                _ = try $0.unprotect(rapdu: try self.protectedResponse(plaintext: nil,
                                                                       inner: warning,
                                                                       outer: warning))
            }),
            // spec-cite ISO/IEC 7816-4 5.1.3 — 6988, a secure messaging error
            // reported in the clear.
            ("cleartext error", {
                _ = try $0.unprotect(rapdu: ResponseAPDU(data: [], statusWord: StatusWord(0x6988)))
            }),
            ("checksum refusal", {
                _ = try? $0.unprotect(rapdu: try self.protectedResponse(plaintext: nil,
                                                                        inner: warning,
                                                                        outer: warning,
                                                                        corruptChecksum: true))
            })
        ]
        for path in paths {
            let session = session()
            try path.run(session)
            #expect(session.sendSequenceCounter == counterAtOne(),
                    "the counter after one response (\(path.name))")
        }
    }

    // The four values below are the standard's own, identical for every
    // ISO 7816 card, and each line carries its clause.

    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'87' tag.
    private static let tagDO87: UInt8 = 0x87

    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'99' tag.
    private static let tagDO99: UInt8 = 0x99

    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the DO'8E' tag.
    private static let tagDO8E: UInt8 = 0x8E

    /// spec-cite ICAO Doc 9303 part 11 9.8.4 — the padding-content indicator.
    private static let paddingContentIndicator: UInt8 = 0x01

    /// spec-cite ICAO Doc 9303 part 11 9.8.3 — the checksum is eight octets.
    private static let checksumOctets = 8

    /// An AES-128 key and the AES block are sixteen octets. LENGTHS, not values.
    private static let aesKeyOctets = 16

    private static let aesBlockOctets = 16

    // The invented signature's LENGTH and the stride of its counting pattern,
    // DERIVED rather than spelled, mirroring the twin.
    private static let signatureOctets = aesBlockOctets * 4

    private static let signatureStride = checksumOctets - 1
}
