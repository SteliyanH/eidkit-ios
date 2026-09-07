//
//  SpecCipherVectorTests.swift
//  EIDKitTests
//
//  AES-CMAC and the AES block-cipher modes, against the standards.
//
//  THE EASIEST PLACE TO PROVE THE HARNESS ITSELF WORKS, which is why it is
//  here. RFC 4493 and NIST SP 800-38A/B are unambiguous, widely reproduced and
//  arithmetically unforgiving; if the loader, the hex decoding or the plumbing
//  in this corpus were wrong, these would be the first vectors to say so.
//
//  BSI TR-03110 makes AES-CMAC the secure-messaging checksum for every AES PACE
//  cipher suite, and makes AES-CBC the encryption for DO'87'. So these are not
//  merely primitive tests: they are the floor the rest of the corpus stands on.
//
//  RFC 4493 tabulates four message lengths. Secure messaging produces every
//  length, and the interesting ones — a partial final block, an exact block
//  boundary — are mostly not among the four. The corpus therefore carries every
//  length from 1 to 48 octets under the RFC 4493 key, computed by BouncyCastle,
//  with the published four used as the anchor that BouncyCastle is right.
//
//  SPDX-License-Identifier: MIT
//

import OpenSSL
import Testing
@testable import EIDKit

@Suite("AES-CMAC and AES modes against the published vectors")
struct SpecCipherVectorTests {

    private let corpus: SpecCorpus

    init() throws { corpus = try SpecCorpus.load() }

    /// RFC 4493 §4 and NIST SP 800-38B Appendix D.1–D.3, plus the BouncyCastle
    /// fill-in at every length the published tables skip.
    @Test
    func aesCMACMatchesTheCorpus() {
        var published = 0
        var computed = 0
        for vector in corpus.vectors(in: "aesCmac") {
            let produced = OpenSSLUtils.generateAESCMAC(key: vector.inputBytes("keyHex"),
                                                        message: vector.inputBytes("messageHex"))
            #expect(bytesToHex(produced) == vector.expectedHex("macHex"), "\(vector.citation)")
            if vector.provenance.isPublished { published += 1 } else { computed += 1 }
        }
        // The anchor matters as much as the values: if the published half ever
        // stops running, the BouncyCastle half is unmoored.
        #expect(published >= 12, "only \(published) published CMAC vectors ran")
        #expect(computed >= 44, "only \(computed) computed CMAC vectors ran")
    }

    /// NIST SP 800-38A Appendix F.1 — ECB. `aesECBEncrypt` is the function that
    /// turns the send sequence counter into the AES secure-messaging
    /// initialisation vector, so it is on the critical path even though nothing
    /// else in this library encrypts in ECB mode.
    @Test
    func aesECBMatchesSP80038A() {
        for vector in corpus.vectors(in: "aesMode")
        where vector.vectorName.contains("-ecb-") {
            let produced = aesECBEncrypt(key: vector.inputBytes("keyHex"),
                                         message: vector.inputBytes("plainHex"))
            #expect(bytesToHex(produced) == vector.expectedHex("cipherHex"), "\(vector.citation)")
        }
    }

    /// NIST SP 800-38A Appendix F.2 — CBC, in both directions. ICAO 9303 uses
    /// CBC with no padding for DO'87', the padding being ISO 7816-4 method 2
    /// applied before encryption.
    @Test
    func aesCBCMatchesSP80038AInBothDirections() {
        for vector in corpus.vectors(in: "aesMode")
        where vector.vectorName.contains("-cbc-") {
            let key = vector.inputBytes("keyHex")
            let iv = vector.inputBytes("ivHex")
            let plain = vector.inputBytes("plainHex")
            let encrypted = aesEncrypt(key: key, message: plain, iv: iv)
            #expect(bytesToHex(encrypted) == vector.expectedHex("cipherHex"), "\(vector.citation)")
            let decrypted = aesDecrypt(key: key, message: vector.expectedBytes("cipherHex"), iv: iv)
            #expect(bytesToHex(decrypted) == bytesToHex(plain), "\(vector.citation) — decrypt")
        }
    }

    /// The curves PACE runs over, pinned against the documents that define
    /// them. A wrong generator would make every mapping vector below wrong in
    /// the same direction, and nothing else in the corpus would notice.
    @Test
    func curveGeneratorsMatchTheirDefiningDocuments() throws {
        for vector in corpus.vectors(in: "curveParameters") {
            let nid = try #require(Self.curveIdentifiers[vector.inputText("curve")],
                                   "\(vector.citation) names a curve this test does not know")
            let generator = try #require(OpenSSLTestKeys.standardGeneratorOctets(nid: nid))
            #expect(bytesToHex(generator) == vector.expectedHex("generatorHex"), "\(vector.citation)")
        }
    }

    private static let curveIdentifiers: [String: Int32] = [
        "brainpoolP256r1": NID_brainpoolP256r1,
        "prime256v1": NID_X9_62_prime256v1
    ]
}
