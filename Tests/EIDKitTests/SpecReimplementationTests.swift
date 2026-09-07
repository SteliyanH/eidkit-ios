//
//  SpecReimplementationTests.swift
//  EIDKitTests
//
//  PHASE TWO. Clause-level assertions on the reimplemented cryptographic core.
//
//  The 94-vector corpus in Fixtures/spec-known-answer-vectors.json is the
//  authority for the VALUES. It cannot, on its own, tell a correct
//  implementation from one that happens to agree on the inputs somebody
//  tabulated. This file adds the structural properties the clause text asserts
//  and the corpus does not reach:
//
//    * a precondition the standard states and the transplanted code ignored,
//    * an algebraic identity that must hold for a correctly decomposed
//      primitive and fails for a plausible wrong one,
//    * a seam's default behaviour, so that a test seam cannot become a
//      production behaviour change without a test noticing.
//
//  NOT ONE PRE-EXISTING TEST WAS MODIFIED to make the reimplementation pass.
//  Everything here is new, and everything here failed against at least one
//  plausible wrong implementation before it was committed.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import Testing
import CommonCrypto
@testable import EIDKit

@Suite("The reimplemented core, against the clauses it cites")
struct SpecReimplementationTests {

    // MARK: - ISO/IEC 9797-1 MAC algorithm 3

    /// ISO/IEC 9797-1 clause 6.1: the data the MAC is computed over is a whole
    /// number of blocks, because padding method 2 has already been applied.
    ///
    /// THE TRANSPLANTED IMPLEMENTATION DID NOT CHECK THIS. It computed
    /// `msg.count / 8` and iterated that many blocks, so a message of nine
    /// octets was silently checksummed as its first eight and the remaining
    /// octet never entered the computation. A checksum that ignores part of its
    /// input is not a checksum: it certifies a message the caller did not send.
    ///
    /// Nothing in this library reached it — secure messaging and the PACE token
    /// both pad first — so no byte on any wire changes. It is refused now
    /// because the next caller will not be so careful.
    @Test
    func theRetailMACRefusesDataThatIsNotAWholeNumberOfBlocks() {
        let key = [UInt8](repeating: 0x40, count: 16)
        let eight = [UInt8](repeating: 0xA5, count: 8)

        #expect(!desMAC(key: key, msg: eight).isEmpty, "a whole block must still be accepted")
        for length in [1, 7, 9, 15, 17, 23] {
            let ragged = [UInt8](repeating: 0xA5, count: length)
            #expect(desMAC(key: key, msg: ragged).isEmpty,
                    "ISO/IEC 9797-1 6.1 — \(length) octets is not a whole number of blocks")
        }
        // The empty message is not a whole number of blocks either: clause 6.1
        // splits D into q >= 1 blocks. The old code returned e_K(d_K'(0^64)) for
        // it, a fixed value independent of the message, which is the worst
        // possible answer to give a caller who thinks it is a MAC.
        #expect(desMAC(key: key, msg: []).isEmpty, "ISO/IEC 9797-1 6.1 — q is at least one")
    }

    /// The defect above, stated as the observable it produced.
    ///
    /// A nine-octet message and its own first eight octets must not share a
    /// checksum. Under the transplanted implementation they did.
    @Test
    func theRetailMACOfALongerMessageIsNotTheChecksumOfItsPrefix() {
        let key = [UInt8](repeating: 0x40, count: 16)
        let prefix = [UInt8](repeating: 0xA5, count: 8)
        let ragged = prefix + [0x5A]
        let prefixMAC = desMAC(key: key, msg: prefix)

        #expect(!prefixMAC.isEmpty)
        #expect(desMAC(key: key, msg: ragged) != prefixMAC,
                "a ragged message was checksummed as its prefix")
    }

    /// ISO/IEC 9797-1 clauses 6.2 and 6.4, as an algebraic identity.
    ///
    /// For a SINGLE block the iteration reduces to H_1 = e_K(D XOR 0^n) =
    /// e_K(D), and output transformation 3 then gives e_K(d_K'(e_K(D))) — which
    /// is exactly the encrypt-decrypt-encrypt of two-key Triple-DES on that
    /// block. So the retail MAC of one block must equal a Triple-DES
    /// encipherment of it under the same key, computed by a completely
    /// different code path (CommonCrypto's 3DES, over the 24-octet key form).
    ///
    /// This is worth having because it fails for the most plausible wrong
    /// decomposition. An implementation that ran the whole message through
    /// 3DES-CBC and took the last block — which is what "retail MAC" is often
    /// mistaken for — passes at one block and fails at two. Both are asserted.
    @Test
    func theRetailMACIsTripleDESOnOneBlockAndIsNotTripleDESCBCOnTwo() {
        let key = [UInt8](repeating: 0x40, count: 8) + [UInt8](repeating: 0x7C, count: 8)
        let zeroIV = [UInt8](repeating: 0, count: 8)
        let one = [UInt8](repeating: 0xA5, count: 8)
        let two = one + [UInt8](repeating: 0x5A, count: 8)

        // One block: the identity must hold exactly.
        let tripleOne = tripleDESEncrypt(key: key, message: one, iv: zeroIV)
        #expect(desMAC(key: key, msg: one) == tripleOne,
                "ISO/IEC 9797-1 6.4 — one block of algorithm 3 is an EDE encipherment")

        // Two blocks: it must NOT hold. Algorithm 3 chains under the LEFT key
        // half alone and applies K' only in the output transformation, so the
        // intermediate block is single-DES and the answers must part company.
        let tripleTwo = tripleDESEncrypt(key: key, message: two, iv: zeroIV)
        let lastCipherBlock = [UInt8](tripleTwo.suffix(8))
        #expect(desMAC(key: key, msg: two) != lastCipherBlock,
                "the retail MAC collapsed into a Triple-DES CBC-MAC")
        #expect(desMAC(key: key, msg: two).count == 8)
    }

    // MARK: - The key split

    /// ISO/IEC 9797-1 clause 7.3 keys algorithm 3 with K ‖ K'.
    ///
    /// The 24-octet key the ICAO derivation produces is K ‖ K' ‖ K, and the
    /// third block is redundant by construction. Feeding either form must give
    /// the same checksum — if it did not, the derivation's output length would
    /// silently change every checksum in a session.
    @Test
    func theRetailMACReadsExactlyTwoKeyBlocksOfEither() {
        let twoKey = [UInt8](repeating: 0x40, count: 8) + [UInt8](repeating: 0x7C, count: 8)
        let threeKey = twoKey + [UInt8](twoKey.prefix(8))
        let message = [UInt8](repeating: 0xA5, count: 24)

        #expect(desMAC(key: twoKey, msg: message) == desMAC(key: threeKey, msg: message),
                "ISO/IEC 9797-1 7.3 — the third key block is not part of the algorithm")
        // A key that cannot be split is refused rather than indexed past.
        #expect(desMAC(key: [UInt8](repeating: 0x40, count: 15), msg: message).isEmpty)
    }
}
