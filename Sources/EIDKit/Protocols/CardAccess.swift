//
//  CardAccess.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import SwiftASN1

/// EF.CardAccess — the card telling the terminal which protocols it supports.
///
/// ```
/// SecurityInfos ::= SET OF SecurityInfo
/// ```
///
/// This is the reason PACE stays in code and out of the profile: the cipher,
/// digest, key length, mapping and domain parameters all come from here, at
/// runtime, from the card itself. A profile that duplicated them could only
/// ever contradict the card.
///
/// ## How this is parsed, and why it changed
///
/// It used to be parsed by handing the bytes to OpenSSL's `ASN1_parse_dump`,
/// which renders a structure as ENGLISH TEXT for humans, and then scraping that
/// text back into a tree with a `Scanner` and `components(separatedBy: ":")`.
/// An OpenSSL release that reformatted a line, or a locale that rendered a
/// number differently, would have changed which curve and which cipher PACE
/// negotiated — silently, because a scrape that finds nothing yields no PACE
/// info rather than an error. It is now decoded as DER, by `swift-asn1`.
///
/// `EIDKitTests.CardAccessParityTests` keeps the old text-scraping
/// implementation as a frozen oracle and asserts the two agree, so the
/// migration is checked on every test run rather than at one moment.
public final class CardAccess {
    public private(set) var securityInfos: [SecurityInfo] = []

    /// The first PACE security info the card advertised, if any.
    public var paceInfo: PACEInfo? {
        securityInfos.compactMap { $0 as? PACEInfo }.first
    }

    public init(_ data: [UInt8]) throws(CardError) {
        for element in try CardAccess.securityInfoElements(in: data) {
            // Per element, not one parse of the whole file, and that is the
            // point of splitting first. EF.CardAccess may carry SecurityInfos
            // for protocols this library does not implement, and a strict parse
            // of the whole buffer would let one of those — malformed, or merely
            // encoded in a way DER does not admit — take the PACE parameters
            // down with it. The old text-scraping path skipped what it could
            // not read and still found PACE; so does this.
            guard let node = try? DER.parse(element) else {
                Logger.pace.debug("EF.CardAccess: skipping an unreadable SecurityInfo of \(element.count) bytes")
                continue
            }
            if let securityInfo = SecurityInfo.getInstance(node) {
                securityInfos.append(securityInfo)
            }
        }
    }

    // MARK: - Framing

    /// One BER-TLV object: where its contents are, and where the next one starts.
    private struct TLVSpan {
        let tag: UInt8
        let contents: Range<Int>
        let end: Int
    }

    /// The encoded bytes of each `SecurityInfo` in the outer `SET OF`.
    ///
    /// Splitting the container here, rather than parsing the whole file in one
    /// go, buys two behaviours the text-scraping path had and a strict
    /// whole-buffer parse would lose:
    ///
    ///   * trailing bytes are ignored. EF.CardAccess is read with READ BINARY,
    ///     and a card that pads the file to its allocated size returns that
    ///     padding. The parameters PACE needs are all inside the SET; whatever
    ///     follows it is not this library's business.
    ///   * an element that cannot be decoded is skipped rather than fatal.
    ///
    /// Everything inside an element is still decoded by `swift-asn1`. This
    /// function only measures.
    private static func securityInfoElements(in data: [UInt8]) throws(CardError) -> [ArraySlice<UInt8>] {
        let outer = try readTLV(data, at: 0)
        // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET and SEQUENCE tags.
        // The specification says SET (0x31). SEQUENCE (0x30) is accepted because
        // the implementation this replaces accepted it — it took whatever the
        // dump's outermost item was without looking at its type — and narrowing
        // that is a behaviour change no test in this repository can validate.
        // It needs a real card, and the proof ladder puts card proof after this.
        guard outer.tag == 0x31 || outer.tag == 0x30 else {
            throw CardError.malformedResponse(
                reason: "EF.CardAccess is not a SET OF SecurityInfo")
        }
        if outer.end < data.count {
            // spec-cite ISO/IEC 8825-1 8.1.2 — the universal SET and SEQUENCE tags.
            Logger.pace.debug("EF.CardAccess: ignoring \(data.count - outer.end) trailing byte(s)")
        }

        var elements: [ArraySlice<UInt8>] = []
        var cursor = outer.contents.lowerBound
        while cursor < outer.contents.upperBound {
            let element = try readTLV(data, at: cursor)
            // `readTLV` bounds an object against the whole buffer. An element
            // that fits the buffer but overruns the SET means the SET's own
            // length disagrees with its contents, and taking the overrun would
            // read a neighbour's bytes as PACE parameters.
            guard element.end <= outer.contents.upperBound else {
                throw CardError.malformedResponse(
                    reason: "a SecurityInfo runs past the end of the SET that contains it")
            }
            elements.append(data[cursor..<element.end])
            // Every object is at least a tag and a length octet, so the cursor
            // always advances and this cannot spin.
            cursor = element.end
        }
        return elements
    }

    /// Measures the BER-TLV object starting at `start`.
    ///
    /// Total on every input: it either returns a span that lies entirely inside
    /// `data` or throws a typed error. Nothing here indexes without a bound
    /// first, because every byte it reads came off a card.
    private static func readTLV(_ data: [UInt8], at start: Int) throws(CardError) -> TLVSpan {
        guard start < data.count else {
            throw CardError.malformedResponse(reason: "EF.CardAccess ended where a tag was expected")
        }
        let tag = data[start]
        var cursor = start + 1
        // High-tag-number form: the low five bits all set means the tag number
        // continues into the following octets, each with bit 8 set but the last.
        // Nothing in TR-03110's SecurityInfos uses it. It is handled anyway
        // because this function's job is to be able to step OVER an object it
        // does not understand, and it cannot step over what it cannot measure.
        if tag & 0x1F == 0x1F {
            var moreOctets = true
            while moreOctets {
                guard cursor < data.count else {
                    throw CardError.malformedResponse(reason: "EF.CardAccess ended inside a tag")
                }
                moreOctets = data[cursor] & 0x80 != 0
                cursor += 1
            }
        }
        // `asn1Length` rejects the indefinite form (0x80) and anything needing
        // more than two length octets, which for a file of this kind is not a
        // length but a lie.
        let (length, lengthOctets) = try asn1Length(data[cursor...])
        let contentStart = cursor + lengthOctets
        guard contentStart <= data.count, data.count - contentStart >= length else {
            throw CardError.malformedResponse(
                reason: "EF.CardAccess declares \(length) content bytes that are not there")
        }
        return TLVSpan(tag: tag, contents: contentStart..<(contentStart + length), end: contentStart + length)
    }
}
