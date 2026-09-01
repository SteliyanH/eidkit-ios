//
//  CardAccessParityTests.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import XCTest
@testable import EIDKit

/// Proves the DER parser and the text-scraping parser it replaced read
/// EF.CardAccess the same way.
///
/// The scraper is not gone: `LegacyASN1DumpOracle` keeps it, frozen, and these
/// tests run both over the same bytes and compare the `SecurityInfo` sets. A
/// migration proven once at the moment it was made is a migration nobody can
/// re-check; this one is re-checked on every test run.
///
/// SYNTHESISED INPUTS, all of them. The object identifiers are BSI TR-03110
/// Table 4 and the parameter identifiers are TR-03110 Table 6 — specification
/// vocabulary, not any card's. Nothing here was recorded from a card and
/// nothing here identifies one.
final class CardAccessParityTests: XCTestCase {

    // MARK: - Builders

    /// `SecurityInfo ::= SEQUENCE { protocol OID, required ANY, optional ANY }`
    private func securityInfo(oid: String, version: Int, parameterId: Int?) throws -> [UInt8] {
        var body = OpenSSLUtils.asn1EncodeOID(oid: oid)
        body += try integer(version)
        if let parameterId {
            body += try integer(parameterId)
        }
        return try [0x30] + toAsn1Length(body.count) + body
    }

    /// A minimal DER INTEGER. Two's complement, shortest form, which is what
    /// both parsers are entitled to assume of a card that follows the spec.
    private func integer(_ value: Int) throws -> [UInt8] {
        var bytes: [UInt8] = []
        var remaining = value
        repeat {
            bytes.insert(UInt8(truncatingIfNeeded: remaining), at: 0)
            remaining >>= 8
        } while remaining != 0 && remaining != -1
        if value >= 0, let first = bytes.first, first & 0x80 != 0 {
            bytes.insert(0x00, at: 0)
        }
        return try [0x02] + toAsn1Length(bytes.count) + bytes
    }

    private func cardAccess(_ infos: [[UInt8]]) throws -> [UInt8] {
        let body = infos.flatMap { $0 }
        return try [0x31] + toAsn1Length(body.count) + body
    }

    /// The new parser's output in the oracle's vocabulary, so the two are
    /// directly comparable.
    private func decoded(_ access: CardAccess) -> [LegacyCardAccess.DecodedPACEInfo] {
        access.securityInfos.compactMap { info in
            guard let pace = info as? PACEInfo else { return nil }
            return LegacyCardAccess.DecodedPACEInfo(oid: pace.oid,
                                                    version: pace.version,
                                                    parameterId: pace.parameterId)
        }
    }

    private func assertParity(_ bytes: [UInt8],
                              _ message: String,
                              file: StaticString = #filePath,
                              line: UInt = #line) throws {
        let expected = try LegacyCardAccess.securityInfos(from: bytes)
        let actual = decoded(try CardAccess(bytes))
        XCTAssertEqual(actual, expected, message, file: file, line: line)
    }

    // MARK: - The matrix

    /// Every PACE object identifier TR-03110 defines and this library accepts,
    /// against every standardised domain parameter TR-03110 Table 6 defines.
    ///
    /// Nineteen protocols across four mappings (GM, IM, CAM) and two key
    /// agreements (DH, ECDH), against fourteen parameter sets and the
    /// parameter-less form: 285 EF.CardAccess files, each parsed twice.
    /// "Multiple algorithm/mapping combinations" is the requirement; this is
    /// all of them.
    func testEveryProtocolAndDomainParameterParsesIdentically() throws {
        let parameterIds: [Int?] = [nil] + Array(0...2) + Array(8...18)
        for oid in PACEInfo.allowedIdentifiers {
            for parameterId in parameterIds {
                let bytes = try cardAccess([securityInfo(oid: oid, version: 2, parameterId: parameterId)])
                try assertParity(bytes, "oid \(oid), parameterId \(parameterId.map(String.init) ?? "absent")")
            }
        }
    }

    /// A file carrying several SecurityInfos, which is the normal case: a card
    /// that supports two PACE variants advertises both, and `paceInfo` takes
    /// the first. Order has to survive the migration or PACE negotiates a
    /// different cipher.
    func testMultipleSecurityInfosKeepTheirOrder() throws {
        let bytes = try cardAccess([
            securityInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, version: 2, parameterId: 13),
            securityInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC256, version: 2, parameterId: 16),
            securityInfo(oid: SecurityInfo.idPACEDHGMAESCBCCMAC192, version: 2, parameterId: 1)
        ])
        try assertParity(bytes, "three PACEInfos in one file")

        let access = try CardAccess(bytes)
        XCTAssertEqual(access.securityInfos.count, 3)
        XCTAssertEqual(access.paceInfo?.oid, SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        XCTAssertEqual(access.paceInfo?.parameterId, 13)
    }

    /// SecurityInfos for protocols this library does not implement are skipped
    /// by both parsers, and must not stop the PACE entry beside them from being
    /// found. A card that also advertises Chip Authentication is the ordinary
    /// case, not an edge one.
    func testUnknownProtocolsAreSkippedByBothParsers() throws {
        let chipAuthentication = SecurityInfo.idBSI + ".2.2.3.2.4"
        let terminalAuthentication = SecurityInfo.idBSI + ".2.2.2"
        let bytes = try cardAccess([
            securityInfo(oid: chipAuthentication, version: 1, parameterId: 13),
            securityInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, version: 2, parameterId: 13),
            securityInfo(oid: terminalAuthentication, version: 1, parameterId: nil)
        ])
        try assertParity(bytes, "two unimplemented protocols around one PACEInfo")

        let access = try CardAccess(bytes)
        XCTAssertEqual(access.securityInfos.count, 1)
        XCTAssertEqual(access.paceInfo?.oid, SecurityInfo.idPACEECDHGMAESCBCCMAC128)
    }

    /// A SecurityInfo with four elements: the third is not a parameter
    /// identifier, and neither parser may read it as one. This is the shape
    /// that would silently mis-select a curve if the rule were "take element
    /// three if it is there".
    func testAFourElementSecurityInfoYieldsNoParameterId() throws {
        var body = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        body += try integer(2)
        body += try integer(13)
        body += try integer(9)
        let sequence = try [0x30] + toAsn1Length(body.count) + body
        let bytes = try cardAccess([sequence])
        try assertParity(bytes, "four-element SecurityInfo")

        XCTAssertNil(try CardAccess(bytes).paceInfo?.parameterId)
    }

    /// A SecurityInfo with only a protocol identifier and nothing else. Both
    /// parsers skip it rather than inventing a version.
    func testAProtocolOnlySecurityInfoIsSkipped() throws {
        let body = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        let sequence = try [0x30] + toAsn1Length(body.count) + body
        let bytes = try cardAccess([sequence])
        try assertParity(bytes, "SecurityInfo with no required data")

        XCTAssertTrue(try CardAccess(bytes).securityInfos.isEmpty)
    }

    /// An empty SET. A card with nothing to say says it in valid DER.
    func testAnEmptySetYieldsNoSecurityInfos() throws {
        let bytes: [UInt8] = [0x31, 0x00]
        try assertParity(bytes, "empty SET OF SecurityInfo")
        XCTAssertTrue(try CardAccess(bytes).securityInfos.isEmpty)
        XCTAssertNil(try CardAccess(bytes).paceInfo)
    }

    /// Versions 0 through 9 agree exactly. Above that they do not, and the
    /// reason is a defect in the parser being replaced — see
    /// `testTheVersionDivergenceIsTheOldParsersBug`.
    func testVersionsZeroThroughNineParseIdentically() throws {
        for version in 0...9 {
            let bytes = try cardAccess([
                securityInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, version: version, parameterId: 13)
            ])
            try assertParity(bytes, "version \(version)")
        }
    }

    /// THE ONE PLACE THE TWO PARSERS DISAGREE, recorded rather than hidden.
    ///
    /// `ASN1_parse_dump` renders an INTEGER as UPPERCASE HEX. The old parser
    /// read `version` back with `Int(_:)`, which parses DECIMAL, so it was
    /// decimal-parsing a hexadecimal string. That is right for 0 through 9 by
    /// coincidence, wrong for 16 (`"10"` read as ten), and nil — falling back to
    /// -1 — for 10 through 15, where the hex digits are letters. It read
    /// `parameterId` with `Int(_:radix: 16)`, correctly, one line below.
    ///
    /// The new parser decodes the INTEGER. It is not bug-compatible here, and
    /// deliberately: nothing in this library or its tests branches on
    /// `version`, `PACEInfo.getVersion()` only reports it, and TR-03110 fixes
    /// the value at 2 — inside the agreeing range — so no PACE configuration
    /// can turn on this. Reproducing a -1 to preserve a scrape's arithmetic
    /// would be preserving nothing but the scrape.
    func testTheVersionDivergenceIsTheOldParsersBug() throws {
        let oid = SecurityInfo.idPACEECDHGMAESCBCCMAC128

        // 10 through 15: hex digits A-F, which `Int(_:)` refuses outright.
        for version in 10...15 {
            let bytes = try cardAccess([securityInfo(oid: oid, version: version, parameterId: 13)])
            let old = try LegacyCardAccess.securityInfos(from: bytes)
            let new = decoded(try CardAccess(bytes))
            XCTAssertEqual(old.first?.version, -1, "the old parser cannot read version \(version)")
            XCTAssertEqual(new.first?.version, version, "the new parser reads it correctly")
            XCTAssertEqual(old.first?.oid, new.first?.oid)
            XCTAssertEqual(old.first?.parameterId, new.first?.parameterId)
        }

        // 16: the old parser reads it as ten and does not notice.
        let bytes = try cardAccess([securityInfo(oid: oid, version: 16, parameterId: 13)])
        XCTAssertEqual(try LegacyCardAccess.securityInfos(from: bytes).first?.version, 10)
        XCTAssertEqual(decoded(try CardAccess(bytes)).first?.version, 16)
    }

    /// A SecurityInfo whose elements are not the types PACEInfo declares.
    ///
    /// A card is not obliged to be well-formed, and the parser's job on these
    /// is to agree with its predecessor about what it could not read — which,
    /// for all of these, is "nothing usable".
    func testMisTypedElementsDegradeIdentically() throws {
        let oid = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
        let cases: [(String, [[UInt8]])] = [
            ("an OCTET STRING where the version should be", [[0x04, 0x02, 0xAA, 0xBB], [0x02, 0x01, 0x0D]]),
            ("a zero-length INTEGER version", [[0x02, 0x00], [0x02, 0x01, 0x0D]]),
            ("an OCTET STRING where the parameterId should be", [[0x02, 0x01, 0x02], [0x04, 0x01, 0x0D]]),
            ("a NULL where the parameterId should be", [[0x02, 0x01, 0x02], [0x05, 0x00]]),
            ("a zero-length INTEGER parameterId", [[0x02, 0x01, 0x02], [0x02, 0x00]]),
            ("a negative parameterId", [[0x02, 0x01, 0x02], [0x02, 0x01, 0xF3]]),
            ("a parameterId of 300, which is not one byte", [[0x02, 0x01, 0x02], [0x02, 0x02, 0x01, 0x2C]]),
            ("a parameterId too large for Int",
             [[0x02, 0x01, 0x02], [0x02, 0x09, 0x01] + [UInt8](repeating: 0xFF, count: 8)])
        ]
        for (description, elements) in cases {
            let body = oid + elements.flatMap { $0 }
            let sequence = try [0x30] + toAsn1Length(body.count) + body
            try assertParity(try cardAccess([sequence]), description)
        }
    }

    /// THE SECOND AND LAST DIVERGENCE, and the one that matters.
    ///
    /// `parameterId` selects the curve. The old parser read it out of the
    /// dump's text with `Int(_:radix: 16)`, and the dump renders a BOOLEAN as
    /// hex too — so a card that put a BOOLEAN where the domain parameter goes
    /// got a domain parameter anyway, invented from the rendering of a
    /// different type. That is a silently-wrong PACE configuration produced by
    /// a parser that had no idea it had produced one, and it is the whole
    /// argument for this migration in one test.
    ///
    /// The new parser decodes an INTEGER or reports nothing, and nothing here
    /// becomes `CardError.unsupportedDomainParameters` at `getDomainId()` —
    /// which is what a card sending a BOOLEAN deserves.
    func testABooleanParameterIdIsRefusedRatherThanInvented() throws {
        let body = OpenSSLUtils.asn1EncodeOID(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128)
            + [0x02, 0x01, 0x02] + [0x01, 0x01, 0xFF]
        let sequence = try [0x30] + toAsn1Length(body.count) + body
        let bytes = try cardAccess([sequence])

        XCTAssertEqual(try LegacyCardAccess.securityInfos(from: bytes).first?.parameterId, 597,
                       "the old parser invented a domain parameter from a BOOLEAN")
        let paceInfo = try XCTUnwrap(try CardAccess(bytes).paceInfo)
        XCTAssertNil(paceInfo.parameterId, "the new parser reports no domain parameter")
        XCTAssertThrowsError(try paceInfo.getDomainId()) { error in
            XCTAssertEqual(error as? CardError, .unsupportedDomainParameters(-1))
        }
    }

    /// Parameter identifiers are the value PACE actually uses — they select the
    /// curve — so they are checked across the whole byte range, not just the
    /// fourteen TR-03110 defines. The old parser read these correctly; the new
    /// one must not regress them.
    func testEverySingleByteParameterIdParsesIdentically() throws {
        for parameterId in 0...255 {
            let bytes = try cardAccess([
                securityInfo(oid: SecurityInfo.idPACEECDHGMAESCBCCMAC128, version: 2, parameterId: parameterId)
            ])
            try assertParity(bytes, "parameterId \(parameterId)")
        }
    }
}
