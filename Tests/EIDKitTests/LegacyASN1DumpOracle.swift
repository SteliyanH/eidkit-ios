//
//  LegacyASN1DumpOracle.swift
//  EIDKitTests
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  THE PRE-MIGRATION EF.CardAccess PARSER, FROZEN AS A TEST ORACLE.
//
//  This is the implementation `CardAccess` used to have, moved here verbatim
//  when it was deleted from the library: it asks OpenSSL's `ASN1_parse_dump` to
//  render a structure as human-readable text and then scrapes that text back
//  into a tree with a `Scanner` and `components(separatedBy: ":")`. That is why
//  it was replaced. It is why it is not the answer — it is the QUESTION the new
//  parser has to keep answering the same way.
//
//  It is kept, rather than deleted outright, because "prove equivalence" is not
//  a thing you do once. `CardAccessParityTests` runs both implementations over
//  every fixture on every test run, and this file is the half that cannot
//  change. NOTHING IN THE SHIPPING LIBRARY REFERENCES IT, and nothing may: it
//  reaches the caller only through an XCTest target.
//
//  Do not fix bugs in this file. Its bugs are part of the specification of what
//  the new parser must reproduce, and where the new parser deliberately does
//  NOT reproduce one, `CardAccessParityTests` names the divergence and says why.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL
@testable import EIDKit

/// One node of a dumped ASN.1 structure.
final class LegacyASN1Item: CustomDebugStringConvertible {
    private(set) var pos: Int = -1
    private(set) var depth: Int = -1
    private(set) var headerLen: Int = -1
    private(set) var length: Int = -1
    /// `prim` or `cons` — primitive or constructed.
    private(set) var itemType: String = ""
    /// The concrete type name, e.g. `OBJECT`, `SET`.
    private(set) var type: String = ""
    private(set) var value: String = ""
    private(set) var line: String = ""
    private(set) weak var parent: LegacyASN1Item?
    private var children = [LegacyASN1Item]()

    init(line: String) {
        self.line = line
        let scanner = Scanner(string: line)
        let space = CharacterSet(charactersIn: " =:")
        let equals = CharacterSet(charactersIn: "= ")
        let colon = CharacterSet(charactersIn: ":")
        let end = CharacterSet(charactersIn: "\n")

        scanner.charactersToBeSkipped = space
        self.pos = scanner.scanInt() ?? -1
        _ = scanner.scanUpToCharacters(from: equals)
        self.depth = scanner.scanInt() ?? -1
        _ = scanner.scanUpToCharacters(from: equals)
        self.headerLen = scanner.scanInt() ?? -1
        _ = scanner.scanUpToCharacters(from: equals)
        self.length = scanner.scanInt() ?? -1
        self.itemType = scanner.scanUpToCharacters(from: colon) ?? ""
        let rest = scanner.scanUpToCharacters(from: end)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if itemType == "cons" {
            type = rest
        } else {
            let items = rest.components(separatedBy: ":").filter { !$0.isEmpty }
            self.type = items.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if items.count > 1 {
                self.value = items[1].trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
    }

    func addChild(_ child: LegacyASN1Item) {
        child.parent = self
        children.append(child)
    }

    func getChild(_ index: Int) -> LegacyASN1Item? {
        index >= 0 && index < children.count ? children[index] : nil
    }

    func getNumberOfChildren() -> Int {
        children.count
    }

    var debugDescription: String {
        var ret = "pos:\(pos), d=\(depth), hl=\(headerLen), l=\(length): \(itemType): \(type) \(value)\n"
        children.forEach { ret += $0.debugDescription }
        return ret
    }
}

/// Dumps an ASN.1 structure through OpenSSL and rebuilds it as a depth-nested tree.
struct LegacySimpleASN1DumpParser {
    func parse(data: Data) throws -> LegacyASN1Item {
        var parsed = ""
        try data.withUnsafeBytes { ptr in
            guard let out = BIO_new(BIO_s_mem()) else {
                throw OpenSSLError.unableToAllocate("ASN.1 output buffer")
            }
            defer { BIO_free(out) }
            let rc = ASN1_parse_dump(out, ptr.baseAddress?.assumingMemoryBound(to: UInt8.self), data.count, 0, 0)
            if rc == 0 {
                throw OpenSSLError.unableToParseASN1("failed to parse ASN.1 data")
            }
            parsed = OpenSSLUtils.bioToString(bio: out)
        }
        let lines = parsed.components(separatedBy: "\n")
        guard let top = parseLines(lines: lines) else {
            throw OpenSSLError.unableToParseASN1("dump contained no depth-zero item")
        }
        return top
    }

    func parseLines(lines: [String]) -> LegacyASN1Item? {
        var topItem: LegacyASN1Item?
        var currentParent: LegacyASN1Item?
        for line in lines where !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let item = LegacyASN1Item(line: line)
            guard let parent = currentParent else {
                // The first non-blank line establishes the root. A dump whose
                // first item is not at depth zero is malformed; the source
                // force-unwrapped here and crashed on it.
                if item.depth == 0 {
                    topItem = item
                    currentParent = item
                }
                continue
            }
            if item.depth == 0 {
                topItem = item
            } else if item.depth == parent.depth {
                parent.parent?.addChild(item)
            } else if item.depth > parent.depth {
                parent.addChild(item)
            } else {
                var walker: LegacyASN1Item? = parent
                while let candidate = walker, candidate.depth > item.depth - 1, candidate.depth != 0 {
                    walker = candidate.parent
                }
                if let candidate = walker, candidate.depth == item.depth - 1 {
                    candidate.addChild(item)
                }
            }
            currentParent = item
        }
        return topItem
    }
}

/// The pre-migration `CardAccess.init` and `SecurityInfo.getInstance`, verbatim.
///
/// Returns the `(oid, version, parameterId)` triples the old path would have
/// produced. Triples rather than `PACEInfo` values because `PACEInfo` has no
/// equatable conformance and adding one to the library to serve a test would be
/// the test changing the thing it measures.
enum LegacyCardAccess {

    struct DecodedPACEInfo: Hashable, CustomStringConvertible {
        let oid: String
        let version: Int
        let parameterId: Int?

        var description: String {
            "PACEInfo(oid: \(oid), version: \(version), parameterId: \(parameterId.map(String.init) ?? "nil"))"
        }
    }

    static func securityInfos(from data: [UInt8]) throws -> [DecodedPACEInfo] {
        let parser = LegacySimpleASN1DumpParser()
        let asn1 = try parser.parse(data: Data(data))
        var result: [DecodedPACEInfo] = []
        for index in 0..<asn1.getNumberOfChildren() {
            guard let object = asn1.getChild(index) else { continue }
            // SecurityInfo.getInstance, exactly as it was.
            let oid = object.getChild(0)?.value ?? ""
            guard let requiredData = object.getChild(1) else { continue }
            let optionalData: LegacyASN1Item? = object.getNumberOfChildren() == 3 ? object.getChild(2) : nil
            guard PACEInfo.checkRequiredIdentifier(oid) else { continue }
            let version = Int(requiredData.value) ?? -1
            var parameterId: Int?
            if let optionalData {
                parameterId = Int(optionalData.value, radix: 16)
            }
            result.append(DecodedPACEInfo(oid: oid, version: version, parameterId: parameterId))
        }
        return result
    }
}
