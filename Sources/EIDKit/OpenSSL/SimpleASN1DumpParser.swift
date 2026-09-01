//
//  SimpleASN1DumpParser.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  This parses EF.CardAccess by asking OpenSSL to DUMP the structure to text
//  and then scraping that text back into a tree. It is the least defensible
//  thing in this library and it is transplanted because EF.CardAccess parsing
//  feeds the PACE parameters — changing it changes which curve and cipher get
//  negotiated. Replacing it with SwiftASN1, which is already a dependency, is
//  a wave 2 candidate with an obvious test: parse the same fixtures both ways
//  and compare the resulting SecurityInfo set.
//
//  Every force-unwrap has been removed. The source dereferenced `currentParent`
//  unconditionally in four places and indexed `items[0]` without checking, on
//  text derived from card-supplied bytes.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OpenSSL

/// One node of a dumped ASN.1 structure.
public final class ASN1Item: CustomDebugStringConvertible {
    public private(set) var pos: Int = -1
    public private(set) var depth: Int = -1
    public private(set) var headerLen: Int = -1
    public private(set) var length: Int = -1
    /// `prim` or `cons` — primitive or constructed.
    public private(set) var itemType: String = ""
    /// The concrete type name, e.g. `OBJECT`, `SET`.
    public private(set) var type: String = ""
    public private(set) var value: String = ""
    public private(set) var line: String = ""
    public private(set) weak var parent: ASN1Item?
    private var children = [ASN1Item]()

    public init(line: String) {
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

    func addChild(_ child: ASN1Item) {
        child.parent = self
        children.append(child)
    }

    public func getChild(_ index: Int) -> ASN1Item? {
        index >= 0 && index < children.count ? children[index] : nil
    }

    public func getNumberOfChildren() -> Int {
        children.count
    }

    public var debugDescription: String {
        var ret = "pos:\(pos), d=\(depth), hl=\(headerLen), l=\(length): \(itemType): \(type) \(value)\n"
        children.forEach { ret += $0.debugDescription }
        return ret
    }
}

/// Dumps an ASN.1 structure through OpenSSL and rebuilds it as a depth-nested tree.
public struct SimpleASN1DumpParser {
    public init() {}

    public func parse(data: Data) throws -> ASN1Item {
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

    func parseLines(lines: [String]) -> ASN1Item? {
        var topItem: ASN1Item?
        var currentParent: ASN1Item?
        for line in lines where !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let item = ASN1Item(line: line)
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
                var walker: ASN1Item? = parent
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
