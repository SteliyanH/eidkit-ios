//
//  CardAccess.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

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
public final class CardAccess {
    public private(set) var securityInfos: [SecurityInfo] = []

    /// The first PACE security info the card advertised, if any.
    public var paceInfo: PACEInfo? {
        securityInfos.compactMap { $0 as? PACEInfo }.first
    }

    public init(_ data: [UInt8]) throws {
        let parser = SimpleASN1DumpParser()
        let asn1 = try parser.parse(data: Data(data))
        for index in 0..<asn1.getNumberOfChildren() {
            if let child = asn1.getChild(index),
               let secInfo = SecurityInfo.getInstance(object: child, body: data) {
                securityInfos.append(secInfo)
            }
        }
    }
}
