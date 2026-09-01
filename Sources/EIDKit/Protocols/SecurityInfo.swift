//
//  SecurityInfo.swift
//  EIDKit
//
//  BSI TR-03110 SecurityInfos, as read from EF.CardAccess.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  Trimmed to the PACE branch. The Chip Authentication, Chip Authentication
//  Public Key and Active Authentication branches were reachable only from the
//  passport data-group path and are gone, along with the `d2i_PUBKEY` call and
//  the force-unwrapped child lookups that surrounded them.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import SwiftASN1

/// A TR-03110 SecurityInfo:
/// ```
/// SecurityInfo ::= SEQUENCE {
///     protocol      OBJECT IDENTIFIER,
///     requiredData  ANY DEFINED BY protocol,
///     optionalData  ANY DEFINED BY protocol OPTIONAL }
/// ```
public class SecurityInfo {

    // BSI TR-03110 PACE object identifiers.
    static let idBSI = "0.4.0.127.0.7"
    static let idPACE = idBSI + ".2.2.4"

    static let idPACEDHGM = idPACE + ".1"
    static let idPACEDHGM3DESCBCCBC = idPACEDHGM + ".1"
    static let idPACEDHGMAESCBCCMAC128 = idPACEDHGM + ".2"
    static let idPACEDHGMAESCBCCMAC192 = idPACEDHGM + ".3"
    static let idPACEDHGMAESCBCCMAC256 = idPACEDHGM + ".4"

    static let idPACEECDHGM = idPACE + ".2"
    static let idPACEECDHGM3DESCBCCBC = idPACEECDHGM + ".1"
    static let idPACEECDHGMAESCBCCMAC128 = idPACEECDHGM + ".2"
    static let idPACEECDHGMAESCBCCMAC192 = idPACEECDHGM + ".3"
    static let idPACEECDHGMAESCBCCMAC256 = idPACEECDHGM + ".4"

    static let idPACEDHIM = idPACE + ".3"
    static let idPACEDHIM3DESCBCCBC = idPACEDHIM + ".1"
    static let idPACEDHIMAESCBCCMAC128 = idPACEDHIM + ".2"
    static let idPACEDHIMAESCBCCMAC192 = idPACEDHIM + ".3"
    static let idPACEDHIMAESCBCCMAC256 = idPACEDHIM + ".4"

    static let idPACEECDHIM = idPACE + ".4"
    static let idPACEECDHIM3DESCBCCBC = idPACEECDHIM + ".1"
    static let idPACEECDHIMAESCBCCMAC128 = idPACEECDHIM + ".2"
    static let idPACEECDHIMAESCBCCMAC192 = idPACEECDHIM + ".3"
    static let idPACEECDHIMAESCBCCMAC256 = idPACEECDHIM + ".4"

    static let idPACEECDHCAM = idPACE + ".6"
    static let idPACEECDHCAMAESCBCCMAC128 = idPACEECDHCAM + ".2"
    static let idPACEECDHCAMAESCBCCMAC192 = idPACEECDHCAM + ".3"
    static let idPACEECDHCAMAESCBCCMAC256 = idPACEECDHCAM + ".4"

    /// The object identifier this security info declares.
    public let oid: String

    init(oid: String) {
        self.oid = oid
    }

    /// The raw object identifier this security info declares.
    ///
    /// Concrete. The source made this and `getProtocolOIDString()` abstract
    /// methods that trapped when called on the base class; storing the
    /// identifier here removes both traps and the abstraction that needed them.
    public func getObjectIdentifier() -> String {
        oid
    }

    /// The specification's readable name for the protocol, for logging.
    /// Subclasses that know a friendly name override this.
    public func getProtocolOIDString() -> String {
        oid
    }

    /// Builds a `SecurityInfo` from one decoded `SecurityInfo` node, or nil for
    /// anything this library does not implement.
    ///
    /// ```
    /// PACEInfo ::= SEQUENCE {
    ///     protocol     OBJECT IDENTIFIER(id-PACE-DH-GM | id-PACE-ECDH-GM | ...),
    ///     version      INTEGER,       -- MUST be 2
    ///     parameterId  INTEGER OPTIONAL }
    /// ```
    ///
    /// nil, not a throw, for every shape this does not recognise. That is the
    /// contract EF.CardAccess needs: a card may advertise Chip Authentication,
    /// Terminal Authentication or a protocol written after this library, and
    /// none of those is an error — they are simply not PACE. A card that
    /// advertises no PACE at all fails later, at `paceNotSupported`, which says
    /// what actually went wrong.
    static func getInstance(_ node: ASN1Node) -> SecurityInfo? {
        guard node.identifier == .sequence,
              case .constructed(let children) = node.content else { return nil }
        var child = children.makeIterator()

        guard let protocolNode = child.next(),
              let identifier = try? ASN1ObjectIdentifier(derEncoded: protocolNode) else { return nil }
        let oid = identifier.description
        guard let requiredData = child.next() else { return nil }
        guard PACEInfo.checkRequiredIdentifier(oid) else { return nil }

        // -1 for a version that is not a readable INTEGER, matching what the
        // text-scraping path produced when its scrape came back unparseable.
        // Nothing in this library branches on the version; it is reported.
        let version = (try? Int(derEncoded: requiredData)) ?? -1

        // parameterId is present only when the SEQUENCE has exactly three
        // elements. Two means the card left the domain parameters to the
        // protocol default; four or more is a shape from some other
        // specification and its third element is not a parameter identifier.
        var parameterId: Int?
        if let optionalData = child.next(), child.next() == nil {
            parameterId = try? Int(derEncoded: optionalData)
        }
        return PACEInfo(oid: oid, version: version, parameterId: parameterId)
    }
}
