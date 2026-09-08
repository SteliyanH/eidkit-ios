//
//  PACEInfo.swift
//  EIDKit
//
//  The PACEInfo SecurityInfo: the card's declaration of which PACE variant,
//  cipher, digest, key length and domain parameters to use.
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT). See NOTICE.
//
//  TRANSPLANTED. The OID-to-parameter tables below are BSI TR-03110 Table 4 and
//  Table 6 and are reproduced exactly; a single wrong row selects the wrong
//  curve or the wrong digest and PACE fails on the card, not in a test.
//  Identifiers were renamed to Swift convention and the untyped
//  `InvalidDataPassed(String)` errors became typed cases. Nothing else changed.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog
import OpenSSL

public enum PACEMappingType: Sendable, CustomStringConvertible {
    case gm // Generic Mapping
    case im // Integrated Mapping
    case cam // Chip Authentication Mapping

    public var description: String {
        switch self {
        case .gm:
            return "Generic Mapping"
        case .im:
            return "Integrated Mapping"
        case .cam:
            return "Chip Authentication Mapping"
        }
    }
}

public final class PACEInfo: SecurityInfo {
    // MARK: - Properties
    // Standardized domain parameters. Based on Table 6.
    public static let paramIDGFP1024x160 = 0
    public static let paramIDGFP2048x224 = 1
    // spec-cite BSI TR-03110 part 3 table 5 — the standardised domain parameter identifiers, published and card-independent.
    public static let paramIDGFP2048x256 = 2
    public static let paramIDECPNISTP192R1 = 8
    public static let paramIDECPBrainpoolP192R1 = 9
    public static let paramIDECPNISTP224R1 = 10
    public static let paramIDECPBrainpoolP224R1 = 11
    public static let paramIDECPNISTP256R1 = 12
    public static let paramIDECPBrainpoolP256R1 = 13
    public static let paramIDECPBrainpoolP320R1 = 14
    public static let paramIDECPNISTP384R1 = 15
    public static let paramIDECPBrainpoolP384R1 = 16
    // spec-cite BSI TR-03110 part 3 table 5 — the standardised domain parameter identifiers, published and card-independent.
    public static let paramIDECPBrainpoolP512R1 = 17
    public static let paramIDECPNISTP521R1 = 18

    static let allowedIdentifiers = [
        idPACEDHGM3DESCBCCBC,
        idPACEDHGMAESCBCCMAC128,
        idPACEDHGMAESCBCCMAC192,
        idPACEDHGMAESCBCCMAC256,
        idPACEDHIM3DESCBCCBC,
        idPACEDHIMAESCBCCMAC128,
        idPACEDHIMAESCBCCMAC192,
        idPACEDHIMAESCBCCMAC256,
        idPACEECDHGM3DESCBCCBC,
        idPACEECDHGMAESCBCCMAC128,
        idPACEECDHGMAESCBCCMAC192,
        idPACEECDHGMAESCBCCMAC256,
        idPACEECDHIM3DESCBCCBC,
        idPACEECDHIMAESCBCCMAC128,
        idPACEECDHIMAESCBCCMAC192,
        idPACEECDHIMAESCBCCMAC256,
        idPACEECDHCAMAESCBCCMAC128,
        idPACEECDHCAMAESCBCCMAC192,
        idPACEECDHCAMAESCBCCMAC256]

    public let version: Int
    public let parameterId: Int?

    // MARK: - OID validation
    static func checkRequiredIdentifier(_ oid: String) -> Bool {
        return allowedIdentifiers.contains(oid)
    }

    // MARK: - Init
    init(oid: String, version: Int, parameterId: Int?) {
        self.version = version
        self.parameterId = parameterId
        super.init(oid: oid)
    }

    // MARK: - Public methods
    override public func getProtocolOIDString() -> String {
        return PACEInfo.toProtocolOIDString(oid: oid)
    }

    public func getVersion() -> Int {
        return version
    }

    /// The standardised domain parameter identifier, as the octet MSE:Set AT
    /// carries.
    ///
    /// `UInt8(exactly:)`, AND IT USED TO BE THE TRAPPING `UInt8(_:)`.
    /// `parameterId` is an ASN.1 INTEGER read out of EF.CardAccess — from the
    /// card, over a link nobody controls — and nothing bounds it. A card that
    /// advertised a parameter identifier outside 0...255 terminated the process
    /// from a PUBLIC method. Every other accessor on this type answers a card
    /// that says something impossible with a typed `CardError`, and so does this
    /// one now.
    ///
    /// The Kotlin twin returns `Int?` here and hands the value to a
    /// `setAuthenticationTemplate(…, domainId: Int?)`. That signature divergence
    /// is older than this fix and is NOT closed by it: closing it moves
    /// `PACEChannel` on both platforms, which is an API review of its own. What
    /// is fixed is that neither platform can now be crashed by the value.
    public func getDomainId() throws(CardError) -> UInt8 {
        guard let domainId = parameterId else { throw CardError.unsupportedDomainParameters(-1) }
        guard let octet = UInt8(exactly: domainId) else {
            throw CardError.unsupportedDomainParameters(domainId)
        }
        return octet
    }

    public func getParameterSpec() throws(CardError) -> Int32 {
        return try PACEInfo.getParameterSpec(stdDomainParam: parameterId ?? -1)
    }

    public func getMappingType() throws(CardError) -> PACEMappingType {
        return try PACEInfo.toMappingType(oid: oid) // Either GM, CAM, or IM.
    }

    public func getKeyAgreementAlgorithm() throws(CardError) -> String {
        return try PACEInfo.toKeyAgreementAlgorithm(oid: oid) // Either DH or ECDH.
    }

    public func getCipherAlgorithm() throws(CardError) -> String {
        return try PACEInfo.toCipherAlgorithm(oid: oid) // Either DESede or AES.
    }

    public func getDigestAlgorithm() throws(CardError) -> String {
        return try PACEInfo.toDigestAlgorithm(oid: oid) // Either SHA-1 or SHA-256.
    }

    public func getKeyLength() throws(CardError) -> Int {
        return try PACEInfo.toKeyLength(oid: oid) // Of the enc cipher. Either 128, 192, or 256.
    }

    /// The OpenSSL names of the three RFC 5114 groups BSI TR-03110 Table 6
    /// selects with standardised domain parameters 0, 1 and 2.
    ///
    /// The source reached these through `DH_get_1024_160()` and its siblings,
    /// which OpenSSL 3 deprecates. These are the same groups by name; the
    /// parity harness compares p, q and g against the values those calls
    /// returned.
    static let rfc5114GroupNames = ["dh_1024_160", "dh_2048_224", "dh_2048_256"]

    /// Generates the ephemeral key the Generic Mapping step maps the nonce
    /// with.
    ///
    /// MIGRATED to `EVP_PKEY_generate` over a named group. See
    /// `OpenSSLUtils.generateKeyPair`.
    ///
    /// The finite-field branch asks for `DHX` rather than `DH` deliberately:
    /// the RFC 5114 groups are X9.42 parameters with an explicit subgroup order
    /// q, and `DHX` is the key type OpenSSL uses for them. It is also the base
    /// identifier the pre-migration code produced, so every
    /// `EVP_PKEY_DH || EVP_PKEY_DHX` branch downstream behaves exactly as
    /// before.
    ///
    /// - Returns: a key pair the caller owns and must free.
    public func createMappingKey() throws(CardError) -> OpaquePointer {
        let parameterSpec = try getParameterSpec()
        let algorithm = try getKeyAgreementAlgorithm()
        let typeName: String
        let groupName: String

        switch algorithm {
        case "DH":
            guard parameterSpec >= 0, Int(parameterSpec) < Self.rfc5114GroupNames.count else {
                throw CardError.unsupportedDomainParameters(parameterId ?? -1)
            }
            typeName = "DHX"
            groupName = Self.rfc5114GroupNames[Int(parameterSpec)]
        case "ECDH":
            // For elliptic curves `getParameterSpec()` returns the curve NID.
            guard let shortName = OBJ_nid2sn(parameterSpec) else {
                throw CardError.unsupportedDomainParameters(parameterId ?? -1)
            }
            typeName = "EC"
            groupName = String(cString: shortName)
        default:
            throw CardError.unsupportedKeyAgreementAlgorithm(oid)
        }

        Logger.pace.debug("Generating \(algorithm) mapping key in group \(groupName)")
        guard let key = OpenSSLUtils.generateKeyPair(typeName: typeName, groupName: groupName) else {
            throw CardError.paceFailed(step: .mapNonce,
                                       reason: "unable to generate a mapping key in group \(groupName)")
        }
        return key
    }

    public static func getParameterSpec(stdDomainParam: Int) throws(CardError) -> Int32 {
        switch stdDomainParam {
        case paramIDGFP1024x160:
            return 0 // "rfc5114_1024_160";
        case paramIDGFP2048x224:
            return 1 // "rfc5114_2048_224";
        case paramIDGFP2048x256:
            return 2 // "rfc5114_2048_256";
        case paramIDECPNISTP192R1:
            return NID_X9_62_prime192v1 // "secp192r1";
        case paramIDECPNISTP224R1:
            return NID_secp224r1 // "secp224r1";
        case paramIDECPNISTP256R1:
            return NID_X9_62_prime256v1 // "secp256r1";
        case paramIDECPNISTP384R1:
            return NID_secp384r1 // "secp384r1";
        case paramIDECPBrainpoolP192R1:
            return NID_brainpoolP192r1 // "brainpoolp192r1";
        case paramIDECPBrainpoolP224R1:
            return NID_brainpoolP224r1 // "brainpoolp224r1";
        case paramIDECPBrainpoolP256R1:
            return NID_brainpoolP256r1 // "brainpoolp256r1";
        case paramIDECPBrainpoolP320R1:
            return NID_brainpoolP320r1 // "brainpoolp320r1";
        case paramIDECPBrainpoolP384R1:
            return NID_brainpoolP384r1 // "brainpoolp384r1";
        case paramIDECPBrainpoolP512R1:
            return NID_brainpoolP512r1 // "";
        case paramIDECPNISTP521R1:
            return NID_secp521r1 // "secp224r1";
        default:
            throw CardError.unsupportedDomainParameters(stdDomainParam)
        }
    }

    public static func toMappingType(oid: String) throws(CardError) -> PACEMappingType {
        switch oid {
        case idPACEDHGM3DESCBCCBC,
            idPACEDHGMAESCBCCMAC128,
            idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256,
            idPACEECDHGM3DESCBCCBC,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC192,
        idPACEECDHGMAESCBCCMAC256:
            return .gm
        case idPACEDHIM3DESCBCCBC,
            idPACEDHIMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC256,
            idPACEECDHIM3DESCBCCBC,
            idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192,
        idPACEECDHIMAESCBCCMAC256:
            return .im
        case idPACEECDHCAMAESCBCCMAC128,
            idPACEECDHCAMAESCBCCMAC192,
        idPACEECDHCAMAESCBCCMAC256:
            return .cam
        default:
            throw CardError.unsupportedMappingType(oid)
        }
    }

    /// Returns the key agreement algorithm - DH or ECDH for the given Chip Authentication oid
    /// - Parameter oid: the object identifier
    /// - Returns: key agreement algorithm
    /// - Throws: InvalidDataPassed error if invalid oid specified
    public static func toKeyAgreementAlgorithm(oid: String) throws(CardError) -> String {
        switch oid {
        case idPACEDHGM3DESCBCCBC,
            idPACEDHGMAESCBCCMAC128,
            idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256,
            idPACEDHIM3DESCBCCBC,
            idPACEDHIMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC192,
        idPACEDHIMAESCBCCMAC256:
            return "DH"
        case idPACEECDHGM3DESCBCCBC,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIM3DESCBCCBC,
            idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC128,
            idPACEECDHCAMAESCBCCMAC192,
        idPACEECDHCAMAESCBCCMAC256:
            return "ECDH"
        default:
            throw CardError.unsupportedKeyAgreementAlgorithm(oid)
        }
    }

    /// Returns the cipher algorithm - DESede or AES for the given Chip Authentication oid
    /// - Parameter oid: the object identifier
    /// - Returns: the cipher algorithm type
    /// - Throws: InvalidDataPassed error if invalid oid specified
    public static func toCipherAlgorithm(oid: String) throws(CardError) -> String {
        switch oid {
        case idPACEDHGM3DESCBCCBC,
            idPACEDHIM3DESCBCCBC,
            idPACEECDHGM3DESCBCCBC,
        idPACEECDHIM3DESCBCCBC:
            return "DESede"
        case idPACEDHGMAESCBCCMAC128,
            idPACEDHGMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256,
            idPACEDHIMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC256,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC256,
            idPACEECDHCAMAESCBCCMAC128,
            idPACEECDHCAMAESCBCCMAC192,
        idPACEECDHCAMAESCBCCMAC256:
            return "AES"
        default:
            throw CardError.unsupportedCipherAlgorithm(oid)
        }
    }

    public static func toDigestAlgorithm(oid: String) throws(CardError) -> String {
        switch oid {
        case idPACEDHGM3DESCBCCBC,
            idPACEDHIM3DESCBCCBC,
            idPACEECDHGM3DESCBCCBC,
            idPACEECDHIM3DESCBCCBC,
            idPACEDHGMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC128,
        idPACEECDHCAMAESCBCCMAC128:
            return "SHA-1"
        case idPACEDHGMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC192,
            idPACEECDHCAMAESCBCCMAC192,
            idPACEDHGMAESCBCCMAC256,
            idPACEDHIMAESCBCCMAC256,
            idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIMAESCBCCMAC256,
        idPACEECDHCAMAESCBCCMAC256:
            return "SHA-256"
        default:
            throw CardError.unsupportedDigestAlgorithm(oid)
        }
    }

    /// Returns the key length in bits (128, 192, or 256) for the given Chip Authentication oid
    /// - Parameter oid: the object identifier
    /// - Returns: the key length in bits
    /// - Throws: InvalidDataPassed error if invalid oid specified
    public static func toKeyLength(oid: String) throws(CardError) -> Int {
        switch oid {
        case idPACEDHGM3DESCBCCBC,
            idPACEDHIM3DESCBCCBC,
            idPACEECDHGM3DESCBCCBC,
            idPACEECDHIM3DESCBCCBC,
            idPACEDHGMAESCBCCMAC128,
            idPACEDHIMAESCBCCMAC128,
            idPACEECDHGMAESCBCCMAC128,
            idPACEECDHIMAESCBCCMAC128,
        idPACEECDHCAMAESCBCCMAC128:
            return 128
        case idPACEDHGMAESCBCCMAC192,
            idPACEECDHGMAESCBCCMAC192,
            idPACEDHIMAESCBCCMAC192,
            idPACEECDHIMAESCBCCMAC192,
        idPACEECDHCAMAESCBCCMAC192:
            return 192
        case idPACEDHGMAESCBCCMAC256,
            idPACEDHIMAESCBCCMAC256,
            idPACEECDHGMAESCBCCMAC256,
            idPACEECDHIMAESCBCCMAC256,
        idPACEECDHCAMAESCBCCMAC256:
            return 256
        default:
            throw CardError.unsupportedKeyLength(cipher: oid, keyLength: -1)
        }
    }

    /// The specification's readable protocol names, for logging only.
    ///
    /// A lookup table rather than a nineteen-arm switch. The pairs are exactly
    /// those the transplanted switch declared, including two upstream
    /// typographical slips in the Integrated Mapping entries, preserved so a
    /// log line from this library still matches one from the source.
    private static let protocolOIDNames: [String: String] = [
        idPACEDHGM3DESCBCCBC: "id-PACE-DH-GM-3DES-CBC-CBC",
        idPACEDHGMAESCBCCMAC128: "id-PACE-DH-GM-AES-CBC-CMAC-128",
        idPACEDHGMAESCBCCMAC192: "id-PACE-DH-GM-AES-CBC-CMAC-192",
        idPACEDHGMAESCBCCMAC256: "id-PACE-DH-GM-AES-CBC-CMAC-256",
        idPACEDHIM3DESCBCCBC: "id-PACE-DH-IM-3DES-CBC-CBC",
        idPACEDHIMAESCBCCMAC128: "id-PACE-DH-IM-AES-CBC-CMAC-128",
        idPACEDHIMAESCBCCMAC192: "id-PACE-DH-IM-AES-CBC-CMAC-192",
        idPACEDHIMAESCBCCMAC256: "id-PACE_DH-IM-AES-CBC-CMAC-256",
        idPACEECDHGM3DESCBCCBC: "id-PACE-ECDH-GM-3DES-CBC-CBC",
        idPACEECDHGMAESCBCCMAC128: "id-PACE-ECDH-GM-AES-CBC-CMAC-128",
        idPACEECDHGMAESCBCCMAC192: "id-PACE-ECDH-GM-AES-CBC-CMAC-192",
        idPACEECDHGMAESCBCCMAC256: "id-PACE-ECDH-GM-AES-CBC-CMAC-256",
        idPACEECDHIM3DESCBCCBC: "id-PACE-ECDH-IM_3DES-CBC-CBC",
        idPACEECDHIMAESCBCCMAC128: "id-PACE-ECDH-IM-AES-CBC-CMAC-128",
        idPACEECDHIMAESCBCCMAC192: "id-PACE-ECDH-IM-AES-CBC-CMAC-192",
        idPACEECDHIMAESCBCCMAC256: "id-PACE-ECDH-IM-AES-CBC-CMAC-256",
        idPACEECDHCAMAESCBCCMAC128: "id-PACE-ECDH-CAM-AES-CBC-CMAC-128",
        idPACEECDHCAMAESCBCCMAC192: "id-PACE-ECDH-CAM-AES-CBC-CMAC-192",
        idPACEECDHCAMAESCBCCMAC256: "id-PACE-ECDH-CAM-AES-CBC-CMAC-256"
    ]

    private static func toProtocolOIDString(oid: String) -> String {
        protocolOIDNames[oid] ?? oid
    }
}
