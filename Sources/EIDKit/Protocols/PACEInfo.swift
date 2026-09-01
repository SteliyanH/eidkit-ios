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
    
    var oid: String
    var version: Int
    var parameterId: Int?
    
    // MARK: - OID validation
    static func checkRequiredIdentifier(_ oid: String) -> Bool {
        return allowedIdentifiers.contains(oid)
    }
    
    // MARK: - Init
    init(oid: String, version: Int, parameterId: Int?) {
        self.oid = oid
        self.version = version
        self.parameterId = parameterId
    }
    
    // MARK: - Public methods
    public override func getObjectIdentifier() -> String {
        return oid
    }
    
    public override func getProtocolOIDString() -> String {
        return PACEInfo.toProtocolOIDString(oid:oid)
    }
    
    public func getVersion() -> Int {
        return version
    }
    
    public func getDomainId() throws -> UInt8 {
        guard let domainId = parameterId else { throw CardError.unsupportedDomainParameters(-1) }
        return UInt8(domainId)
    }
    
    public func getParameterSpec() throws -> Int32 {
        return try PACEInfo.getParameterSpec(stdDomainParam: parameterId ?? -1)
    }
    
    public func getMappingType() throws -> PACEMappingType {
        return try PACEInfo.toMappingType(oid: oid) // Either GM, CAM, or IM.
    }
    
    public func getKeyAgreementAlgorithm() throws -> String {
        return try PACEInfo.toKeyAgreementAlgorithm(oid: oid) // Either DH or ECDH.
    }
    
    public func getCipherAlgorithm() throws -> String {
        return try PACEInfo.toCipherAlgorithm(oid: oid) // Either DESede or AES.
    }
    
    public func getDigestAlgorithm() throws -> String {
        return try PACEInfo.toDigestAlgorithm(oid: oid) // Either SHA-1 or SHA-256.
    }
    
    public func getKeyLength() throws -> Int {
        return try PACEInfo.toKeyLength(oid: oid) // Of the enc cipher. Either 128, 192, or 256.
    }
    
    /// Caller is required to free the returned EVP_PKEY value
    public func createMappingKey() throws -> OpaquePointer {
        // Freed by the caller once the mapping agreement is done.
        guard let mappingKey: OpaquePointer = EVP_PKEY_new() else {
            throw CardError.paceFailed(step: .mapNonce, reason: "unable to allocate mapping key")
        }
        switch try getKeyAgreementAlgorithm() {
        case "DH":
            Logger.pace.debug("Generating DH mapping keys")
            //The EVP_PKEY_CTX_set_dh_rfc5114() and EVP_PKEY_CTX_set_dhx_rfc5114() macros are synonymous. They set the DH parameters to the values defined in RFC5114. The rfc5114 parameter must be 1, 2 or 3 corresponding to RFC5114 sections 2.1, 2.2 and 2.3. or 0 to clear the stored value. This macro can be called during parameter generation. The ctx must have a key type of EVP_PKEY_DHX. The rfc5114 parameter and the nid parameter are mutually exclusive.
            var dhKey: OpaquePointer? = nil
            switch try getParameterSpec() {
            case 0:
                Logger.pace.debug("Using DH_get_1024_160")
                dhKey = DH_get_1024_160()
            case 1:
                Logger.pace.debug("Using DH_get_2048_224")
                dhKey = DH_get_2048_224()
            case 2:
                Logger.pace.debug("Using DH_get_2048_256")
                dhKey = DH_get_2048_256()
            default:
                // Error
                break
            }
            guard dhKey != nil else {
                throw CardError.paceFailed(step: .mapNonce, reason: "unable to create DH mapping key")
            }
            defer { DH_free(dhKey) }
            
            DH_generate_key(dhKey)
            EVP_PKEY_set1_DH(mappingKey, dhKey)
            
        case "ECDH":
            let parameterSpec = try getParameterSpec()
            Logger.pace.debug("Generating ECDH mapping keys from parameterSpec - \(parameterSpec)")
            guard let ecKey = EC_KEY_new_by_curve_name(parameterSpec) else {
                throw CardError.paceFailed(step: .mapNonce, reason: "unable to create EC mapping key")
            }
            defer{ EC_KEY_free(ecKey) }
            
            EC_KEY_generate_key(ecKey)
            EVP_PKEY_set1_EC_KEY(mappingKey, ecKey)
        default:
            throw CardError.unsupportedKeyAgreementAlgorithm(oid)
        }
        
        return mappingKey
    }
    
    public static func getParameterSpec(stdDomainParam: Int) throws -> Int32 {
        switch (stdDomainParam) {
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
            return NID_X9_62_prime256v1 //"secp256r1";
        case paramIDECPNISTP384R1:
            return NID_secp384r1 // "secp384r1";
        case paramIDECPBrainpoolP192R1:
            return NID_brainpoolP192r1 //"brainpoolp192r1";
        case paramIDECPBrainpoolP224R1:
            return NID_brainpoolP224r1 // "brainpoolp224r1";
        case paramIDECPBrainpoolP256R1:
            return NID_brainpoolP256r1 // "brainpoolp256r1";
        case paramIDECPBrainpoolP320R1:
            return NID_brainpoolP320r1 //"brainpoolp320r1";
        case paramIDECPBrainpoolP384R1:
            return NID_brainpoolP384r1 //"brainpoolp384r1";
        case paramIDECPBrainpoolP512R1:
            return NID_brainpoolP512r1 //"";
        case paramIDECPNISTP521R1:
            return NID_secp521r1 //"secp224r1";
        default:
            throw CardError.unsupportedDomainParameters(stdDomainParam)
        }
    }
    
    public static func toMappingType(oid: String) throws -> PACEMappingType {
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
    public static func toKeyAgreementAlgorithm(oid: String) throws -> String {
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
    public static func toCipherAlgorithm(oid: String) throws -> String {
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
    
    public static func toDigestAlgorithm(oid: String) throws -> String {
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
    public static func toKeyLength(oid: String) throws -> Int {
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
    
    private static func toProtocolOIDString(oid: String) -> String {
        switch oid {
        case idPACEDHGM3DESCBCCBC:
            return "id-PACE-DH-GM-3DES-CBC-CBC"
        case idPACEDHGMAESCBCCMAC128:
            return "id-PACE-DH-GM-AES-CBC-CMAC-128"
        case idPACEDHGMAESCBCCMAC192:
            return "id-PACE-DH-GM-AES-CBC-CMAC-192"
        case idPACEDHGMAESCBCCMAC256:
            return "id-PACE-DH-GM-AES-CBC-CMAC-256"
        case idPACEDHIM3DESCBCCBC:
            return "id-PACE-DH-IM-3DES-CBC-CBC"
        case idPACEDHIMAESCBCCMAC128:
            return "id-PACE-DH-IM-AES-CBC-CMAC-128"
        case idPACEDHIMAESCBCCMAC192:
            return "id-PACE-DH-IM-AES-CBC-CMAC-192"
        case idPACEDHIMAESCBCCMAC256:
            return "id-PACE_DH-IM-AES-CBC-CMAC-256"
        case idPACEECDHGM3DESCBCCBC:
            return "id-PACE-ECDH-GM-3DES-CBC-CBC"
        case idPACEECDHGMAESCBCCMAC128:
            return "id-PACE-ECDH-GM-AES-CBC-CMAC-128"
        case idPACEECDHGMAESCBCCMAC192:
            return "id-PACE-ECDH-GM-AES-CBC-CMAC-192"
        case idPACEECDHGMAESCBCCMAC256:
            return "id-PACE-ECDH-GM-AES-CBC-CMAC-256"
        case idPACEECDHIM3DESCBCCBC:
            return "id-PACE-ECDH-IM_3DES-CBC-CBC"
        case idPACEECDHIMAESCBCCMAC128:
            return "id-PACE-ECDH-IM-AES-CBC-CMAC-128"
        case idPACEECDHIMAESCBCCMAC192:
            return "id-PACE-ECDH-IM-AES-CBC-CMAC-192"
        case idPACEECDHIMAESCBCCMAC256:
            return "id-PACE-ECDH-IM-AES-CBC-CMAC-256"
        case idPACEECDHCAMAESCBCCMAC128:
            return "id-PACE-ECDH-CAM-AES-CBC-CMAC-128"
        case idPACEECDHCAMAESCBCCMAC192:
            return "id-PACE-ECDH-CAM-AES-CBC-CMAC-192"
        case idPACEECDHCAMAESCBCCMAC256:
            return "id-PACE-ECDH-CAM-AES-CBC-CMAC-256"
        default:
            return oid
        }
    }
}
