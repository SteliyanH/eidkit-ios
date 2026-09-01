//
//  TestSupport.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Foundation
@testable import EIDKit

/// A transport that answers from a script.
///
/// This exists because CoreNFC compiles on the simulator and never functions
/// there. Without an injectable transport the library would have exactly zero
/// executable tests, which is why the seam was a design constraint and not a
/// convenience.
final class ScriptedCardTransport: CardTransport {
    struct Exchange {
        let expect: ((CommandAPDU) -> Bool)?
        let response: ResponseAPDU
        let error: Error?

        init(response: ResponseAPDU, expect: ((CommandAPDU) -> Bool)? = nil) {
            self.response = response
            self.expect = expect
            self.error = nil
        }

        init(error: Error) {
            self.response = ResponseAPDU(data: [], sw1: 0x00, sw2: 0x00)
            self.expect = nil
            self.error = error
        }
    }

    let capabilities: CardTransportCapabilities
    private(set) var sent: [CommandAPDU] = []
    private var script: [Exchange]

    init(script: [Exchange],
         capabilities: CardTransportCapabilities = .init(maxCommandLength: 65535,
                                                         maxResponseLength: 65536,
                                                         supportsExtendedLength: true,
                                                         isRemovable: false)) {
        self.script = script
        self.capabilities = capabilities
    }

    var isScriptExhausted: Bool { script.isEmpty }

    func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        sent.append(command)
        guard !script.isEmpty else {
            throw TransportError.notConnected
        }
        let exchange = script.removeFirst()
        if let error = exchange.error { throw error }
        if let expect = exchange.expect, !expect(command) {
            throw TransportError.malformedCommand(reason: "unexpected command at exchange \(sent.count - 1)")
        }
        return exchange.response
    }
}

/// Profile fixtures.
///
/// EVERY VALUE HERE IS INVENTED. No fixture in this repository may be derived
/// from a real card, which is also why there are no recorded transcripts: a
/// transcript from a real card encodes exactly the identifiers this repository
/// is forbidden to carry.
enum Fixtures {

    static let emptyTemplate = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "0.0.0",
      "card": { "id": "template", "name": "Empty card profile template" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": {},
      "statusWords": {},
      "operations": {}
    }
    """

    /// A complete, entirely fictional card.
    static let exampleCard = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.2.3",
      "card": { "id": "example-card-2099", "name": "Example national identity card" },
      "files": {
        "rootDirectory":   { "select": "MF" },
        "parameterFile":   { "select": "FID", "id": "FA11", "under": "rootDirectory" },
        "signingApp":      { "select": "DF",  "id": "7E57" },
        "holderCert":      { "select": "PATH", "path": "7E57BEEF" },
        "issuerCertOne":   { "select": "PATH", "path": "7E57F00D" },
        "issuerCertTwo":   { "select": "PATH", "path": "7E57FEED" }
      },
      "fileGroups": {
        "issuerChain": ["issuerCertOne", "issuerCertTwo"]
      },
      "credentials": {
        "accessNumber": { "type": "PACE", "keyRef": "F1", "length": 6 },
        "userPin":      { "type": "PACE", "keyRef": "F2", "length": 6 },
        "resetCode":    { "type": "PACE", "keyRef": "F3", "length": 8 }
      },
      "keys": {
        "signing": {
          "rsa": { "ref": "E1", "signatureLength": 512 },
          "ec":  { "ref": "E2", "signatureLength": 256 }
        }
      },
      "statusWords": {
        "6F01": { "error": "custom", "name": "EXAMPLE_CARD_ASLEEP" },
        "63C?": { "error": "wrongPin" }
      },
      "operations": {
        "establishSession": {
          "steps": [
            { "op": "readBinary", "file": "parameterFile", "into": "cardAccess" },
            { "op": "native", "native": "parseCardAccess" },
            { "op": "native", "native": "pace", "credential": "accessNumber" },
            { "op": "native", "native": "pace", "credential": "userPin" }
          ]
        },
        "signChallenge": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "readBinary", "file": "holderCert", "into": "certificate", "wholeFile": true },
            { "op": "readBinary", "file": "issuerChain", "into": "certificateChain", "wholeFile": true },
            { "op": "native", "native": "hashChallenge" },
            { "op": "select", "file": "signingApp" },
            { "op": "mse", "p1": "41", "p2": "A1", "keyRef": "$keys.signing.ref" },
            { "op": "pso", "p1": "AE", "p2": "AA",
              "data": "$hashedChallenge", "le": "$keys.signing.signatureLength",
              "into": "signedChallenge" }
          ]
        },
        "changePin": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "changeReferenceData", "p1": "A1", "p2": "A7", "data": "$newPin" }
          ]
        },
        "unblockCard": {
          "requires": ["pace:resetCode"],
          "steps": [
            { "op": "changeReferenceData", "p1": "A1", "p2": "A7", "data": "$newPin" }
          ]
        },
        "readCertificateChain": {
          "requires": ["pace:userPin"],
          "steps": [
            { "op": "readBinary", "file": "holderCert", "into": "certificate", "wholeFile": true },
            { "op": "readBinary", "file": "issuerChain", "into": "certificateChain", "wholeFile": true }
          ]
        }
      }
    }
    """

    /// A profile whose establishSession is nothing but a native step, so the
    /// native registry can be tested without any card traffic first.
    static let nativeOnly = """
    {
      "schemaVersion": "1.0",
      "profileVersion": "1.0.0",
      "card": { "id": "native-only", "name": "Native dispatch fixture" },
      "files": {},
      "fileGroups": {},
      "credentials": {},
      "keys": {},
      "statusWords": {},
      "operations": {
        "establishSession": {
          "steps": [ { "op": "native", "native": "parseCardAccess" } ]
        }
      }
    }
    """

    static func profile(_ json: String) throws -> CardProfile {
        try CardProfileLoader.load(data: Data(json.utf8))
    }

    /// Replaces one JSON fragment, to build a deliberately broken profile.
    static func mutating(_ json: String, replace: String, with replacement: String) -> String {
        precondition(json.contains(replace), "fixture mutation target not found: \(replace)")
        return json.replacingOccurrences(of: replace, with: replacement)
    }
}

func success(_ data: [UInt8]) -> ResponseAPDU {
    ResponseAPDU(data: data, sw1: 0x90, sw2: 0x00)
}
