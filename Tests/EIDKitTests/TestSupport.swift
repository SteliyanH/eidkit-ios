//
//  TestSupport.swift
//  EIDKitTests
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import os
@testable import EIDKit

/// A transport that answers from a script.
///
/// This exists because CoreNFC compiles on the simulator and never functions
/// there. Without an injectable transport the library would have exactly zero
/// executable tests, which is why the seam was a design constraint and not a
/// convenience.
///
/// `CardTransport` refines `Sendable`, so the double owes what a real transport
/// owes, and it discharges it the same way the shipping ones do: the cursor and
/// the log of sent commands live inside the lock, so the conformance is checked
/// rather than asserted. NO ASSERTION AND NO EXPECTATION CHANGED — the
/// scripted answers, their order and everything a test can observe are what
/// they were.
final class ScriptedCardTransport: CardTransport {
    struct Exchange: Sendable {
        let expect: (@Sendable (CommandAPDU) -> Bool)?
        let response: ResponseAPDU
        let error: (any Error)?

        init(response: ResponseAPDU, expect: (@Sendable (CommandAPDU) -> Bool)? = nil) {
            self.response = response
            self.expect = expect
            self.error = nil
        }

        init(error: any Error) {
            self.response = ResponseAPDU(data: [], sw1: 0x00, sw2: 0x00)
            self.expect = nil
            self.error = error
        }
    }

    private struct State {
        var sent: [CommandAPDU] = []
        var script: [Exchange]
    }

    let capabilities: CardTransportCapabilities
    private let state: OSAllocatedUnfairLock<State>

    init(script: [Exchange],
         capabilities: CardTransportCapabilities = .init(maxCommandLength: 65535,
                                                         maxResponseLength: 65536,
                                                         supportsExtendedLength: true,
                                                         isRemovable: false)) {
        self.state = OSAllocatedUnfairLock(initialState: State(script: script))
        self.capabilities = capabilities
    }

    /// A snapshot, oldest first. Every assertion in the suite reads this and
    /// none mutates it, so a copy is exactly what they were already getting.
    var sent: [CommandAPDU] { state.withLock { $0.sent } }

    var isScriptExhausted: Bool { state.withLock { $0.script.isEmpty } }

    func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        // Record and consume as one step, and report the index this command
        // took — the same number the old `sent.count - 1` produced.
        let claimed = state.withLock { state -> (exchange: Exchange?, index: Int) in
            state.sent.append(command)
            let index = state.sent.count - 1
            guard !state.script.isEmpty else { return (nil, index) }
            return (state.script.removeFirst(), index)
        }
        guard let exchange = claimed.exchange else {
            throw TransportError.notConnected
        }
        if let error = exchange.error { throw error }
        if let expect = exchange.expect, !expect(command) {
            throw TransportError.malformedCommand(reason: "unexpected command at exchange \(claimed.index)")
        }
        return exchange.response
    }
}

/// A transport whose FIRST exchange blocks until the test lets it go, and whose
/// every later exchange returns at once.
///
/// It exists to hold one `transceive` open while a second is attempted, which is
/// the only way to observe a concurrency rule rather than assert one in prose.
///
/// ONLY THE FIRST BLOCKS, AND THAT IS THE POINT. If every exchange blocked, a
/// transport that WRONGLY accepted the second call would leave the test waiting
/// forever, and a hanging test proves nothing about the thing it was written to
/// catch. This way the wrong behaviour is a clean failure — a response where an
/// error was expected — and the right behaviour is an immediate refusal.
final class FirstExchangeBlocksTransport: CardTransport, @unchecked Sendable {
    let capabilities = CardTransportCapabilities(maxCommandLength: 65535,
                                                 maxResponseLength: 65536,
                                                 supportsExtendedLength: true,
                                                 isRemovable: false)

    private let lock = NSLock()
    private var exchangeCount = 0
    private var release: CheckedContinuation<Void, Never>?
    private var entered: CheckedContinuation<Void, Never>?
    private var hasEntered = false

    /// Returns once the first exchange is genuinely in flight inside the base.
    func waitUntilFirstExchangeIsInFlight() async {
        await withCheckedContinuation { continuation in
            let alreadyIn: Bool = lock.withLock {
                if hasEntered { return true }
                entered = continuation
                return false
            }
            if alreadyIn { continuation.resume() }
        }
    }

    /// Lets the held exchange finish.
    func releaseFirstExchange() {
        let held = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            defer { release = nil }
            return release
        }
        held?.resume()
    }

    var exchanges: Int { lock.withLock { exchangeCount } }

    func transceive(_ command: CommandAPDU) async throws -> ResponseAPDU {
        let isFirst: Bool = lock.withLock {
            exchangeCount += 1
            return exchangeCount == 1
        }
        guard isFirst else { return success([]) }
        await withCheckedContinuation { continuation in
            let waiter = lock.withLock { () -> CheckedContinuation<Void, Never>? in
                release = continuation
                hasEntered = true
                defer { entered = nil }
                return entered
            }
            waiter?.resume()
        }
        return success([])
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

    /// `exampleCard`, with its two PACE credentials RENAMED to the context keys
    /// `EIDReader.signChallenge` writes its arguments under.
    ///
    /// API-NAMES.md §6.1: the native `pace` step reads its password out of the
    /// operation context under THE CREDENTIAL'S OWN NAME, and the convenience
    /// methods write theirs under `ContextKey.can` and `ContextKey.pin`. A
    /// profile whose PACE credential is called something else still works
    /// through `EIDReader.run`, where the caller fills the context itself — but
    /// its PACE step is SKIPPED by the convenience methods. Neither platform
    /// enforces the correspondence, which is exactly why this fixture exists:
    /// it is the one that honours it, and `CeremonyTests` is what runs it.
    ///
    /// Derived from `exampleCard` by renaming rather than written out again, so
    /// the two cannot drift apart. Mirrors the twin's `Fixtures.CEREMONY_CARD`.
    static var ceremonyCard: String {
        mutating(mutating(exampleCard, replace: "accessNumber", with: ContextKey.can),
                 replace: "userPin", with: ContextKey.pin)
    }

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
