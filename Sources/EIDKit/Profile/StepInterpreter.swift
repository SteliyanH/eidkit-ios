//
//  StepInterpreter.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

/// A value flowing through an operation.
public enum RuntimeValue: Hashable, Sendable {
    case bytes([UInt8])
    case byteGroups([[UInt8]])
    case text(String)
    case integer(Int)

    public var bytesValue: [UInt8]? {
        switch self {
        case .bytes(let value): return value
        case .text(let value): return Array(value.utf8)
        default: return nil
        }
    }

    public var groupsValue: [[UInt8]]? {
        if case .byteGroups(let value) = self { return value }
        return nil
    }

    public var integerValue: Int? {
        if case .integer(let value) = self { return value }
        return nil
    }

    public var textValue: String? {
        if case .text(let value) = self { return value }
        return nil
    }
}

/// The variables an operation reads and writes.
///
/// Inputs are placed here before the operation runs; outputs are read out of it
/// afterwards. There is no scoping, no mutation of profile data, and no way for
/// a step to define a new kind of value.
public struct OperationContext {
    public private(set) var values: [String: RuntimeValue] = [:]
    /// Which key type signing steps should resolve `$keys.*.ref` against.
    public var keyType: CardKeyType

    public init(keyType: CardKeyType, values: [String: RuntimeValue] = [:]) {
        self.keyType = keyType
        self.values = values
    }

    public subscript(key: String) -> RuntimeValue? {
        get { values[key] }
        set { values[key] = newValue }
    }
}

/// A step that needs real logic, registered under a name the profile can call.
///
/// This is the line between declaration and code. A profile says *that* PACE
/// runs and *which* credential it runs with; it can never say *how*.
/// `@Sendable` because the standard operations are `static let` constants shared
/// across every session and therefore across isolation domains. They close over
/// nothing mutable — each takes its session, its step and its context as
/// arguments — so the annotation costs nothing and is what makes that sharing
/// legal under Swift 6 rather than merely unchecked.
///
/// PLAIN `throws`, for the same reason as `CardConnection.withTransport`: a
/// native operation is supplied by the host, so its failures are the host's to
/// name. It also reaches the card through `CardSession`, which is itself
/// untyped — see the note on `CardTransport.transceive`.
public typealias NativeOperation = @Sendable (
    _ session: CardSession,
    _ step: ProfileStep,
    _ context: inout OperationContext
) async throws -> Void

/// Executes a profile's step lists.
public final class StepInterpreter {
    private let session: CardSession
    private var natives: [String: NativeOperation] = [:]

    public init(session: CardSession) {
        self.session = session
    }

    /// Registers a native operation. Registering twice under one name replaces.
    public func register(_ name: String, _ operation: @escaping NativeOperation) {
        natives[name] = operation
    }

    public var registeredNativeOperations: [String] { natives.keys.sorted() }

    /// Runs a named operation from the profile.
    public func run(operationNamed name: String, context: inout OperationContext) async throws {
        let operation = try session.profile.operation(named: name)
        try session.requireCredentials(operation.requires, operation: name)
        Logger.profile.debug("Running operation '\(name)' — \(operation.steps.count) steps")
        for (index, step) in operation.steps.enumerated() {
            do {
                try await run(step: step, context: &context)
            } catch let error as CardError {
                Logger.profile.error("Operation '\(name)' failed at step \(index): \(error.localizedDescription)")
                throw error
            }
        }
    }

    // MARK: - Step dispatch

    // swiftlint:disable:next cyclomatic_complexity
    private func run(step: ProfileStep, context: inout OperationContext) async throws {
        switch step.kind {
        case .select:
            guard let name = step.file else { throw ProfileError.missingRequiredField(path: "step.file") }
            try await session.select(file: try session.profile.file(named: name),
                                     accepting: step.expectSw,
                                     overrides: step.onSw)

        case .readBinary:
            guard let name = step.file, let into = step.into else {
                throw ProfileError.missingRequiredField(path: "step.file/into")
            }
            if let group = session.profile.fileGroups[name] {
                var collected: [[UInt8]] = []
                for member in group {
                    try await session.select(file: try session.profile.file(named: member),
                                             accepting: step.expectSw,
                                             overrides: step.onSw)
                    collected.append(try await readBytes(step: step))
                }
                context[into] = .byteGroups(collected)
            } else {
                try await session.select(file: try session.profile.file(named: name),
                                         accepting: step.expectSw,
                                         overrides: step.onSw)
                context[into] = .bytes(try await readBytes(step: step))
            }

        case .mse:
            guard let p1 = step.p1, let p2 = step.p2 else {
                throw ProfileError.missingRequiredField(path: "step.p1/p2")
            }
            guard let reference = step.keyReference else {
                throw ProfileError.missingRequiredField(path: "step.keyRef")
            }
            let bytes = try resolveBytes(reference, context: context)
            try await session.manageSecurityEnvironment(p1: p1, p2: p2, keyReference: bytes)

        case .generalAuthenticate:
            guard let data = step.data else { throw ProfileError.missingRequiredField(path: "step.data") }
            let bytes = try resolveBytes(data, context: context)
            let le = try step.le.map { try resolveInt($0, context: context) } ?? 256
            let response = try await session.generalAuthenticate(data: bytes, expectedLength: le, isLast: true)
            if let into = step.into {
                context[into] = .bytes(response.data)
            }

        case .verify:
            guard let name = step.credential else {
                throw ProfileError.missingRequiredField(path: "step.credential")
            }
            let credential = try session.profile.credential(named: name)
            guard let value = context[name]?.bytesValue else {
                throw ProfileError.unresolvedVariable(name)
            }
            try await session.verify(credential: credential, value: value)

        case .changeReferenceData:
            guard let p1 = step.p1, let p2 = step.p2, let data = step.data else {
                throw ProfileError.missingRequiredField(path: "step.p1/p2/data")
            }
            let bytes = try resolveBytes(data, context: context)
            try await session.changeReferenceData(p1: p1, p2: p2, data: bytes)

        case .pso:
            guard let p1 = step.p1, let p2 = step.p2, let data = step.data else {
                throw ProfileError.missingRequiredField(path: "step.p1/p2/data")
            }
            let bytes = try resolveBytes(data, context: context)
            let le = try step.le.map { try resolveInt($0, context: context) }
            let response = try await session.performSecurityOperation(p1: p1, p2: p2, data: bytes, le: le)
            if let into = step.into {
                context[into] = .bytes(response.data)
            }

        case .native:
            guard let name = step.native else {
                throw ProfileError.missingRequiredField(path: "step.native")
            }
            guard let operation = natives[name] else {
                throw ProfileError.unregisteredNativeOperation(name)
            }
            try await operation(session, step, &context)
        }
    }

    private func readBytes(step: ProfileStep) async throws -> [UInt8] {
        step.readWholeFile ? try await session.readBinaryWholeFile() : try await session.readBinary()
    }

    // MARK: - Variable resolution

    /// Resolves a value to bytes.
    ///
    /// A reference is a dotted NAME LOOKUP and nothing more. `keys.` and
    /// `credentials.` read the profile; anything else reads the operation
    /// context. There is no arithmetic, no concatenation and no conditional.
    func resolveBytes(_ value: ProfileValue, context: OperationContext) throws -> [UInt8] {
        switch value {
        case .literal(let bytes):
            return bytes
        case .integer(let number):
            return [UInt8(truncatingIfNeeded: number)]
        case .reference(let name):
            if let bytes = try resolveProfileReference(name, context: context)?.bytesValue {
                return bytes
            }
            guard let resolved = context[name]?.bytesValue else {
                throw ProfileError.unresolvedVariable(name)
            }
            return resolved
        }
    }

    /// Resolves a value to an integer.
    func resolveInt(_ value: ProfileValue, context: OperationContext) throws -> Int {
        switch value {
        case .integer(let number):
            return number
        case .literal(let bytes):
            return binToInt(bytes)
        case .reference(let name):
            if let number = try resolveProfileReference(name, context: context)?.integerValue {
                return number
            }
            guard let resolved = context[name]?.integerValue else {
                throw ProfileError.unresolvedVariable(name)
            }
            return resolved
        }
    }

    /// Reads `keys.<name>.ref`, `keys.<name>.signatureLength` and
    /// `credentials.<name>.keyRef` out of the profile.
    private func resolveProfileReference(_ name: String, context: OperationContext) throws -> RuntimeValue? {
        let parts = name.split(separator: ".").map(String.init)
        guard parts.count == 3 else { return nil }
        switch parts[0] {
        case "keys":
            let key = try session.profile.key(named: parts[1])
            guard let slot = key.slot(for: context.keyType) else {
                throw ProfileError.danglingReference(path: "keys.\(parts[1])", name: context.keyType.rawValue)
            }
            switch parts[2] {
            case "ref": return .bytes([slot.reference])
            case "signatureLength": return .integer(slot.signatureLength)
            default: throw ProfileError.unresolvedVariable(name)
            }
        case "credentials":
            let credential = try session.profile.credential(named: parts[1])
            switch parts[2] {
            case "keyRef": return .bytes([credential.keyReference])
            case "length":
                guard let length = credential.length else { throw ProfileError.unresolvedVariable(name) }
                return .integer(length)
            default: throw ProfileError.unresolvedVariable(name)
            }
        default:
            return nil
        }
    }
}
