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
///
/// ## `Sendable`, AND IT IS CHECKED RATHER THAN ASSERTED
///
/// A host seeds this in one isolation domain and the operation reads it in
/// another, on the ONLY path this library documents. The challenge, the PIN and
/// the new PIN come off a text field, which is main-actor state; the operation
/// runs in the task the host's tag-detection callback starts. That is the same
/// crossing `CardConnection`, `CardTransport` and `EIDReader` make, and it is
/// why they carry the same conformance — see `docs/API-NAMES.md` §1.1.
///
/// WITHOUT IT, A HOST'S OWN SESSION OBJECT COULD NOT HOLD ONE. Everything else
/// on the documented path is `Sendable`, so the host's session class is too,
/// and a `Sendable` class may not store a non-`Sendable` property. The host got
/// `stored property 'context' … has non-Sendable type 'OperationContext'` and
/// no repair available to them that was not an assertion this library should
/// have made once, here, on its own behalf. The first host written against this
/// library hit exactly that.
///
/// **NOTHING IS ASSERTED TO GET HERE, AND THAT IS THE POINT.** All six stored
/// properties are value types that already conform, each with the conformance
/// written on its own declaration and therefore already checked:
/// `[String: RuntimeValue]`, `[String: ValueProvenance]`, `[ValueProvenance]`,
/// `ValueProvenance?`, `CardKeyType`, `SigningDigest`. There is no
/// `@unchecked` here and there must never be one: this project has removed an
/// unsound `@unchecked` twice, and on both occasions the marker was standing in
/// for a property the type did not have. Add a stored property that does not
/// conform and this declaration stops compiling, which is the correct outcome.
///
/// It is a VALUE, so a crossing is a COPY. The host keeps its own; the far side
/// gets another; neither observes the other's writes. `CardSession`,
/// `StepInterpreter`, `PACEHandler` and `SecureMessaging` are deliberately NOT
/// publishable and this does not change that — a context is the DATA that flows
/// through an operation, not the machinery that runs one.
public struct OperationContext: Sendable {
    public private(set) var values: [String: RuntimeValue] = [:]

    /// WHERE EACH VALUE CAME FROM, KEYED BY THE SAME NAME AND HELD BESIDE IT
    /// RATHER THAN INSIDE IT.
    ///
    /// Beside, and not inside `RuntimeValue`, BECAUSE A PROFILE CAN CHOOSE A
    /// VALUE. A step decides which octets land under a name; nothing a profile
    /// writes decides what is recorded here, because every entry is written by
    /// the interpreter branch that actually produced the value. `ValueProvenance`
    /// sets that argument out in full.
    ///
    /// PRIVATE, and read through `provenance(of:)`, so a key nothing wrote
    /// answers `unattributed` rather than nil — "nothing said" must be a value a
    /// check can refuse, not an absence that reads as agreement. There is no
    /// setter on it at any access level outside this file.
    private var origins: [String: ValueProvenance] = [:]

    /// THE CARD ANSWERS THIS OPERATION KEPT, IN THE ORDER IT KEPT THEM.
    ///
    /// A ledger rather than a count, because the question at the boundary is not
    /// "how many card answers were there" but "how many answers to THIS digest
    /// were kept, so that which one the caller receives is not a guess". A `pso`
    /// whose answer is discarded — no `into` — never appears here and cannot be
    /// the value returned.
    ///
    /// It is not cleared between the preamble and the operation: one
    /// `StepInterpreter` runs both against one context, and an answer kept by
    /// `establishSession` is as much a kept answer as any other.
    public private(set) var keptCardAnswers: [ValueProvenance] = []

    /// What the interpreter is running RIGHT NOW, for stamping a write made
    /// through the public subscript.
    ///
    /// `internal`, so it cannot be set from outside this module: a host's native
    /// operation writes through the subscript and is stamped `hostOperation`, and
    /// there is no spelling available to it that says anything else.
    internal var currentStepAttribution: ValueProvenance?

    /// Which key type signing steps should resolve `$keys.*.ref` against.
    public var keyType: CardKeyType

    /// What the `hashChallenge` native operation hashes with.
    ///
    /// A TYPED FIELD BESIDE `keyType`, NOT A VALUE IN `values`, AND FOR THE SAME
    /// REASON. Both are choices the CALLER makes about how the operation runs,
    /// rather than data flowing through it, and neither is something a profile
    /// may name. Putting the signing digest into `values` would make it a string
    /// a profile could write, which is exactly the property `SigningDigest`
    /// exists to remove.
    ///
    /// It defaults, so a caller that expresses no preference gets SHA-256 rather
    /// than whatever the card's PACE cipher happened to imply.
    public var signingDigest: SigningDigest

    /// Seeded values are the CALLER'S, by name, and are stamped so.
    ///
    /// That is what makes `callerSupplied(ContextKey.challenge)` mean the string
    /// a host passed to `signChallenge` rather than merely a name a profile could
    /// also have written to: a step that writes `into: "challenge"` replaces the
    /// stamp with whatever that step actually did.
    public init(keyType: CardKeyType,
                values: [String: RuntimeValue] = [:],
                signingDigest: SigningDigest = .default) {
        self.keyType = keyType
        self.values = values
        self.signingDigest = signingDigest
        self.origins = Dictionary(uniqueKeysWithValues: values.keys.map { ($0, .callerSupplied($0)) })
    }

    /// Reading is unchanged; WRITING THROUGH THIS SUBSCRIPT IS STAMPED.
    ///
    /// It is the only write available outside this module, so it is where a host
    /// native operation's output is attributed. Inside a `native` step it records
    /// that host operation by name; outside any step it records the caller.
    /// Neither can be chosen by the writer.
    public subscript(key: String) -> RuntimeValue? {
        get { values[key] }
        set {
            values[key] = newValue
            origins[key] = newValue == nil ? nil : (currentStepAttribution ?? .callerSupplied(key))
        }
    }

    /// Where the value under `key` came from. `unattributed` when nothing wrote
    /// it, which is a fact a check can refuse rather than an absence.
    public func provenance(of key: String) -> ValueProvenance {
        origins[key] ?? .unattributed
    }

    /// Writes a value the INTERPRETER produced, with the origin the branch that
    /// produced it knows. Internal: a profile and a host both reach the subscript
    /// instead, and neither can name an origin.
    internal mutating func record(_ value: RuntimeValue,
                                  forKey key: String,
                                  from origin: ValueProvenance) {
        values[key] = value
        origins[key] = origin
        if case .cardResponse = origin {
            keptCardAnswers.append(origin)
        }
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

/// A caller's own check, run inside the card session immediately before the
/// first step this library cannot promise leaves the card as it found it, and
/// allowed to STOP it.
///
/// ## WHY THIS EXISTS
///
/// Both applications this library is extracted from read the certificate off the
/// card, compared an identifier in it against the signed-in user, and abandoned
/// the operation when the two did not match. `changePin` could not express that:
/// it ran a whole step list and handed back nothing until the step list was
/// finished, so a host had two options — drop the check, or rebuild the whole
/// operation out of `EIDReader.run`. Neither is acceptable for a check that is
/// the only thing standing between one person's PIN and another person's card.
///
/// ## WHAT IT IS HANDED
///
/// A SNAPSHOT of the operation context as it stands at that moment: every value
/// the steps before the write have read out of the card, under the names the
/// profile's `into` fields gave them. The certificate a profile reads into
/// `ContextKey.certificate` is `context[ContextKey.certificate]?.bytesValue`.
///
/// The context and not the certificate alone, and that is a deliberate choice.
/// The seam is one rule applied to every operation that writes — `changePin`,
/// `unblockCard`, and any operation a profile defines that this library has
/// never heard of — and only the context is common to all of them. A parameter
/// typed as certificate bytes would be right for one operation, would force the
/// library to invent an empty value for a profile that reads no certificate, and
/// would silently hide everything else the card returned. Nothing is lost: the
/// certificate is in there under a name the contract fixes.
///
/// ## WHERE IT FIRES, AND WHY THAT IS NOT ONLY "BEFORE A WRITE"
///
/// Before the first step whose `ProfileStepKind.mayMutateCard` is true — a known
/// write, OR a step whose effect on retained card state the PROFILE decides and
/// this library therefore cannot promise anything about (`ProfileStepKind` and
/// `CardMutation` say which is which and why). It used to be "the first step
/// that writes", where "writes" was a `Bool` with no spelling for "I cannot
/// know", so a step the library could not decide was silently treated as inert.
///
/// NOTHING MOVED FOR THE OPERATIONS THAT ALREADY HAD A BARRIER. `changePin` and
/// `unblockCard` reach `changeReferenceData` through steps that are all decidably
/// inert, so the check fires exactly where it always did. What changed is that
/// an operation whose only questionable step is one the profile parameterises now
/// gets a barrier at all, instead of being told there was nothing to guard.
///
/// ## WHAT THROWING DOES
///
/// The step is NEVER DISPATCHED. Not "the write fails" — the command
/// is never encoded and never reaches the transport, so a scripted transport
/// records zero write exchanges. `PreWriteCheckTests` counts them.
///
/// ## PLAIN `throws`, AND FOR THE THIRD TIME THE SAME REASON
///
/// The error belongs to the CALLER'S domain and comes back UNCHANGED. This
/// library neither wraps it, nor logs it as one of its own, nor converts it.
/// `CardConnection.withTransport`'s body and `NativeOperation` are already
/// annotated this way for exactly this reason (docs/API-NAMES.md §3.1); this is
/// the third member of that set and it is not a new decision.
public typealias PreWriteCheck = (OperationContext) async throws -> Void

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
    ///
    /// - Parameter beforeWriting: an optional check, run once, immediately before
    ///   the FIRST step whose kind `mayMutateCard`. Throwing from it abandons the
    ///   operation with that error, unchanged, and that step is never dispatched.
    ///
    ///   A CHECK SUPPLIED FOR AN OPERATION WITH NO SUCH STEP IS REFUSED BEFORE
    ///   THE FIRST STEP RUNS, with `ProfileError.noWriteStepToGuard`. The
    ///   acceptance predicate and the firing predicate are THE SAME ONE, which is
    ///   what makes "accepted" mean "will fire"; they were allowed to differ once
    ///   and a check that is accepted and never fires is the exact defect this
    ///   refusal exists to prevent. It is
    ///   checked here as well as in `EIDReader` because the two answer to
    ///   different owners — `EIDReader` fails before it even takes the
    ///   connection, and this one covers an interpreter driven directly — and
    ///   because a check that never fires is the failure mode the whole seam
    ///   exists to prevent. The cost of both is one `contains`.
    public func run(operationNamed name: String,
                    context: inout OperationContext,
                    beforeWriting: PreWriteCheck? = nil) async throws {
        let operation = try session.profile.operation(named: name)
        // BEFORE the credential gate, deliberately. A check supplied for an
        // operation that writes nothing is a mistake in the CALLER'S code and is
        // true of the profile alone; "you have not established pace:x yet" is a
        // fact about session state and would be the wrong first thing to tell
        // somebody whose call could never have worked whatever the state was.
        if beforeWriting != nil, !operation.steps.contains(where: { $0.kind.mayMutateCard }) {
            throw ProfileError.noWriteStepToGuard(operation: name)
        }
        try session.requireCredentials(operation.requires, operation: name)
        markCredentials(in: context)
        Logger.profile.debug("Running operation '\(name)' — \(operation.steps.count) steps")
        var checkHasRun = false
        for (index, step) in operation.steps.enumerated() {
            if let beforeWriting, !checkHasRun, step.kind.mayMutateCard {
                checkHasRun = true
                // OUTSIDE the `do` below, deliberately. What the caller throws
                // here is the caller's, not a step failure of ours, so it is
                // neither logged as one nor filtered through a `catch` that
                // names one of our types.
                let snapshot = context
                try await beforeWriting(snapshot)
            }
            do {
                try await run(step: step, context: &context)
            } catch let error as CardError {
                Logger.profile.error("Operation '\(name)' failed at step \(index): \(error.localizedDescription)")
                throw error
            }
        }
    }

    /// Tells the session's recorder which of this context's values are passwords,
    /// BEFORE any step runs.
    ///
    /// ## WHY THE INTERPRETER AND NOT THE TRANSPORT
    ///
    /// `RecordingWrapper` used to recognise a credential by the command's
    /// INSTRUCTION BYTE — a denylist of three. It missed the case that matters
    /// most here: a profile is free to put `$pin` into the data field of a `pso`,
    /// an `mse` or a `generalAuthenticate` step, and those are different
    /// instructions that were not on any list. Only this layer knows that the
    /// octets a step is about to send came out of the context under a
    /// credential's name, so only this layer can say so.
    ///
    /// ## WHICH NAMES
    ///
    /// The union of `ContextKey.credentialBearing` — the names this library's own
    /// conveniences write a password under — and the PROFILE'S OWN credential
    /// names, because `verify` and the `pace` native look their password up under
    /// the credential's name and a profile chooses those freely.
    ///
    /// Registering a name that happens to hold something harmless costs a blanked
    /// transcript entry. Missing one costs a password. The union is the direction
    /// that fails safe.
    private func markCredentials(in context: OperationContext) {
        for name in ContextKey.credentialBearing + Array(session.profile.credentials.keys) {
            if let value = context[name]?.bytesValue {
                session.markCredentialValue(value)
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
            try await runReadBinary(step: step, context: &context)

        case .mse:
            guard let p1 = step.p1, let p2 = step.p2 else {
                throw ProfileError.missingRequiredField(path: "step.p1/p2")
            }
            guard let reference = step.keyReference else {
                throw ProfileError.missingRequiredField(path: "step.keyRef")
            }
            let resolved = try resolve(reference, context: context)
            try await session.manageSecurityEnvironment(p1: p1, p2: p2, keyReference: resolved.bytes)

        case .generalAuthenticate:
            guard let data = step.data else { throw ProfileError.missingRequiredField(path: "step.data") }
            let resolved = try resolve(data, context: context)
            let le = try step.le.map { try resolveInt($0, context: context) } ?? 256
            let response = try await session.generalAuthenticate(data: resolved.bytes,
                                                                 expectedLength: le,
                                                                 isLast: true)
            if let into = step.into {
                context.record(.bytes(response.data),
                               forKey: into,
                               from: .cardResponse(to: resolved.origin, sentBy: .generalAuthenticate))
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
            let bytes = try resolve(data, context: context).bytes
            try await session.changeReferenceData(p1: p1, p2: p2, data: bytes)

        case .pso:
            guard let p1 = step.p1, let p2 = step.p2, let data = step.data else {
                throw ProfileError.missingRequiredField(path: "step.p1/p2/data")
            }
            let resolved = try resolve(data, context: context)
            let le = try step.le.map { try resolveInt($0, context: context) }
            let response = try await session.performSecurityOperation(p1: p1,
                                                                      p2: p2,
                                                                      data: resolved.bytes,
                                                                      le: le)
            if let into = step.into {
                context.record(.bytes(response.data),
                               forKey: into,
                               from: .cardResponse(to: resolved.origin, sentBy: .pso))
            }

        case .native:
            guard let name = step.native else {
                throw ProfileError.missingRequiredField(path: "step.native")
            }
            guard let operation = natives[name] else {
                throw ProfileError.unregisteredNativeOperation(name)
            }
            // A HOST'S NATIVE OPERATION WRITES THROUGH THE PUBLIC SUBSCRIPT, AND
            // THIS IS WHAT STAMPS IT. `CardMutation.hostDefined` says this library
            // does not claim to know what host code DOES; the same boundary here
            // says its output is not mistaken for something the card produced.
            // This library's OWN natives record more than this, from inside, which
            // they are entitled to do because they are this library's.
            context.currentStepAttribution = .hostOperation(name)
            defer { context.currentStepAttribution = nil }
            try await operation(session, step, &context)
        }
    }

    /// READ BINARY, over a single file or over a named group of them.
    ///
    /// Extracted from the dispatch switch so that each branch stays readable, and
    /// named the same as the twin's `runReadBinary`.
    ///
    /// A GROUP IS READ IN THE ORDER THE PROFILE WROTE IT and lands as
    /// `byteGroups` rather than one concatenated blob: a certificate chain is a
    /// sequence of certificates, and flattening it would leave the caller to
    /// re-split what the profile had already separated.
    private func runReadBinary(step: ProfileStep, context: inout OperationContext) async throws {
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
            context.record(.byteGroups(collected), forKey: into, from: .cardFileContents)
        } else {
            try await session.select(file: try session.profile.file(named: name),
                                     accepting: step.expectSw,
                                     overrides: step.onSw)
            context.record(.bytes(try await readBytes(step: step)), forKey: into, from: .cardFileContents)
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
        try resolve(value, context: context).bytes
    }

    /// The same resolution, AND WHERE THE ANSWER CAME FROM.
    ///
    /// ## THIS IS WHERE A DOTTED ALIAS STOPS BEING ONE
    ///
    /// A reference is tried against PROFILE METADATA FIRST and against the
    /// operation context second, and that order is load-bearing: a step naming
    /// `keys.signing.ref` is sent a key reference byte even when a context entry
    /// spelled exactly `keys.signing.ref` exists and holds something else. A rule
    /// that compares the two SPELLINGS — as a load-time scan must, having only
    /// the profile to read — sees one name and concludes the step sends what the
    /// context holds.
    ///
    /// This function has no such problem, because it does not compare spellings:
    /// it reports the branch it took. A value that came out of profile metadata
    /// is `profileMetadata`, a value that came out of the context carries that
    /// entry's own recorded origin, and a literal is the profile's own octets.
    ///
    /// The bytes returned are IDENTICAL to what `resolveBytes` returned before
    /// this existed — same order of attempts, same errors, same values. Only the
    /// second element of the pair is new.
    func resolve(_ value: ProfileValue,
                 context: OperationContext) throws -> (bytes: [UInt8], origin: ValueProvenance) {
        switch value {
        case .literal(let bytes):
            return (bytes, .profileMetadata("a literal in the step"))
        case .integer(let number):
            return ([UInt8(truncatingIfNeeded: number)], .profileMetadata("an integer in the step"))
        case .reference(let name):
            if let bytes = try resolveProfileReference(name, context: context)?.bytesValue {
                return (bytes, .profileMetadata(name))
            }
            guard let resolved = context[name]?.bytesValue else {
                throw ProfileError.unresolvedVariable(name)
            }
            return (resolved, context.provenance(of: name))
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
        // THE SPLIT KEEPS EMPTY COMPONENTS, AND SO DOES THE TWIN'S. IT IS ONE
        // GRAMMAR, WRITTEN DOWN ONCE: `docs/CARD-PROFILE.md`, "The grammar of a
        // reference name", checked at load by
        // `ProfileValue.isWellFormedReferenceName`.
        //
        // The count below chooses the branch — three pieces reads the profile,
        // anything else reads the context — so what counts as a piece decides
        // which octets reach the card and which provenance is stamped. This line
        // used to read `split(separator: ".")`, which DISCARDS empty pieces, while
        // the twin's `split('.')` keeps them; the same `keys..ref` was two pieces
        // here and three there. The load now refuses every name with an empty
        // component, so no such name can arrive; keeping empties here as well
        // means that if that refusal is ever weakened, both platforms move
        // together rather than silently apart. The redundancy is the point.
        let parts = name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 else { return nil }
        switch parts[0] {
        case "keys":
            let key = try session.profile.key(named: parts[1])
            guard let slot = key.slot(for: context.keyType) else {
                throw ProfileError.danglingReference(path: "keys.\(parts[1])", name: context.keyType.rawValue)
            }
            switch parts[2] {
            case "ref": return .bytes([slot.reference])
            case "signatureLength":
                let length = try slot.signatureLength
                    ?? Self.automaticSignatureLength(keyName: parts[1], context: context)
                return .integer(length)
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
