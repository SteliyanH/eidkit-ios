//
//  ProfileStep.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A value a step supplies to the card: either a literal or a `$` reference.
///
/// There is no expression language here and there will not be one. A reference
/// is a name, optionally dotted, and is looked up. If a step needs arithmetic
/// or a branch, it names a registered native operation instead — the same line
/// Open eCard's CardInfo files draw, and the line every project that tried a
/// general card DSL eventually failed to hold.
public enum ProfileValue: Hashable, Sendable {
    case literal([UInt8])
    case integer(Int)
    case reference(String)

    init(cursor: JSONCursor) throws(ProfileError) {
        if let int = cursor.value.intValue {
            self = .integer(int)
            return
        }
        let text = try cursor.string()
        if text.hasPrefix("$") {
            let name = String(text.dropFirst())
            guard !name.isEmpty else {
                throw ProfileError.invalidValue(path: cursor.path, reason: "empty variable reference")
            }
            guard ProfileValue.isWellFormedReferenceName(name) else {
                throw ProfileError.invalidValue(
                    path: cursor.path,
                    reason: "a reference name has an empty dotted component: '\(name)'"
                )
            }
            self = .reference(name)
            return
        }
        self = .literal(try cursor.hexBytes())
    }

    /// THE GRAMMAR OF A REFERENCE NAME. IT IS WRITTEN DOWN IN ONE PLACE AND THIS
    /// IS THE ONE CHECK OF IT.
    ///
    /// `docs/CARD-PROFILE.md`, "The grammar of a dotted name":
    ///
    ///     dotted     ::=  component ( "." component )*
    ///     component  ::=  one or more characters, none of them "."
    ///     reference  ::=  "$" dotted
    ///
    /// So: one or more dot-separated components, every one of them non-empty. A
    /// leading dot, a trailing dot and a doubled dot are all the same fault said
    /// three ways, and all three are refused here, at load.
    ///
    /// That section states the rule for `schemaVersion` as well, which is the
    /// same shape with digits for components; `CardProfileLoader` checks that
    /// one. ONE RULE ABOUT DOTTED STRINGS, TWO FIELDS THAT OBEY IT.
    ///
    /// ## WHY A REFUSAL AND NOT A PARSING RULE, WHICH IS THE WHOLE POINT
    ///
    /// `StepInterpreter.resolveProfileReference` splits a dotted name and
    /// branches on HOW MANY PIECES IT GOT: exactly three reads the profile's own
    /// metadata, any other count reads the operation context. The two platforms'
    /// standard libraries disagreed about empty pieces — this one's
    /// `split(separator:)` discards them unless told otherwise, the twin's
    /// `split('.')` keeps them — so `keys..ref` was two pieces here and three
    /// there, and `keys.signing.ref.` was three here and four there. Both loaders
    /// accepted such a profile, so ONE REVIEWED PROFILE TOOK A DIFFERENT BRANCH ON
    /// EACH PLATFORM, and that branch chooses both the octets sent to the card and
    /// the [ValueProvenance] stamp the return-time check reads back.
    ///
    /// Teaching one split to imitate the other would have settled the
    /// disagreement while leaving it expressible. This deletes the space the two
    /// could disagree in: no loaded profile carries an empty component, so no
    /// split is ever asked what one means. The two splits were made identical as
    /// well — both keep empty pieces now — so a later edit to THIS refusal cannot
    /// quietly reopen a platform difference. It can only move both at once.
    static func isWellFormedReferenceName(_ name: String) -> Bool {
        !name.split(separator: ".", omittingEmptySubsequences: false).contains(where: \.isEmpty)
    }
}

/// What this library KNOWS about a step's effect on the state a card RETAINS.
///
/// ## FOUR ANSWERS, NOT TWO, AND THE THIRD AND FOURTH ARE THE POINT
///
/// This used to be a `Bool` called `writesToCard`, and a `Bool` has no spelling
/// for "I cannot know". So the code said `false` where it meant "not decidable",
/// and `false` is an ASSERTION: it is what a pre-write barrier, and a load-time
/// refusal, both read as "this step leaves the card as it found it". The comment
/// beside it went further and claimed every kind other than
/// `changeReferenceData` "selects, reads, computes or authenticates and leaves
/// the card as it found it", which is not true of `mse` — MANAGE SECURITY
/// ENVIRONMENT has modes that act on what the card stores, and the mode is
/// chosen by P1, which comes from the PROFILE.
///
/// **This library must not assert what a profile-defined command does.** That
/// principle is already written into `CardSessionStatus`, which refuses to
/// categorise an operation as reading or writing because operations are named by
/// the profile. The same reasoning applies one layer down, to a step whose
/// PARAMETERS the profile supplies, and this type is where it is applied.
///
/// Each case names an OWNER rather than a degree of confidence. Two of them are
/// this library's own knowledge; the other two say who holds the knowledge
/// instead, which is what makes them actionable — a load-time refusal can name
/// the profile, and a stated limit can name the host.
public enum CardMutation: String, Hashable, Sendable, CaseIterable {
    /// THE LIBRARY KNOWS IT CANNOT MUTATE. The command is fully determined by
    /// this library and by the standard, and nothing the profile supplies can
    /// turn it into one that alters retained state.
    case none

    /// THE LIBRARY KNOWS IT MUTATES. The command exists in order to replace data
    /// the card keeps, whatever parameters it is given.
    case writes

    /// THE PROFILE DECIDES, AND THE LIBRARY CANNOT. The instruction admits modes
    /// whose effect on retained state differs, and the profile chooses the mode.
    /// This is not "probably safe" and not "probably a write": it is a refusal to
    /// answer a question this library is not entitled to answer.
    case profileDecided

    /// THE HOST DECIDES, AND THE LIBRARY CANNOT SEE IT. A `native` step is code
    /// the host registered under a name the host also wrote into its own profile.
    /// This is an OWNERSHIP boundary rather than an admission of ignorance, and
    /// it is the one long-standing limit of this classification: a host that
    /// registers a native operation that writes owns the check itself.
    case hostDefined
}

/// The step vocabulary. Seven card operations plus an escape into code.
///
/// Nothing else will be added. Every addition that would need the interpreter
/// to grow a loop or an expression evaluator belongs in a native operation.
public enum ProfileStepKind: String, Hashable, Sendable, CaseIterable {
    case select
    case readBinary
    case mse
    case generalAuthenticate
    case verify
    case changeReferenceData
    case pso
    /// Dispatch to a native operation registered by name.
    case native

    /// What this library knows about this kind's effect on retained card state.
    ///
    /// ## THE DEFINITION, STATED ONCE
    ///
    /// A step `writes` when the command it sends EXISTS IN ORDER TO alter data
    /// the card keeps after the session ends, and the library can determine that
    /// from the step kind alone, whatever the profile supplies as parameters.
    ///
    /// ### WHAT THAT DELIBERATELY EXCLUDES, AND WHY EACH EXCLUSION IS EARNED
    ///
    /// **Retry counters.** `verify` consumes an attempt, and so does the PACE
    /// ceremony a `native` step drives. That is retained state and it is real. It
    /// is excluded ANYWAY, and the reason is not that it does not count — it is
    /// that `writes` is the trigger for the caller's pre-write barrier, and the
    /// barrier's entire content is a snapshot of what the card has RETURNED so
    /// far. Presenting a credential is the step that authorises everything after
    /// it, so a barrier placed before it is handed an empty snapshot and a caller
    /// who believes otherwise: `ProfileError.noWriteStepToGuard` in a different
    /// costume. Worse, PACE runs in EVERY operation, so counting it would make
    /// every operation a writing operation and the barrier would mean nothing.
    /// A classification that is wide enough to be useless protects nobody.
    ///
    /// **Volatile session state.** The currently selected file, the current
    /// security environment as a SELECTION, the send sequence counter. All of it
    /// dies with the session, so none of it is retained state.
    ///
    /// ### WHAT IT NOW INCLUDES THAT IT DID NOT
    ///
    /// Nothing moved INTO `writes`. What changed is that two kinds moved OUT of
    /// the silent `false` and into `profileDecided`, where the library says so
    /// rather than assuming. Keeping `writes` exactly as narrow as it was is
    /// deliberate: the barrier fires in the same place it always did, so no
    /// established behaviour moved.
    public var mutation: CardMutation {
        switch self {
        case .select, .readBinary, .generalAuthenticate, .verify:
            // Fully determined here. `select` names a file the profile chose, but
            // selecting is not storing; `readBinary` reads; `generalAuthenticate`
            // is the PACE ceremony's own exchange; `verify` presents a password
            // and stores none. In each case this library builds the whole command
            // header itself and no profile-supplied parameter can change what the
            // instruction is for.
            return .none

        case .changeReferenceData:
            // Replaces a password the card stores. The one unambiguous write in
            // the vocabulary, and the only thing a pre-write barrier fires on.
            return .writes

        case .mse:
            // MANAGE SECURITY ENVIRONMENT'S MODE IS CHOSEN BY P1, AND P1 COMES
            // FROM THE PROFILE. The standard gives the instruction a family of
            // modes: one merely SELECTS a security environment for the commands
            // that follow, which is session state, and others act on the
            // environments the card STORES, which is not. This library forwards
            // P1 and P2 unexamined — deliberately, because reading meaning into
            // a card's parameter bytes is exactly the card knowledge this library
            // refuses to hold — and therefore cannot say which mode was asked
            // for. It says that, instead of guessing.
            return .profileDecided

        case .pso:
            // PERFORM SECURITY OPERATION'S P1 AND P2 NAME THE OPERATION, AND BOTH
            // COME FROM THE PROFILE. Its parameter space is open and extensible
            // by the card's own specification; some operations compute and return
            // a value, others cause the card to retain one. Same answer, same
            // reason.
            return .profileDecided

        case .native:
            // Code the HOST registered, named by the HOST's own profile. Not a
            // question this library is ignorant about — a question it is not the
            // owner of.
            return .hostDefined
        }
    }

    /// Whether a step of this kind is one this library KNOWS mutates the card.
    ///
    /// The trigger for the caller's pre-write barrier, and its meaning and its
    /// membership are both unchanged: `changeReferenceData` and nothing else. It
    /// is now DERIVED from `mutation` rather than stated separately, so the two
    /// cannot drift.
    public var writesToCard: Bool { mutation == .writes }

    /// Whether this library is unable to promise that a step of this kind leaves
    /// the card as it found it.
    ///
    /// True for a known write AND for a step whose effect the PROFILE decides.
    /// False for `native`, because that is the HOST's, by name, and the host owns
    /// the check — the one exclusion here, and the same one this classification
    /// has always carried.
    ///
    /// THIS IS THE PREDICATE THE LOAD-TIME REFUSALS AND THE BARRIER'S
    /// AVAILABILITY BOTH READ. `writesToCard` decides where the barrier FIRES;
    /// this decides whether a barrier is worth offering at all, and whether an
    /// operation this library runs unguarded may contain the step.
    public var mayMutateCard: Bool { mutation == .writes || mutation == .profileDecided }
}

/// One step of an operation.
public struct ProfileStep: Hashable, Sendable {
    public let kind: ProfileStepKind

    /// `select`, `readBinary` — the profile file to act on.
    public let file: String?
    /// `readBinary` — read the whole file in one extended-length command
    /// rather than in chunks.
    public let readWholeFile: Bool
    /// `readBinary` — the context key to store the bytes under.
    public let into: String?

    /// `mse`, `changeReferenceData`, `pso` — the command parameters.
    public let p1: UInt8?
    public let p2: UInt8?
    /// `mse` — the key reference to place in the control reference template.
    public let keyReference: ProfileValue?
    /// `pso`, `changeReferenceData`, `generalAuthenticate` — the command body.
    public let data: ProfileValue?
    /// `pso`, `readBinary` — the expected response length.
    public let le: ProfileValue?
    /// `verify` — the credential to verify against.
    public let credential: String?
    /// `native` — the registered operation to run.
    public let native: String?

    /// spec-cite ISO/IEC 7816-4 table 6 — generic interindustry status words, not any card's reinterpretation of one.
    /// Status words to accept as success in addition to `9000`.
    public let expectSw: [StatusWordPattern]
    /// Step-local status word meanings, consulted before the profile table.
    public let onSw: [(StatusWordPattern, StatusWordMapping)]

    public static func == (lhs: ProfileStep, rhs: ProfileStep) -> Bool {
        lhs.kind == rhs.kind && lhs.file == rhs.file && lhs.readWholeFile == rhs.readWholeFile
            && lhs.into == rhs.into && lhs.p1 == rhs.p1 && lhs.p2 == rhs.p2
            && lhs.keyReference == rhs.keyReference && lhs.data == rhs.data && lhs.le == rhs.le
            && lhs.credential == rhs.credential && lhs.native == rhs.native
            && lhs.expectSw == rhs.expectSw
            && lhs.onSw.map(\.0) == rhs.onSw.map(\.0)
            && lhs.onSw.map(\.1) == rhs.onSw.map(\.1)
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(kind)
        hasher.combine(file)
        hasher.combine(into)
        hasher.combine(native)
    }
}
