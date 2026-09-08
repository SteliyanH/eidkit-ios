//
//  ValueProvenance.swift
//  EIDKit
//
//  WHERE A RUNTIME VALUE CAME FROM, RECORDED BY WHAT PRODUCED IT.
//
//  ## WHY THIS EXISTS, AND WHY IT IS NOT A SIXTH RULE ABOUT STEP LISTS
//
//  Five reviews found the same defect one layer deeper, and every fix was a
//  better SCAN of the step list:
//
//    1. the scan saw only `establishSession`      — the interpreter runs anything
//    2. only `changeReferenceData` counted as a write — `mse` is the profile's
//    3. four conditions about the INSTRUMENTS     — the output was unbound
//    4. `pso` steps at any position               — the ordering was free
//    5. the DECLARED `step.into`                  — the EFFECTIVE key differs
//
//  Each fix was correct. Each was a PREDICTION about what the interpreter would
//  do, made by reading the profile, and the interpreter has runtime semantics a
//  scan cannot fully see:
//
//    * `step.into ?? ContextKey.hashedChallenge` — the key a step writes is not
//      always the key a step DECLARES, and a scan comparing declared keys reads
//      `nil` where the run reads `hashedChallenge`;
//    * `StepInterpreter.resolveProfileReference` — a dotted name resolves against
//      PROFILE METADATA in preference to the context, so two references that a
//      scan sees as the same string are two different values at run time;
//    * `pso` P1/P2 come from the profile, so PERFORM SECURITY OPERATION does not
//      mean "compute a signature" and this library must not pretend it does.
//
//  So the property is established WHERE IT IS A FACT: at the moment
//  `EIDReader.signChallenge` is about to return, out of what actually ran.
//
//  ## IT IS THE MECHANISM THE TRANSCRIPT ALREADY USES, NOT A SECOND ONE
//
//  `RecordingWrapper` used to decide what a command CONTAINED from what a
//  command WAS — an instruction denylist — and it now redacts by PROVENANCE: the
//  layer that KNOWS a value is a credential says so, before any step runs, and
//  the recorder blanks anything carrying it. This is the same idea applied to
//  the other direction of travel. The layer that KNOWS where a value came from —
//  the interpreter branch that read the file, sent the command or resolved the
//  reference — says so, and the boundary that makes a promise about the value
//  reads it back.
//
//  ## THE TAG CANNOT BE FORGED FROM A PROFILE, AND HERE IS WHY, IN FOUR PARTS
//
//  1. **IT IS NOT IN THE VALUE.** A profile can cause a context entry to hold
//     particular octets; `RuntimeValue` carries no provenance, so no octets a
//     profile can arrange for carry a tag. The tag lives in a PARALLEL map on
//     `OperationContext`, keyed by the same name, written only by this module.
//  2. **THERE IS NO PROFILE FIELD THAT NAMES ONE.** The vocabulary below is
//     closed, and no `ProfileStep` field, no schema property and no JSON value
//     spells any case of it. A profile chooses WHICH branch of the interpreter
//     runs; it never chooses what that branch records.
//  3. **EVERY BRANCH RECORDS WHAT IT ACTUALLY DID.** `readBinary` records that
//     it read a card file; `pso` records the command kind AND the provenance of
//     the octets it actually sent; `hashChallenge` records the provenance of the
//     value it actually hashed and the digest it actually used. A dotted
//     reference that resolves against profile metadata is recorded as profile
//     metadata even when a context entry of the same spelling exists, because
//     the recording is made by the resolver from the branch it took.
//  4. **HOST CODE CANNOT NAME A STAMP.** `OperationContext`'s public subscript
//     is the only write available outside this module, and it stamps
//     `hostOperation` while a `native` step is running and `callerSupplied`
//     otherwise. A host may produce any value it likes; there is no spelling
//     available to it that says the value came off a card.
//
//  ## PART 4 IS NOT WORTH THE SAME ON BOTH PLATFORMS, AND SAYING SO IS THE POINT
//
//  HERE IT IS AN ISOLATION FACT. `internal` on `record(_:_:from:)`,
//  `snapshot()` and `currentStepAttribution` is enforced by the compiler at the
//  module boundary, so the forging sequence — set an attribution, then record —
//  is INEXPRESSIBLE outside `EIDKit`. There is no mangled-name back door,
//  because Swift has no mangled-name back door.
//
//  ON THE TWIN IT IS NOT. Kotlin compiles an `internal` member to a PUBLIC JVM
//  method with a mangled name, so `record$eidkit_android_eidkit_core` was
//  callable from Java source in the same process with no reflection at all. The
//  twin now carries `@JvmSynthetic` on those members, which restores the
//  Java-SOURCE half of the property and nothing else — reflection and
//  hand-written bytecode still reach them, as they do for anything on that
//  platform. `ValueProvenance.kt`'s header states the residual in full and this
//  file does not restate it.
//
//  WHY THIS PARAGRAPH IS IN THE iOS FILE AT ALL: because the two headers are
//  read as one argument, and a reader who checks part 4 here and assumes it
//  transfers would be assuming exactly the thing that was not true. The
//  MECHANISM is mirrored; this one property of it is not, and the difference is
//  the platform's rather than the design's.
//
//  What the mechanism defends against on BOTH platforms is a hostile or careless
//  PROFILE — untrusted data the host ships — and parts 1 to 3 hold there with no
//  help from visibility. Part 4 keeps honest host code from accidentally
//  claiming a card origin. Neither platform defends against host code that has
//  decided to lie, and in-process forgery deceives only the host's own
//  downstream callers, who rely on the card's signature rather than on this tag.
//
//  ## WHAT IT DOES NOT ESTABLISH, SAID BEFORE ANYBODY ASKS
//
//  IT IS NOT A CLAIM THAT A SIGNATURE IS CRYPTOGRAPHICALLY VALID. This library
//  does not hold the public half of the card's signing key and does not verify.
//  What it establishes is the chain of custody of the octets: they are the
//  card's answer to a PERFORM SECURITY OPERATION that this library sent, whose
//  data field was this library's own digest, taken with the algorithm the caller
//  chose, of the challenge the caller supplied.
//
//  IT IS NOT A READING OF P1/P2. Their meaning is the card's specification and
//  this library refuses to hold card knowledge. See
//  `signatureThisLibraryCanVouchFor(digest:)` for the one thing that CAN be said
//  about a step list with two of them, and for why it is said.
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// Where a value in an `OperationContext` came from.
///
/// Assigned by the code that PRODUCED the value, never by anything a profile or
/// a host can write. See this file's header for why that is what makes it worth
/// reading back.
///
/// `indirect` because a digest is *of* something and a card answer is *to*
/// something, and the whole point is that those relationships survive to the
/// boundary rather than being flattened into a boolean somebody has to trust.
public indirect enum ValueProvenance: Hashable, Sendable {

    /// Placed in the context by the CALLER, under this name, before any step
    /// ran. `EIDReader`'s conveniences seed the challenge, the PIN, the PUK, the
    /// replacement PIN and the card access number this way, and a host driving
    /// `run(operationNamed:context:)` seeds whatever it likes.
    case callerSupplied(String)

    /// Read out of a file the profile named, by a `readBinary` step.
    case cardFileContents

    /// Read out of the PROFILE ITSELF — `keys.<name>.<member>` or
    /// `credentials.<name>.<member>`.
    ///
    /// THIS CASE IS THE ONE THAT CLOSES A DOTTED-NAME ALIAS. `resolveBytes`
    /// consults profile metadata BEFORE the operation context, so a step naming
    /// `keys.signing.ref` receives a key reference byte even when a context entry
    /// of exactly that spelling exists and holds something else. A rule that
    /// compares the two SPELLINGS sees a match; the resolver knows which branch
    /// it took, so it is the resolver that records.
    case profileMetadata(String)

    /// This library's own digest, taken with the algorithm the caller chose, of
    /// the value beneath. Produced by the `hashChallenge` native operation and
    /// by nothing else.
    ///
    /// THE SOURCE IS CARRIED RATHER THAN ASSUMED. A `hashChallenge` step names
    /// what it hashes in its `credential` field, so a second one that hashes the
    /// PIN produces a digest of the PIN — and says so here, whatever key it
    /// wrote it under and whether or not it declared that key.
    case librarysDigest(of: ValueProvenance, using: SigningDigest)

    /// What the card returned when this library sent it the value beneath, by a
    /// step of the kind named.
    ///
    /// The kind is carried because `pso` and `generalAuthenticate` both write
    /// `into`, and a caller told it is receiving a signature must not receive an
    /// authentication answer instead.
    case cardResponse(to: ValueProvenance, sentBy: ProfileStepKind)

    /// Produced by host code registered under this name, during a `native` step.
    ///
    /// `CardMutation.hostDefined` says this library does not claim to know what
    /// host code DOES. This case is the other half of the same boundary: it does
    /// not claim to know, and it also does not let the result be mistaken for
    /// something the card produced. A host operation that computes a signature is
    /// welcome to — under an operation of the host's own naming, run through
    /// `EIDReader.run(operationNamed:context:beforeWriting:)`, where this library
    /// makes no promise about what comes back.
    case hostOperation(String)

    /// Written by something that did not say where it came from.
    ///
    /// It exists so that "nothing said" is a VALUE rather than an absence that
    /// reads as agreement. Nothing in this module produces it; a context built by
    /// a host and handed straight to a boundary check would carry it.
    case unattributed

    /// A short description for an error message, carrying no octets.
    ///
    /// It names SHAPES — "a card file", "the card's answer" — and never a value,
    /// a file identifier or a command parameter, because this string reaches a
    /// host's logs.
    public var summary: String {
        switch self {
        case .callerSupplied(let name):
            return "supplied by the caller as '\(name)'"
        case .cardFileContents:
            return "read out of a card file"
        case .profileMetadata(let name):
            return "read out of the profile as '\(name)'"
        case .librarysDigest(let source, let digest):
            return "this library's \(digest.rawValue) digest of (\(source.summary))"
        case .cardResponse(let sent, let kind):
            return "the card's answer to a '\(kind.rawValue)' carrying (\(sent.summary))"
        case .hostOperation(let name):
            return "produced by the host's native operation '\(name)'"
        case .unattributed:
            return "of unrecorded origin"
        }
    }
}

// MARK: - The boundary checks

extension OperationContext {

    /// THE SIGNATURE `EIDReader.signChallenge` IS ABOUT TO HAND BACK, OR AN
    /// ERROR.
    ///
    /// ## THE PROPERTY, IN ONE SENTENCE
    ///
    /// The octets under `ContextKey.signedChallenge` are the card's answer to a
    /// PERFORM SECURITY OPERATION whose data field was this library's own
    /// digest, taken with `digest`, of the challenge the caller supplied — and
    /// exactly ONE such answer was kept during the whole operation.
    ///
    /// ## WHY THE LAST CLAUSE IS THERE, AND IT IS THE THIRD FINDING
    ///
    /// `pso` DOES NOT MEAN "COMPUTE A SIGNATURE". Its P1 and P2 come from the
    /// profile, the security environment it runs under was set by an `mse` whose
    /// parameters also come from the profile, and this library holds no card
    /// specification with which to read either. So a step list may contain two
    /// PERFORM SECURITY OPERATIONs, both sent this library's digest, both
    /// satisfying every load-time condition, of which the one whose answer is
    /// handed back is not the one that signed.
    ///
    /// **What this library cannot do is decide which of two answers is the
    /// signature. What it can do is refuse to guess.** If two card answers to the
    /// digest were kept, the operation is ambiguous about which one the caller is
    /// receiving, and an ambiguous answer is not a guarantee. One is required.
    ///
    /// A `pso` whose answer is DISCARDED — no `into` — is not counted, and that
    /// is deliberate rather than an oversight: a ceremony that sends the digest
    /// to the card twice and keeps one answer is unambiguous, and an answer
    /// nothing kept cannot be the value returned.
    ///
    /// ## WHAT IS STILL NOT ESTABLISHED
    ///
    /// With exactly one such answer, this library still cannot say that the
    /// card's P1 and P2 named a signing operation rather than some other one.
    /// That is card knowledge, it is the profile author's, and the honest floor
    /// is the chain of custody rather than a pretence of semantics. A card whose
    /// signing ceremony this shape cannot express writes an operation of its own
    /// name and runs it through `EIDReader.run`, where no promise is made.
    ///
    /// - Parameter digest: the algorithm the caller asked for. It is compared,
    ///   so a step list that hashed with something else is refused even though it
    ///   hashed the right thing.
    func signatureThisLibraryCanVouchFor(digest: SigningDigest) throws(ProfileError) -> [UInt8] {
        let key = ContextKey.signedChallenge
        guard let signature = self[key]?.bytesValue else {
            throw ProfileError.unresolvedVariable(key)
        }
        let required = ValueProvenance.cardResponse(
            to: .librarysDigest(of: .callerSupplied(ContextKey.challenge), using: digest),
            sentBy: .pso
        )
        let found = provenance(of: key)
        guard found == required else {
            throw ProfileError.unprovenReturnValue(
                key: key,
                required: "the card's answer to a '\(ProfileStepKind.pso.rawValue)' carrying this "
                        + "library's \(digest.rawValue) digest of the caller's challenge",
                found: found.summary
            )
        }
        let kept = keptCardAnswers.filter { $0 == required }.count
        guard kept == 1 else {
            throw ProfileError.unprovenReturnValue(
                key: key,
                required: "exactly one kept card answer to that digest, so that which answer is the "
                        + "signature is not a guess",
                found: "\(kept) of them"
            )
        }
        return signature
    }

    /// A VALUE THIS LIBRARY SAYS IT READ OFF THE CARD, OR AN ERROR.
    ///
    /// ## THE SAME MECHANISM, AT LOWER STAKES, AND IT COMES FOR FREE
    ///
    /// `readCertificateChain` has the unbound-output shape `signChallenge` had:
    /// its documentation says it "reads the citizen certificate and its chain",
    /// and what it actually returns is whatever the profile left under
    /// `ContextKey.certificate` and `ContextKey.certificateChain`. Those keys can
    /// be written by a `pso`, by a `generalAuthenticate` or by host code, so a
    /// host could be handed a card's answer to some command, or bytes a native
    /// operation invented, and told it was the certificate on the card.
    ///
    /// The stakes are lower — a host parses a certificate and will find a
    /// non-certificate unusable, where a signature is opaque and gets forwarded —
    /// but the shape is identical and the mechanism already exists, so the same
    /// rule is applied rather than an exception written.
    ///
    /// **A MISSING VALUE IS NOT A FAILURE HERE.** `signChallenge` returns the
    /// certificate and the chain ALONGSIDE the signature and a profile need not
    /// read either, so absence returns nil and only a value with the wrong
    /// origin throws. The caller decides whether absence matters;
    /// `readCertificateChain` decides that it does and says so itself.
    ///
    /// ## WHAT THE STAMP CLAIMS, AND WHAT IT LEAVES TO THE HOST
    ///
    /// **`cardFileContents` says the octets CAME OFF A CARD FILE. It does not
    /// say they came off a PARTICULAR one.** The profile chooses which `files`
    /// entry each read selects, so a profile that reads a different file into
    /// `ContextKey.certificate` produces a value whose stamp is TRUTHFUL, and
    /// this returns it normally. The check cannot see that substitution: the
    /// thing substituted is the profile's own choice, and the profile is this
    /// library's INPUT rather than the adversary the check was built against.
    ///
    /// What it does still promise is not nothing. The octets were NOT INVENTED:
    /// anything the host handed in, anything a step computed and anything a
    /// native operation produced carries a different stamp and is refused right
    /// here. So the value came off the card that was in front of the reader,
    /// and the only question left open is WHICH FILE on it.
    ///
    /// **BINDING A CERTIFICATE TO AN EXPECTED IDENTITY — validating the chain to
    /// a trusted issuer, matching the subject to the signed-in user, checking
    /// revocation — IS THE HOST'S SERVER'S DUTY. This library does not do it and
    /// does not claim to.** Only that server knows who was expected.
    ///
    /// It stops here rather than naming the file, and that is a decision and not
    /// an oversight. A stamp could carry the profile's NAME for the file it
    /// read, but that name is chosen by the same profile that chose the read, so
    /// it would catch a careless profile and never a hostile one. Carrying the
    /// file's REAL identifier would mean this library holding card identifiers,
    /// which it refuses on principle and which the constants gate forbids by
    /// shape. Stated for profile authors in `docs/CARD-PROFILE.md`, "What a
    /// card-file stamp claims, and what your server still owes".
    func cardFileValueThisLibraryCanVouchFor(forKey key: String) throws(ProfileError) -> RuntimeValue? {
        guard let value = self[key] else { return nil }
        let found = provenance(of: key)
        guard found == .cardFileContents else {
            throw ProfileError.unprovenReturnValue(
                key: key,
                required: "octets read out of a card file",
                found: found.summary
            )
        }
        return value
    }
}
