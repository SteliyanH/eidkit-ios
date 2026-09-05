//
//  CardReaderSession.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A card the reader has detected but has not connected to yet.
///
/// The transport is asked for BEFORE connecting, and that ordering is the
/// point: a card that does not speak ISO 7816-4 is rejected without a connect
/// attempt, exactly as the CoreNFC implementation always did.
public protocol DetectedCard: AnyObject {
    /// A transport over this card, or `nil` when the card does not speak
    /// ISO 7816-4.
    ///
    /// The returned transport is not usable until the session reports a
    /// successful connect. It only holds the card; it exchanges nothing.
    func makeTransport() -> CardTransport?
}

/// Why a reader session ended.
///
/// Two cases, because the caller only ever needed to tell two things apart: the
/// user closed the sheet, or something else went wrong. The platform's own
/// error taxonomy is translated into this at the edge, which is what keeps
/// `NFCReaderError` — a type no test can construct meaningfully and no other
/// platform has — out of the logic that decides what to do about it.
public enum ReaderSessionInvalidation: Hashable, Sendable {
    /// The user dismissed the reader sheet.
    case userCancelled
    /// Anything else. `reason` is for the log and is never compared against.
    case failed(reason: String)
}

/// The reader session: the system sheet, its lifetime, and the connect.
///
/// THIS PROTOCOL EXISTS SO THAT THE SEVEN DELEGATE PATHS CAN BE EXECUTED.
/// `NFCTagReaderSession` cannot be constructed on a simulator and does nothing
/// on one if it could, so before this seam existed not one of the paths through
/// `NFCCardConnection`'s delegate had ever run — the exactly-once guarantee was
/// proven on a one-shot continuation box in isolation while the WIRING into it was
/// verified only by reading. Four real bugs were found in that wiring the moment
/// the invariant was written down, which is the argument for executing it
/// instead.
///
/// ## The shape `eidkit-android` mirrors
///
/// Android has the identical problem: `IsoDep` needs a physical tag, so its
/// callbacks are equally unreachable from a JVM test. The four types here —
/// `CardReaderSession`, `CardReaderSessionDelegate`, `CardReaderSessionFactory`
/// and `DetectedCard` — are named and shaped to be translated directly, with
/// `NfcAdapter.ReaderCallback` behind the factory where `NFCTagReaderSession`
/// sits on iOS. See `docs/API-NAMES.md`.
public protocol CardReaderSession: AnyObject {
    /// Who receives this session's events.
    ///
    /// SET AFTER THE SESSION EXISTS, AND THAT ORDERING IS LOAD-BEARING. The
    /// owner has to record which session it is waiting on before any callback
    /// can arrive, because every callback is matched against that record — a
    /// callback from a session the owner has not adopted yet looks exactly like
    /// one from a session it has already torn down, and is dropped. If the
    /// delegate were supplied at construction, a reader that called back
    /// synchronously would resume nothing and the awaiting task would hang
    /// forever.
    ///
    /// Weak, and required to be weak: the owner holds the session.
    var delegate: CardReaderSessionDelegate? { get set }
    /// The text on the system sheet. Setting it is a no-op where the platform
    /// has nowhere to show one.
    var alertMessage: String { get set }
    /// Starts polling.
    func begin()
    /// Ends the session with no message.
    func invalidate()
    /// Ends the session showing a failure message.
    func invalidate(errorMessage: String)
    /// Connects to a detected card and reports the outcome.
    ///
    /// The completion handler is called on whatever thread the platform uses
    /// for its callbacks, and is called exactly once.
    func connect(to card: DetectedCard, completionHandler: @escaping (Error?) -> Void)
}

/// What a reader session tells its owner.
///
/// Every method may arrive on a thread the owner did not choose, and more than
/// one of them may arrive for a single connect — presenting two cards to the
/// reader invalidates the session AND reports the failure, so `didDetect` and
/// `didInvalidateWith` both run. That is why the owner resolves every one of
/// them against a single `ConnectLifecycle` value rather than trusting the
/// order they arrive in.
public protocol CardReaderSessionDelegate: AnyObject {
    func readerSessionDidBecomeActive(_ session: CardReaderSession)
    func readerSession(_ session: CardReaderSession, didInvalidateWith reason: ReaderSessionInvalidation)
    func readerSession(_ session: CardReaderSession, didDetect cards: [DetectedCard])
}

/// Makes reader sessions, and says whether the device can read at all.
///
/// The seam is here rather than at the session, because "the session could not
/// be created" is itself one of the paths that has to resume the awaiting task.
/// A factory that returns `nil` is how a test reaches it.
public protocol CardReaderSessionFactory: Sendable {
    /// Whether contactless reading is available on this device and in this
    /// build.
    var isReadingAvailable: Bool { get }
    /// A new session with no delegate attached, or `nil` when the platform
    /// refused to create one — in which case NO delegate method will ever
    /// arrive.
    ///
    /// The session must not deliver anything until its `delegate` has been set
    /// AND `begin()` has been called. See `CardReaderSession.delegate`.
    func makeSession() -> CardReaderSession?
}
