//
//  NFCReaderSessionAdapter.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

#if canImport(CoreNFC) && !os(macOS)
import Foundation
import CoreNFC

/// Translates CoreNFC into the `CardReaderSession` vocabulary.
///
/// EVERYTHING THAT CANNOT BE EXECUTED BY A TEST LIVES HERE, and nothing else
/// does. That is the whole design: this file is the residue. It contains no
/// decision about what to do when a card arrives, when two arrive, or when the
/// session fails — every one of those is in `NFCCardConnection`, on the other
/// side of the protocol, where a test can drive it.
///
/// What remains unexecuted, in full:
///
///   * `NFCTagReaderSession(pollingOption:delegate:queue:)`, in `start()`,
///     and `begin()`.
///   * the two `invalidate` calls and the `alertMessage` setter.
///   * `session.connect(to:completionHandler:)`.
///   * the three delegate methods below, each of which forwards and does
///     nothing else.
///   * the `NFCReaderError` to `ReaderSessionInvalidation` mapping, which is one
///     `if`.
///
/// That last one is the only judgement in this file, and it is stated in one
/// place rather than repeated at each caller.
final class NFCReaderSessionAdapter: NSObject, CardReaderSession {

    /// A CoreNFC tag, behind the `DetectedCard` protocol.
    final class Card: DetectedCard {
        let tag: NFCTag

        init(tag: NFCTag) {
            self.tag = tag
        }

        /// nil when the card does not speak ISO 7816-4, which is what makes
        /// "unsupported card" a decision `NFCCardConnection` takes rather than
        /// one buried in a CoreNFC pattern match.
        func makeTransport() -> CardTransport? {
            guard case let .iso7816(iso7816Tag) = tag else { return nil }
            return NFCCardTransport(tag: iso7816Tag)
        }
    }

    /// Optional only because of the initialisation order below. It is non-nil
    /// for the whole life of any adapter the factory hands out, because the
    /// factory discards one whose `start()` failed.
    private var session: NFCTagReaderSession?
    /// Weak: the connection owns this adapter, and CoreNFC owns nothing here.
    ///
    /// CoreNFC insists on being given a delegate when the session is
    /// constructed, so the adapter makes ITSELF that delegate and forwards to
    /// this one — which is what lets the connection attach after it has adopted
    /// the session, rather than before.
    weak var delegate: CardReaderSessionDelegate?

    /// Creates the CoreNFC session.
    ///
    /// Separate from `init` and not foldable into it:
    /// `NFCTagReaderSession(pollingOption:delegate:queue:)` takes `self` as its
    /// delegate, and `self` is not available to pass until `super.init` has
    /// returned — by which point Swift requires every stored property to hold a
    /// value already. A failable initialiser cannot express that order.
    ///
    /// - Returns: false when CoreNFC refused, in which case NO delegate method
    ///   will ever arrive and the caller must discard this adapter.
    func start() -> Bool {
        guard let created = NFCTagReaderSession(pollingOption: [.iso14443],
                                                delegate: self,
                                                queue: nil) else {
            return false
        }
        session = created
        return true
    }

    var alertMessage: String {
        get { session?.alertMessage ?? "" }
        set { session?.alertMessage = newValue }
    }

    func begin() {
        session?.begin()
    }

    func invalidate() {
        session?.invalidate()
    }

    func invalidate(errorMessage: String) {
        session?.invalidate(errorMessage: errorMessage)
    }

    func connect(to card: DetectedCard, completionHandler: @escaping (Error?) -> Void) {
        guard let session else {
            // Unreachable: an adapter whose `start()` failed is never handed
            // out. Reported rather than asserted because the cost of being
            // wrong is a task that never resumes.
            completionHandler(TransportError.notConnected)
            return
        }
        guard let card = card as? Card else {
            // Unreachable for the same reason: this adapter only ever hands out
            // its own `Card`.
            completionHandler(TransportError.unsupportedCard)
            return
        }
        // The completion-handler form of `connect`, not the `async` one, and
        // deliberately. Wrapping the async form in a `Task` would send the
        // session and the tag into a closure running on a different executor —
        // two unprovable transfers instead of the one in `makeTransport`. The
        // callback form stays on the queue CoreNFC already called us on, which
        // is also where the delegate contract says this work belongs.
        session.connect(to: card.tag, completionHandler: completionHandler)
    }
}

extension NFCReaderSessionAdapter: NFCTagReaderSessionDelegate {

    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        delegate?.readerSessionDidBecomeActive(self)
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        let reason: ReaderSessionInvalidation
        if let readerError = error as? NFCReaderError,
           readerError.code == .readerSessionInvalidationErrorUserCanceled {
            reason = .userCancelled
        } else {
            reason = .failed(reason: error.localizedDescription)
        }
        delegate?.readerSession(self, didInvalidateWith: reason)
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        delegate?.readerSession(self, didDetect: tags.map(Card.init(tag:)))
    }
}

/// Makes CoreNFC reader sessions. The production factory.
///
/// Public because the Android counterpart cannot avoid being: `NfcAdapter`
/// needs an `Activity`, so its factory takes construction parameters and a host
/// must be able to name it. Naming this one too keeps the two libraries
/// readable as translations, even though on iOS the convenience initialiser
/// `NFCCardConnection(messageProvider:)` is the path almost every host wants.
public struct NFCReaderSessionFactory: CardReaderSessionFactory {

    public init() {}

    public var isReadingAvailable: Bool { NFCTagReaderSession.readingAvailable }

    public func makeSession() -> CardReaderSession? {
        let adapter = NFCReaderSessionAdapter()
        guard adapter.start() else { return nil }
        return adapter
    }
}
#endif
