//
//  NFCCardConnection.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

#if canImport(CoreNFC) && !os(macOS)
import Foundation
import CoreNFC
import OSLog

/// A contactless connection, over CoreNFC.
///
/// Owns the system reader sheet: it presents it, waits for exactly one card,
/// hands a transport to the body, and invalidates afterwards with a success or
/// failure message.
///
/// Note what this class does NOT do, and the source implementation did: it does
/// not orchestrate the card protocol. The source's reader delegate ran PACE,
/// read certificates, decided about PIN activation and reached into the host
/// application's user session, all from inside `didDetect`. Here the delegate's
/// entire job is to produce a transport.
public final class NFCCardConnection: NSObject, CardConnection {

    /// Supplies the text shown on the system sheet for each state. Returning
    /// nil leaves the current message in place.
    public typealias StatusMessageProvider = (CardSessionStatus) -> String?

    private let messageProvider: StatusMessageProvider
    private var session: NFCTagReaderSession?
    private var tagContinuation: CheckedContinuation<NFCISO7816Tag, Error>?
    /// Set before an intentional invalidation so the resulting delegate
    /// callback is not reported as a user cancellation.
    private var isTearingDown = false

    public init(messageProvider: @escaping StatusMessageProvider) {
        self.messageProvider = messageProvider
        super.init()
    }

    public func withTransport<T>(_ body: (CardTransport) async throws -> T) async throws -> T {
        guard NFCTagReaderSession.readingAvailable else {
            throw TransportError.readingUnavailable
        }
        let tag = try await connect()
        let transport = NFCCardTransport(tag: tag)
        do {
            let result = try await body(transport)
            invalidate(success: true, error: nil)
            return result
        } catch {
            invalidate(success: false, error: error as? CardError)
            throw error
        }
    }

    public func report(_ status: CardSessionStatus) {
        guard let message = messageProvider(status) else { return }
        session?.alertMessage = message
    }

    // MARK: - Private

    private func connect() async throws -> NFCISO7816Tag {
        try await withCheckedThrowingContinuation { continuation in
            tagContinuation = continuation
            let session = NFCTagReaderSession(pollingOption: [.iso14443], delegate: self, queue: nil)
            self.session = session
            if let message = messageProvider(.waitingForCard) {
                session?.alertMessage = message
            }
            session?.begin()
        }
    }

    private func invalidate(success: Bool, error: CardError?) {
        isTearingDown = true
        if success {
            if let message = messageProvider(.success) {
                session?.alertMessage = message
            }
            session?.invalidate()
        } else {
            let message = messageProvider(.failed(error ?? .transport(.communicationFailed)))
            if let message {
                session?.invalidate(errorMessage: message)
            } else {
                session?.invalidate()
            }
        }
        session = nil
    }

    private func resumeTag(with result: Result<NFCISO7816Tag, Error>) {
        guard let continuation = tagContinuation else { return }
        tagContinuation = nil
        continuation.resume(with: result)
    }
}

extension NFCCardConnection: NFCTagReaderSessionDelegate {

    public func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        Logger.transport.debug("NFC reader session active")
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        self.session = nil
        guard !isTearingDown else {
            isTearingDown = false
            return
        }
        let transportError: TransportError
        if let readerError = error as? NFCReaderError,
           readerError.code == .readerSessionInvalidationErrorUserCanceled {
            transportError = .cancelled
        } else {
            Logger.transport.error("NFC session invalidated: \(error.localizedDescription)")
            transportError = .communicationFailed
        }
        resumeTag(with: .failure(CardError.transport(transportError)))
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard tags.count == 1 else {
            invalidate(success: false, error: .transport(.moreThanOneCardFound))
            resumeTag(with: .failure(CardError.transport(.moreThanOneCardFound)))
            return
        }
        guard let tag = tags.first, case let .iso7816(iso7816Tag) = tag else {
            invalidate(success: false, error: .transport(.unsupportedCard))
            resumeTag(with: .failure(CardError.transport(.unsupportedCard)))
            return
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                try await session.connect(to: tag)
                self.report(.connected)
                self.resumeTag(with: .success(iso7816Tag))
            } catch {
                Logger.transport.error("Failed to connect to tag: \(error.localizedDescription)")
                self.invalidate(success: false, error: .transport(.connectionLost))
                self.resumeTag(with: .failure(CardError.transport(.connectionLost)))
            }
        }
    }
}
#endif
