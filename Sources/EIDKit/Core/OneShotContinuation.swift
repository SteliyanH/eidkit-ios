//
//  OneShotContinuation.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A continuation that is resumed EXACTLY ONCE no matter how many callers try.
///
/// A `CheckedContinuation` resumed twice traps; a `CheckedContinuation` never
/// resumed hangs the awaiting task forever. `NFCCardConnection` has six paths
/// that can complete a pending connect — the tag arrives, the tag fails to
/// connect, two cards are in the field, the card does not speak ISO 7816, the
/// reader session invalidates, and the reader session could not be created at
/// all — and several of them fire together routinely. Presenting two cards
/// invalidates the session AND reports the failure, so `didDetect` and
/// `didInvalidateWithError` both run, on CoreNFC's own queue, for one connect.
///
/// So the resume decision is made in ONE place, under a lock, and this is that
/// place. The whole safety argument is `claim()`: it hands the continuation to
/// the first caller and `nil` to every caller after, and resuming is only ever
/// done with what it returns. The number of resumes therefore equals the number
/// of non-nil returns, which is at most one. `OneShotContinuationTests` proves
/// that under concurrent claimants.
///
/// A lock and not an actor, deliberately. Claiming has to be atomic with
/// respect to the delegate callback that races it, and an actor would make the
/// claim an `await` — the callback would return having *scheduled* a claim
/// rather than having made one, and two callbacks could each believe they were
/// first until their hops landed. The lock also lets the CoreNFC delegate
/// methods stay synchronous, which is what CoreNFC expects of them.
///
/// `@unchecked Sendable` is the narrow, legitimate kind: this type has exactly
/// two stored properties, both guarded by `lock` on every access, and no `Value`
/// is ever stored — the payload passes straight through `resume`. The audit is
/// the whole file.
final class OneShotContinuation<Value>: @unchecked Sendable {

    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Error>?
    /// Set by the first `claim()`. Keeps a claim that somehow arrives before
    /// `install(_:)` from being silently lost: the late install is refused and
    /// its caller resumes it itself, rather than parking a continuation nothing
    /// will ever come back for.
    private var isClaimed = false

    /// Adopts `continuation` as the one this object will resume.
    ///
    /// - Returns: `true` when adopted. `false` when a continuation is already
    ///   installed or the object has already been claimed — in which case the
    ///   CALLER still owns its continuation and must resume it itself.
    func install(_ continuation: CheckedContinuation<Value, Error>) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard self.continuation == nil, !isClaimed else { return false }
        self.continuation = continuation
        return true
    }

    /// True between a successful `install(_:)` and the first `claim()`.
    ///
    /// Lets the owner tell "a connect is in flight" from "the last connect
    /// finished and a new one may start" without keeping a second flag that
    /// could disagree with this one.
    var isPending: Bool {
        lock.lock()
        defer { lock.unlock() }
        return continuation != nil
    }

    /// Claims the right to resume.
    ///
    /// - Returns: the installed continuation to the first caller, `nil` to every
    ///   caller after it and to any caller that arrives before `install(_:)`.
    func claim() -> CheckedContinuation<Value, Error>? {
        lock.lock()
        defer { lock.unlock() }
        isClaimed = true
        let claimed = continuation
        continuation = nil
        return claimed
    }
}
