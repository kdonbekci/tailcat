// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

import CTailcat
import Dispatch
import Foundation
import os

/// Keeps synchronous C operations off actor executors and Dispatch's
/// constrained worker pool.
enum Blocking {
    /// How long past its deadline, or past its cancellation, a caller waits
    /// for a C call that hasn't returned before it gives up on the call.
    static let overrunGrace: Duration = .seconds(2)

    /// Fires the backstops. A serial queue, so it never waits on a worker
    /// pool that parked C calls could fill.
    fileprivate static let timers = DispatchQueue(label: "dev.tailcat.backstop", qos: .userInitiated)

    /// Runs body on a serial queue of its own, with a token that carries the
    /// deadline (queue time included) and Swift cancellation into C.
    ///
    /// Serial queues draw on Dispatch's overcommit threads, so idle reads and
    /// accepts parked in C can't use up a pool that later calls would wait on
    /// before they even start.
    ///
    /// The first outcome wins: a result, including a success that races a
    /// cancellation, which stays caller-owned. If C still hasn't returned
    /// `grace` after the deadline or the cancellation, the caller stops
    /// waiting: it gets ``TailcatError/abandoned``, or a CancellationError
    /// when it was cancelled, `abandon` runs, and the late result is dropped
    /// (a connection or listener in it closes itself). A call on a
    /// connection passes an `abandon` that closes it, since the abandoned
    /// call may still read or write bytes.
    static func run<T: Sendable>(timeout: Duration? = nil, grace: Duration = overrunGrace,
                                abandon: (@Sendable () -> Void)? = nil,
                                _ body: @escaping @Sendable (UInt64) throws -> T) async throws -> T {
        try Task.checkCancellation()
        let token = try CancellationToken(timeout: timeout)
        let outcome = Outcome<T>(abandon: abandon)
        if let timeout { outcome.backstop(after: timeout + grace, TailcatError.abandoned) }
        DispatchQueue(label: "dev.tailcat.blocking", qos: .userInitiated).async {
            outcome.finish(Result { try body(token.handle) })
        }
        return try await withTaskCancellationHandler {
            try await outcome.value()
        } onCancel: {
            token.cancel()
            outcome.backstop(after: grace, CancellationError())
        }
    }
}

/// The first of a C call's result and its backstops. Later ones are dropped.
/// A backstop that wins runs `abandon`.
final class Outcome<T: Sendable>: Sendable {
    private enum State: Sendable {
        case waiting(CheckedContinuation<T, any Error>?)
        case finished(Result<T, any Error>?) // nil once delivered
    }
    private let state = OSAllocatedUnfairLock<State>(initialState: .waiting(nil))
    private let backstops = OSAllocatedUnfairLock<[any DispatchSourceTimer]>(uncheckedState: [])
    private let abandon: (@Sendable () -> Void)?

    init(abandon: (@Sendable () -> Void)? = nil) {
        self.abandon = abandon
    }

    private var isFinished: Bool { state.withLock { if case .finished = $0 { true } else { false } } }

    /// Delivers `result` unless something finished first; true when it won.
    @discardableResult
    func finish(_ result: Result<T, any Error>) -> Bool {
        let continuation: CheckedContinuation<T, any Error>?? = state.withLock { state in
            guard case .waiting(let continuation) = state else { return nil }
            state = .finished(continuation == nil ? result : nil)
            return .some(continuation)
        }
        guard let continuation else { return false } // already finished
        continuation?.resume(with: result)
        for timer in backstops.withLock({ timers in defer { timers = [] }; return timers }) { timer.cancel() }
        return true
    }

    func value() async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            let ready: Result<T, any Error>? = state.withLock { state in
                switch state {
                case .waiting:
                    state = .waiting(continuation)
                    return nil
                case .finished(let result):
                    state = .finished(nil)
                    return result
                }
            }
            if let ready { continuation.resume(with: ready) }
        }
    }

    /// Finishes with error after delay, and runs `abandon`, unless something
    /// finishes first. Sets nothing once finished, or for a delay too long to
    /// schedule (no deadline, in effect).
    func backstop(after delay: Duration, _ error: any Error & Sendable) {
        let nanoseconds = delay.nanosecondsForC
        guard nanoseconds < Int64(Int32.max) * 1_000_000_000, !isFinished else { return }
        let timer = DispatchSource.makeTimerSource(queue: Blocking.timers)
        timer.schedule(deadline: .now() + .nanoseconds(Int(nanoseconds)))
        timer.setEventHandler { [weak self] in
            guard let self, self.finish(.failure(error)) else { return }
            self.abandon?()
        }
        // Started before anything can release it: releasing a Dispatch source
        // that was never started traps.
        timer.resume()
        backstops.withLock { $0.append(timer) }
        // A finish since the check took the timers before this one joined.
        if isFinished { timer.cancel() }
    }
}

/// Runs each close on a thread of its own, apart from Dispatch's worker
/// pools: idle C reads and accepts can fill those, and a close is what
/// interrupts them. A close that hangs holds up only its own thread.
private enum Teardown {
    static func submit(_ body: @escaping @Sendable () -> Void) {
        let thread = Thread(block: body)
        thread.name = "dev.tailcat.teardown"
        thread.start()
    }

    static func close(_ raw: UInt64) async {
        await withCheckedContinuation { continuation in
            submit {
                _ = tc_close(raw, nil)
                continuation.resume()
            }
        }
    }
}

private final class CancellationToken: Sendable {
    let handle: UInt64

    init(timeout: Duration?) throws {
        var handle: UInt64 = 0
        try CAPI.check { tc_token_new(timeout?.nanosecondsForC ?? -1, &handle, $0) }
        self.handle = handle
    }

    func cancel() { _ = tc_token_cancel(handle, nil) }
    // The operation and its cancellation handler retain us until both return.
    deinit { _ = tc_close(handle, nil) }
}

/// Owns one never-reused C handle. Explicit close and deinit both use the
/// teardown threads without blocking an actor or the cooperative pool.
final class Handle: Sendable {
    private struct State: Sendable {
        var raw: UInt64
        var closing: Task<Void, Never>?
    }
    private let state: OSAllocatedUnfairLock<State>

    init(_ handle: UInt64) { state = OSAllocatedUnfairLock(initialState: State(raw: handle)) }

    func value() throws -> UInt64 {
        try state.withLock {
            guard $0.raw != 0 else { throw TailcatError.closed }
            return $0.raw
        }
    }

    func close() async {
        await startClosing().value
    }

    /// Starts closing without waiting: later calls on the handle throw
    /// ``TailcatError/closed`` at once, and the close interrupts any call
    /// still running in C.
    func retire() {
        _ = startClosing()
    }

    private func startClosing() -> Task<Void, Never> {
        state.withLock { state in
            if let closing = state.closing { return closing }
            let raw = state.raw
            state.raw = 0
            let closing = Task.detached {
                await Teardown.close(raw)
            }
            state.closing = closing
            return closing
        }
    }

    deinit {
        let raw = state.withLock { $0.raw }
        if raw != 0 { Teardown.submit { _ = tc_close(raw, nil) } }
    }
}

extension Duration {
    /// ABI timeouts are nanoseconds. Round positive fractions up and saturate.
    /// Zero/negative durations expire immediately; nil means no deadline.
    var nanosecondsForC: Int64 {
        guard self > .zero else { return 0 }
        let (seconds, attoseconds) = components
        let (whole, overflow) = seconds.multipliedReportingOverflow(by: 1_000_000_000)
        guard !overflow else { return .max }
        let fraction = attoseconds / 1_000_000_000 + (attoseconds % 1_000_000_000 > 0 ? 1 : 0)
        let (result, sumOverflow) = whole.addingReportingOverflow(fraction)
        return sumOverflow ? .max : result
    }
}
