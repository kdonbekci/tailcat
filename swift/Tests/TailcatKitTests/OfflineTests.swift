// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

import CTailcat
import Foundation
import Testing
@testable import TailcatKit

struct OfflineTests {
    @Test func ABIAndErrors() throws {
        #expect(tc_abi_version() == 1)
        let json = try CAPI.string { tc_build_info($0, $1) }
        #expect(try JSONSerialization.jsonObject(with: Data(json.utf8)) is [String: Any])
        // Status codes, not message content, decide the Swift error.
        #expect(CAPI.error(Int32(TC_TIMEOUT), "anything") as? TailcatError == .timeout)
        #expect(CAPI.error(Int32(TC_CLOSED), "timeout") as? TailcatError == .closed)
        #expect(CAPI.error(Int32(TC_FAILURE), "timeout") as? TailcatError == .internalError("timeout"))
        #expect(CAPI.error(Int32(TC_CANCELLED), nil) is CancellationError)
    }

    @Test func timeouts() {
        #expect(Duration.zero.nanosecondsForC == 0)
        #expect(Duration.seconds(-1).nanosecondsForC == 0)
        #expect(Duration.nanoseconds(1).nanosecondsForC == 1)
        #expect(Duration(secondsComponent: 0, attosecondsComponent: 1).nanosecondsForC == 1)
        #expect(Duration.milliseconds(1500).nanosecondsForC == 1_500_000_000)
        #expect(Duration.seconds(Int64.max).nanosecondsForC == Int64.max)
        #expect((Duration.seconds(9_223_372_036) + .nanoseconds(854_775_808)).nanosecondsForC == Int64.max)
    }

    @Test func preCancelledOperationDoesNotRun() async throws {
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await Blocking.run { _ in
                Issue.record("cancelled task entered C operation")
                return 1
            }
        }
        do { _ = try await task.value; Issue.record("cancelled operation succeeded") }
        catch { #expect(error is CancellationError) }
    }

    /// Calls parked in C must not hold the threads later calls start on:
    /// Dispatch's constrained pool stops at 64 threads on a Mac.
    @Test func parkedCallsLeaveRoomForMore() async throws {
        let release = DispatchSemaphore(value: 0)
        let parked = 100
        let calls = (0..<parked).map { _ in
            Task { try await Blocking.run { _ in release.wait() } }
        }
        defer {
            for _ in 0..<parked { release.signal() }
        }
        let started = ContinuousClock.now
        #expect(try await Blocking.run(timeout: .seconds(5)) { _ in 42 } == 42)
        #expect(ContinuousClock.now - started < .seconds(2))
        for _ in 0..<parked { release.signal() }
        for call in calls { try await call.value }
    }

    /// A local C resource with the same handle lifetime as a connection.
    private func makeHandle() throws -> Handle {
        var raw: UInt64 = 0
        try CAPI.check { tc_token_new(-1, &raw, $0) }
        return Handle(raw)
    }

    /// A call that outlives its deadline by the grace retires its handle
    /// before the error reaches the caller. Its late result is dropped.
    @Test func anOverrunIsAbandonedAndItsLateResultDropped() async throws {
        final class Probe: Sendable {
            let dropped: @Sendable () -> Void
            init(dropped: @escaping @Sendable () -> Void) { self.dropped = dropped }
            deinit { dropped() }
        }
        let returned = DispatchSemaphore(value: 0)
        let dropped = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let started = ContinuousClock.now
        let handle = try makeHandle()
        do {
            _ = try await Blocking.run(timeout: .milliseconds(50), grace: .milliseconds(100),
                                       abandon: { handle.retire() }) { _ in
                release.wait() // ignores the token, as an overrunning call would
                defer { returned.signal() }
                return Probe { dropped.signal() }
            }
            Issue.record("an overrunning call returned its result")
        } catch {
            #expect(throws: TailcatError.closed) { try handle.value() }
            #expect(error as? TailcatError == .abandoned)
        }
        #expect(ContinuousClock.now - started < .seconds(2))
        release.signal()
        #expect(signalled(returned))
        #expect(signalled(dropped))
    }

    /// A cancelled call that C doesn't end is given up on after the grace.
    @Test func aCancelledOverrunIsAbandoned() async throws {
        let (entered, signal) = AsyncStream<Void>.makeStream()
        let release = DispatchSemaphore(value: 0)
        let handle = try makeHandle()
        let call = Task {
            defer { #expect(throws: TailcatError.closed) { try handle.value() } }
            try await Blocking.run(grace: .milliseconds(100), abandon: { handle.retire() }) { _ in
                signal.finish()
                release.wait()
            }
        }
        for await _ in entered {}
        let started = ContinuousClock.now
        call.cancel()
        do { try await call.value; Issue.record("a cancelled overrun returned") }
        catch { #expect(error is CancellationError) }
        #expect(ContinuousClock.now - started < .seconds(2))
        release.signal()
    }

    /// A backstop set after the call finished sets nothing. It used to make a
    /// Dispatch timer and release it unstarted, which traps.
    @Test func aBackstopAfterTheResultSetsNothing() async {
        let outcome = Outcome<Int>()
        outcome.finish(.success(1))
        outcome.backstop(after: .milliseconds(10), CancellationError())
        outcome.backstop(after: .milliseconds(10), TailcatError.abandoned)
        outcome.finish(.success(2))
        guard case .success(1) = await outcome.value() else {
            Issue.record("a finished call was abandoned")
            return
        }
    }

    /// Cancellation racing completion, as every session teardown does.
    @Test func cancellationRacingCompletionIsSafe() async throws {
        for round in 0..<2_000 {
            let call = Task { try await Blocking.run(grace: .milliseconds(5)) { _ in round } }
            if round % 2 == 0 { await Task.yield() }
            call.cancel()
            _ = try? await call.value
        }
    }

    /// A call that finishes in time never runs its abandon hook.
    @Test func aCallInTimeIsNotAbandoned() async throws {
        let value = try await Blocking.run(timeout: .milliseconds(50), grace: .milliseconds(50),
                                           abandon: { Issue.record("abandoned a call that returned") }) { _ in 3 }
        #expect(value == 3)
        try await Task.sleep(for: .milliseconds(150))
    }

    /// A result inside the grace still wins over the backstop.
    @Test func aResultWithinTheGraceWins() async throws {
        let value = try await Blocking.run(timeout: .milliseconds(10), grace: .seconds(5)) { _ in
            Thread.sleep(forTimeInterval: 0.1)
            return 7
        }
        #expect(value == 7)
    }

    @Test func serverBeforeStartAndAfterClose() async throws {
        let identity = try Identity.generate()
        let server = try TailcatServer(configuration: .init(identity: identity, relay: .region(302)))
        #expect(server.publicKey == identity.publicKey)
        #expect(await server.address == nil)
        try await server.allow(try Identity.generate().publicKey)
        try await server.drain()
        await server.close()
        await server.close()
        do { _ = try await server.start(); Issue.record("start after close succeeded") }
        catch { #expect(error as? TailcatError == .closed) }
    }

    @Test(arguments: [0, -1, Int(Int32.max) + 1])
    func rejectsInvalidRegion(_ id: Int) {
        #expect(throws: TailcatError.self) { try TailcatServer(configuration: .init(relay: .region(id))) }
    }

    @Test func rejectsInvalidCustomRegion() {
        #expect(throws: (any Error).self) {
            try TailcatServer(configuration: .init(relay: .custom(Data("[]".utf8))))
        }
    }

    @Test func pathMetadata() throws {
        let direct = try PathInfo(json: Data("{\"latency\":0.001,\"endpoint\":\"127.0.0.1:1234\",\"derp_region_code\":\"test\"}".utf8))
        #expect(direct.isDirect)
        #expect(direct.relayRegionCode == nil)
        #expect(direct.latency == .milliseconds(1))
        let relay = try PathInfo(json: Data("{\"latency\":0,\"endpoint\":\"\",\"derp_region_code\":\"test\"}".utf8))
        #expect(!relay.isDirect)
        #expect(relay.relayRegionCode == "test")
    }
}

/// Waits up to 5 s for semaphore, from synchronous code.
private func signalled(_ semaphore: DispatchSemaphore) -> Bool {
    semaphore.wait(timeout: .now() + 5) == .success
}
