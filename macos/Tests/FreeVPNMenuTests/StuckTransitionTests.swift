import Foundation
import XCTest
@testable import FreeVPNCore

/// A CLI whose answers a test scripts per command, and can change mid-test.
final class ScriptedCLI: CLIExecuting, @unchecked Sendable {
    typealias Handler = @Sendable ([String]) async throws -> CLIOutput
    private let lock = NSLock()
    private var handler: Handler
    private var calls: [[String]] = []

    init(_ handler: @escaping Handler) {
        self.handler = handler
    }

    func setHandler(_ handler: @escaping Handler) {
        lock.lock(); self.handler = handler; lock.unlock()
    }

    var recorded: [[String]] {
        lock.lock(); defer { lock.unlock() }
        return calls
    }

    func execute(arguments: [String]) async throws -> CLIOutput {
        let current = lock.withLock { () -> Handler in
            calls.append(arguments)
            return handler
        }
        return try await current(arguments)
    }

    static func json(_ text: String, exit: Int32 = 0) -> CLIOutput {
        CLIOutput(exitCode: exit, stdout: Data(text.utf8), stderr: Data())
    }

    static let connectedUS = #"{"ok": true, "running": true, "pid": 42, "country": "US", "ip": "1.2.3.4", "server": "s1", "connected_at": 1000}"#
    static let disconnected = #"{"ok": true, "running": false}"#
    static let stopped = #"{"ok": true, "stopped": true, "was_running": true, "firewall": false}"#

    /// A command that never answers on its own (well past any test).
    static func hang() async throws -> CLIOutput {
        try await Task.sleep(nanoseconds: 120_000_000_000)
        return CLIOutput(exitCode: 0, stdout: Data(), stderr: Data())
    }
}

@MainActor
final class StuckTransitionTests: XCTestCase {
    private func makeStore(_ cli: CLIExecuting) -> VPNStore {
        let suite = "com.usproxy.freevpn.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return VPNStore(cli: cli, defaults: defaults, isPreviewMode: true)
    }

    private func assertPlain(_ text: String?, file: StaticString = #filePath, line: UInt = #line) {
        let value = text ?? ""
        XCTAssertFalse(value.isEmpty, "expected an error message", file: file, line: line)
        XCTAssertFalse(UserFacingError.isSystemBoilerplate(value), value, file: file, line: line)
    }

    /// What the stuck app did: at its descriptor limit the start came back as
    /// empty output and the status re-poll failed too. The phase stayed
    /// .connecting for days because only a successful status could move it.
    func testAFailedStartWhoseStatusAlsoFailsStillLeavesConnecting() async {
        let cli = ScriptedCLI { _ in CLIOutput(exitCode: 0, stdout: Data(), stderr: Data()) }
        let store = makeStore(cli)

        await store.connect(countryCode: "JP")

        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNil(store.transitionStartedAt)
        XCTAssertFalse(store.cancelRequested)
        assertPlain(store.lastError)
        XCTAssertEqual(store.lastError, "The us-proxy tool returned nothing. It may have been interrupted; try again.")
    }

    func testALaunchFailureMidSwitchKeepsTheOldTunnelShown() async {
        let cli = ScriptedCLI { args in
            args.prefix(2) == ["vpn", "status"] ? ScriptedCLI.json(ScriptedCLI.connectedUS) : ScriptedCLI.json("")
        }
        let store = makeStore(cli)
        await store.refreshStatus(checkEgress: false)
        XCTAssertEqual(store.phase, .connected)

        cli.setHandler { _ in throw CLIError.launchFailed("pipe failed: Too many open files (errno 24)") }
        await store.connect(countryCode: "JP")

        XCTAssertEqual(store.phase, .connected, "the switch failed; the last known tunnel is still the truth")
        XCTAssertNil(store.transitionStartedAt)
        assertPlain(store.lastError)
    }

    func testADisconnectWhoseStopAndStatusFailDoesNotHangOnDisconnecting() async {
        let cli = ScriptedCLI { _ in ScriptedCLI.json(ScriptedCLI.connectedUS) }
        let store = makeStore(cli)
        await store.refreshStatus(checkEgress: false)

        cli.setHandler { _ in throw CLIError.launchFailed("posix_spawn failed: Bad file descriptor (errno 9)") }
        await store.disconnect()

        XCTAssertFalse(store.phase.isTransitioning, "phase stuck at \(store.phase)")
        assertPlain(store.lastError)
    }

    func testARotateWhoseCommandAndStatusFailSettles() async {
        let cli = ScriptedCLI { _ in ScriptedCLI.json(ScriptedCLI.connectedUS) }
        let store = makeStore(cli)
        await store.refreshStatus(checkEgress: false)

        cli.setHandler { _ in CLIOutput(exitCode: 0, stdout: Data("not json".utf8), stderr: Data()) }
        await store.rotate()

        XCTAssertEqual(store.phase, .connected)
        XCTAssertNil(store.transitionStartedAt)
        assertPlain(store.lastError)
    }

    /// A start that never answers at all (the executor is bounded, but the
    /// store must not depend on that): the store's own deadline settles it.
    func testAStartThatNeverReturnsIsAbandonedAtTheDeadline() async {
        let cli = ScriptedCLI { args in
            if args.prefix(2) == ["vpn", "start"] { return try await ScriptedCLI.hang() }
            return ScriptedCLI.json(ScriptedCLI.disconnected)
        }
        let store = makeStore(cli)
        store.commandDeadline = { _ in 0.3 }

        let started = Date()
        await store.connect(countryCode: "JP")

        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNil(store.transitionStartedAt)
        XCTAssertTrue(store.lastError?.hasPrefix("Connecting took longer than") ?? false, store.lastError ?? "nil")
    }

    /// Cancel while the start hangs, and the cancel's own stop hangs too:
    /// "Cancelling…" still ends.
    func testCancellingEndsEvenWhenTheStopNeverReturns() async {
        let cli = ScriptedCLI { args in
            switch Array(args.prefix(2)) {
            case ["vpn", "start"], ["vpn", "stop"]: return try await ScriptedCLI.hang()
            default: return ScriptedCLI.json(ScriptedCLI.disconnected)
            }
        }
        let store = makeStore(cli)
        store.commandDeadline = { _ in 0.3 }

        let connect = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        store.cancelConnect()
        XCTAssertTrue(store.cancelRequested)
        await connect.value

        XCTAssertFalse(store.phase.isTransitioning, "phase stuck at \(store.phase)")
        XCTAssertFalse(store.cancelRequested, "the button would still read Cancelling…")
        XCTAssertNil(store.transitionStartedAt)
    }

    /// The way out once a cancel has waited too long.
    func testForceStopIsOfferedOnceACancelDragsOn() async {
        var now = Date(timeIntervalSince1970: 1_000_000)
        let cli = ScriptedCLI { args in
            switch Array(args.prefix(2)) {
            case ["vpn", "start"]: return try await ScriptedCLI.hang()
            case ["vpn", "stop"]: return ScriptedCLI.json(ScriptedCLI.stopped)
            default: return ScriptedCLI.json(ScriptedCLI.disconnected)
            }
        }
        let suite = "com.usproxy.freevpn.tests.\(UUID().uuidString)"
        let store = VPNStore(cli: cli, defaults: UserDefaults(suiteName: suite)!, isPreviewMode: true, clock: { now })

        let connect = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        store.cancelConnect()
        XCTAssertFalse(store.cancelIsStuck(at: now))
        now = now.addingTimeInterval(VPNStore.cancelEscapeAfter + 1)
        XCTAssertTrue(store.cancelIsStuck(at: now))

        await store.forceDisconnect()
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertFalse(store.cancelIsStuck(at: now))
        connect.cancel()
    }

    /// Force Stop pressed again (or the stuck Cancel path) while its own stop
    /// still waits on the backend: one stop, not one per press. A duplicate
    /// left waiting on the lock could stop a tunnel started later.
    func testForceStopPressedAgainWhileItsStopIsOutSendsNoSecondStop() async {
        let stopGate = TestGate()
        let cli = ScriptedCLI { args in
            switch Array(args.prefix(2)) {
            case ["vpn", "start"]: return try await ScriptedCLI.hang()
            case ["vpn", "stop"]:
                await stopGate.wait()
                return ScriptedCLI.json(ScriptedCLI.stopped)
            default: return ScriptedCLI.json(ScriptedCLI.disconnected)
            }
        }
        let store = makeStore(cli)
        let connect = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        store.cancelConnect()
        XCTAssertFalse(store.forceStopInFlight)

        let first = Task { await store.forceDisconnect() }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertTrue(store.forceStopInFlight, "the card cannot show Stopping…")
        let stopsAfterFirstPress = cli.recorded.filter { $0.prefix(2) == ["vpn", "stop"] }.count

        let second = Task { await store.forceDisconnect() }
        let third = Task { await store.forceDisconnect() }
        try? await Task.sleep(nanoseconds: 50_000_000)
        let stops = cli.recorded.filter { $0.prefix(2) == ["vpn", "stop"] }.count
        XCTAssertEqual(stops, stopsAfterFirstPress, "every press sent its own vpn stop")
        XCTAssertEqual(store.phase, .connecting, "nothing settles before the stop answers")

        stopGate.open()
        await first.value
        await second.value
        await third.value
        XCTAssertFalse(store.forceStopInFlight)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNil(store.lastError)
        connect.cancel()
    }

    /// After a forced stop the abandoned start may still be running in the
    /// CLI. A new connect must not start beside it and erase its cancel.
    func testANewConnectWaitsForAnAbandonedStart() async {
        let cli = ScriptedCLI { args in
            switch Array(args.prefix(2)) {
            case ["vpn", "start"]: return try await ScriptedCLI.hang()
            case ["vpn", "stop"]: return ScriptedCLI.json(ScriptedCLI.stopped)
            default: return ScriptedCLI.json(ScriptedCLI.disconnected)
            }
        }
        let store = makeStore(cli)
        let first = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        await store.forceDisconnect()
        XCTAssertEqual(store.phase, .disconnected)

        await store.connect(countryCode: "US")
        let starts = cli.recorded.filter { $0.prefix(2) == ["vpn", "start"] }
        XCTAssertEqual(starts.count, 1, "a second start ran beside the abandoned one")
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNotNil(store.lastError)
        first.cancel()
    }

    /// `vpn status` exits 1 with {"ok": false, "running": false, "error": …}
    /// when it cannot read the state. That is not news that the tunnel is down.
    func testAStatusErrorEnvelopeDoesNotReadAsADrop() async {
        let cli = ScriptedCLI { _ in ScriptedCLI.json(ScriptedCLI.connectedUS) }
        let store = makeStore(cli)
        await store.refreshStatus(checkEgress: false)
        XCTAssertEqual(store.phase, .connected)

        cli.setHandler { _ in
            ScriptedCLI.json(#"{"ok": false, "running": false, "error": "could not read the tunnel state"}"#, exit: 1)
        }
        await store.refreshStatus(checkEgress: false, surfaceErrors: false)
        XCTAssertEqual(store.phase, .connected)
        XCTAssertTrue(store.status.running)
        XCTAssertNil(store.lastError)

        await store.refreshStatus(checkEgress: false)
        XCTAssertTrue(store.status.running)
        XCTAssertEqual(store.lastError, "could not read the tunnel state")
    }

    func testWarningLinesBeforeTheJSONAreSkipped() async throws {
        let cli = ScriptedCLI { _ in
            ScriptedCLI.json("WARNING: urllib3 is old\n" + ScriptedCLI.connectedUS + "\n")
        }
        let status = try await cli.runJSON(["vpn", "status", "--json"], as: VPNStatusResponse.self)
        XCTAssertTrue(status.running)
        XCTAssertEqual(status.country, "US")
    }

    func testAnErrorEnvelopeWithExitZeroIsABackendError() async {
        let cli = ScriptedCLI { _ in ScriptedCLI.json(#"{"ok": false, "error": "relay refused"}"#) }
        do {
            _ = try await cli.runJSON(["vpn", "providers", "--json"], as: [String].self)
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(error as? CLIError, .backendError("relay refused"))
        }
    }

    func testNonZeroExitWithReadableJSONIsStillDecoded() async throws {
        let cli = ScriptedCLI { _ in
            ScriptedCLI.json(#"{"ok": false, "running": false, "error": "No servers"}"#, exit: 1)
        }
        let status = try await cli.runJSON(["vpn", "start", "--json"], as: VPNStatusResponse.self)
        XCTAssertFalse(status.ok)
        XCTAssertEqual(status.error, "No servers")
    }
}
