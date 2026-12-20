import Foundation
import XCTest
@testable import FreeVPNCore

// MARK: - Test doubles

/// Opens once; everything waiting on it resumes.
final class TestGate: @unchecked Sendable {
    private let lock = NSLock()
    private var opened = false

    var isOpen: Bool { lock.withLock { opened } }

    func open() { lock.withLock { opened = true } }

    func wait() async {
        while !isOpen {
            try? await Task.sleep(for: .milliseconds(2))
        }
    }
}

/// A `us-proxy` fake whose answers are formed when the call starts (as the
/// real CLI reads its state files then) and can be held back, so a slow call
/// can return after a faster, newer one.
final class EdgeCaseCLI: CLIExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var running = false
    private var pid = 500
    private var country = ""
    private var provider = ""
    private var requestedProvider = ""
    private var ip = ""
    private var egress = ""
    private var connectedAt: Double = 1_700_000_000
    private var stopReason = ""
    private var stoppedAt: Double?
    private var helperInstalled = true
    private var helperUpToDate = true
    private var failStarts = false
    private var startReportsIP = true
    private var calls: [[String]] = []
    /// Held calls: the first call whose arguments match waits on the gate.
    private var holds: [(matches: @Sendable ([String]) -> Bool, gate: TestGate)] = []
    /// Raw stdout overrides per subcommand ("status", "speedtest", ...).
    private var rawOverrides: [String: String] = [:]

    var recordedCalls: [[String]] { lock.withLock { calls } }
    var startCalls: [[String]] { recordedCalls.filter { $0.count > 1 && $0[1] == "start" } }
    var statusCalls: [[String]] { recordedCalls.filter { $0.count > 1 && $0[1] == "status" } }

    /// Puts a tunnel up (a new OpenVPN process) or takes it down.
    func setTunnel(
        running value: Bool,
        country: String = "US",
        ip: String = "198.51.100.10",
        stopReason: String = "",
        stoppedAt: Double? = nil,
        connectedAt: Double? = nil
    ) {
        lock.withLock {
            running = value
            if value {
                pid += 1
                self.country = country
                self.ip = ip
                provider = "vpngate"
                egress = "US"
                self.stopReason = ""
                self.stoppedAt = nil
                if let connectedAt { self.connectedAt = connectedAt }
            } else {
                self.stopReason = stopReason
                self.stoppedAt = stoppedAt
            }
        }
    }

    func setEgress(_ value: String) { lock.withLock { egress = value } }
    func setFailStarts(_ value: Bool) { lock.withLock { failStarts = value } }
    func setStartReportsIP(_ value: Bool) { lock.withLock { startReportsIP = value } }
    func setHelper(installed: Bool, upToDate: Bool) {
        lock.withLock {
            helperInstalled = installed
            helperUpToDate = upToDate
        }
    }
    func setRaw(_ command: String, _ json: String?) { lock.withLock { rawOverrides[command] = json } }

    /// The next call matching `matches` is answered only after the gate opens.
    @discardableResult
    func hold(where matches: @escaping @Sendable ([String]) -> Bool) -> TestGate {
        let gate = TestGate()
        lock.withLock { holds.append((matches, gate)) }
        return gate
    }

    func execute(arguments: [String]) async throws -> CLIOutput {
        let (json, gate): (String, TestGate?) = lock.withLock {
            calls.append(arguments)
            var gate: TestGate?
            if let idx = holds.firstIndex(where: { $0.matches(arguments) }) {
                gate = holds.remove(at: idx).gate
            }
            return (answerLocked(arguments), gate)
        }
        if let gate { await gate.wait() }
        return CLIOutput(exitCode: 0, stdout: Data(json.utf8), stderr: Data())
    }

    private func answerLocked(_ args: [String]) -> String {
        let command = args.count > 1 ? args[1] : ""
        if let raw = rawOverrides[command] { return raw }
        switch command {
        case "start":
            if failStarts {
                return #"{"ok": false, "running": false, "error": "No reachable servers"}"#
            }
            country = Self.value(after: "--country", in: args) ?? "US"
            requestedProvider = Self.value(after: "--provider", in: args) ?? ""
            provider = requestedProvider.isEmpty ? "vpngate" : requestedProvider
            running = true
            pid += 1
            ip = country == "JP" ? "203.0.113.7" : "198.51.100.10"
            egress = "US"
            stopReason = ""
            stoppedAt = nil
            return statusLocked(withEgress: startReportsIP)
        case "stop":
            let was = running
            running = false
            stopReason = was ? "stopped" : "lost"
            return #"{"ok": true, "stopped": true, "was_running": \#(was), "firewall": false}"#
        case "rotate":
            pid += 1
            ip = "198.51.100.\(60 + pid % 100)"
            return statusLocked(withEgress: true)
        case "status":
            return statusLocked(withEgress: !args.contains("--no-egress"))
        case "speedtest":
            return #"{"ok": true, "download_mbps": 42.5, "latency_ms": 30.1, "ip": "\#(ip)", "country_code": "\#(country)"}"#
        case "helper":
            return #"{"ok": true, "installed": \#(helperInstalled), "up_to_date": \#(helperUpToDate), "version": "6"}"#
        case "list":
            let cc = Self.value(after: "--country", in: args) ?? "US"
            let only = Self.value(after: "--provider", in: args)
            let providers = only.map { [$0] } ?? ["vpngate", "riseup"]
            let rows = providers.map { pid in
                #"{"id": "\#(cc.lowercased())-\#(pid)", "provider": "\#(pid)", "hostname": "\#(pid).example", "country_code": "\#(cc)"}"#
            }
            let details = providers.map { pid in #"{"id": "\#(pid)", "name": "\#(pid)", "servers": 1}"# }
            return #"{"ok": true, "country": "\#(cc)", "servers": [\#(rows.joined(separator: ","))], "providers": [\#(details.joined(separator: ","))]}"#
        case "providers":
            return #"{"ok": true, "providers": []}"#
        case "countries":
            return #"{"ok": true, "countries": []}"#
        default:
            return #"{"ok": false, "error": "unsupported"}"#
        }
    }

    private func statusLocked(withEgress: Bool) -> String {
        let name = country == "JP" ? "Japan" : (country.isEmpty ? "" : "United States")
        let reportedIP = running && withEgress ? ip : ""
        let reportedEgress = running ? (withEgress ? egress : "UNKNOWN") : "DOWN"
        return """
        {
          "ok": true,
          "running": \(running),
          "pid": \(running ? String(pid) : "null"),
          "country": "\(country)",
          "country_name": "\(name)",
          "provider": "\(provider)",
          "provider_name": "VPNGate",
          "server": "relay-\(pid)",
          "ip": "\(reportedIP)",
          "egress": "\(reportedEgress)",
          "requested_provider": "\(requestedProvider)",
          "helper_installed": \(helperInstalled && helperUpToDate),
          "stop_reason": "\(running ? "" : stopReason)",
          "stopped_at": \(running ? "null" : stoppedAt.map { String($0) } ?? "null"),
          "connected_at": \(running ? String(connectedAt) : "null")
        }
        """
    }

    private static func value(after flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }
}

/// Backoff sleeps that finish only when the test says so.
final class SteppedSleeper: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: [TestGate] = []
    private var recorded: [TimeInterval] = []

    var delays: [TimeInterval] { lock.withLock { recorded } }
    var waitingCount: Int { lock.withLock { pending.filter { !$0.isOpen }.count } }

    /// Lets the oldest pending sleep finish.
    func releaseNext() {
        lock.withLock { pending.first { !$0.isOpen }?.open() }
    }

    var sleeper: VPNStore.Sleeper {
        { [self] seconds in
            let gate = TestGate()
            lock.withLock {
                recorded.append(seconds)
                pending.append(gate)
            }
            while !gate.isOpen {
                try Task.checkCancellation()
                try await Task.sleep(for: .milliseconds(2))
            }
        }
    }
}

@MainActor
private func waitFor(
    timeout: TimeInterval = 3,
    _ condition: @MainActor () -> Bool
) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() > deadline { return false }
        try? await Task.sleep(for: .milliseconds(3))
    }
    return true
}

// MARK: - Tests

@MainActor
final class StateMachineEdgeCaseTests: XCTestCase {
    private struct Harness {
        let store: VPNStore
        let cli: EdgeCaseCLI
        let notifier: RecordingNotifier
        let history: ConnectionHistoryStore
        let clock: TestClock
        let sleeper: SteppedSleeper
    }

    /// Not a preview store: the health check (wake, network change) only runs
    /// in a real one. History stays in memory and notifications are recorded.
    private func makeHarness(configure: (AppSettings) -> Void = { _ in }) -> Harness {
        let suite = "com.usproxy.freevpn.edgecases.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let settings = AppSettings(defaults: defaults)
        configure(settings)
        let cli = EdgeCaseCLI()
        let notifier = RecordingNotifier()
        let history = ConnectionHistoryStore(fileURL: nil)
        let clock = TestClock()
        let sleeper = SteppedSleeper()
        let store = VPNStore(
            cli: cli,
            defaults: defaults,
            isPreviewMode: false,
            settings: settings,
            history: history,
            notifier: notifier,
            reconnectPolicy: .standard,
            sleeper: sleeper.sleeper,
            clock: { clock.now }
        )
        return Harness(store: store, cli: cli, notifier: notifier, history: history, clock: clock, sleeper: sleeper)
    }

    private func connectedEvents(_ h: Harness) -> Int {
        h.notifier.events.filter { if case .connected = $0 { return true }; return false }.count
    }

    private func droppedEvents(_ h: Harness) -> Int {
        h.notifier.events.filter { if case .dropped = $0 { return true }; return false }.count
    }

    // MARK: Out-of-order status answers

    /// Wake starts a health check (slow: it looks up the exit). The tunnel dies
    /// while it runs and the next 8 s poll sees the drop. The health check's
    /// answer, formed before the drop, must not bring the tunnel back.
    func testASlowHealthCheckAnswerCannotResurrectADroppedTunnel() async {
        let h = makeHarness { $0.autoReconnectEnabled = false }
        await h.store.connect(countryCode: "US")
        XCTAssertTrue(h.store.status.running)

        let gate = h.cli.hold { $0.count > 1 && $0[1] == "status" && !$0.contains("--no-egress") }
        let health = Task { await h.store.checkTunnelHealth() }
        let started = await waitFor { h.cli.statusCalls.count == 1 }
        XCTAssertTrue(started)

        h.clock.advance(30)
        h.cli.setTunnel(running: false)
        let poll = Task { await h.store.pollStatus() }
        // Give the poll a chance to run ahead of the held health check.
        try? await Task.sleep(for: .milliseconds(50))
        gate.open()
        await health.value
        await poll.value

        XCTAssertFalse(h.store.status.running, "the stale 'running' answer came back last and won")
        XCTAssertEqual(h.store.phase, .disconnected)
        XCTAssertEqual(connectedEvents(h), 1, "a second Connected notification for a dead tunnel: \(h.notifier.events)")
        XCTAssertEqual(h.history.sessions.map(\.endReason), [.dropped])
        XCTAssertNil(h.store.activeSession)
    }

    /// The background poll and a health check never overlap, so answers land
    /// in the order they were asked.
    func testBackgroundStatusReadsRunOneAtATime() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        let gate = h.cli.hold { $0.count > 1 && $0[1] == "status" }
        let first = Task { await h.store.checkTunnelHealth() }
        _ = await waitFor { h.cli.statusCalls.count == 1 }
        let second = Task { await h.store.pollStatus() }
        try? await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(h.cli.statusCalls.count, 1, "the poll started while the health check was still out")
        gate.open()
        await first.value
        await second.value
        XCTAssertEqual(h.cli.statusCalls.count, 2)
    }

    /// The refresh button pressed mid-connect: the CLI already reports the
    /// half-built tunnel, but the connect has not returned. Applying that
    /// answer showed Connected and brought the power button back while the
    /// start was still running.
    func testRefreshDuringAConnectDoesNotEndTheConnectEarly() async {
        let h = makeHarness()
        let gate = h.cli.hold { $0.count > 1 && $0[1] == "start" }
        let connect = Task { await h.store.connect(countryCode: "JP") }
        _ = await waitFor { h.store.phase == .connecting }
        await h.store.refreshAll()
        XCTAssertEqual(h.store.phase, .connecting)
        XCTAssertNotNil(h.store.transitionStartedAt)
        gate.open()
        await connect.value
        XCTAssertEqual(h.store.phase, .connected)
        XCTAssertEqual(connectedEvents(h), 1)
    }

    // MARK: History

    /// The Dec 17 shape: a Japan tunnel up for 14.6 s, then gone with
    /// stop_reason "lost". It must land in History as a drop with its real length.
    func testAShortLivedTunnelLandsInHistoryAsADrop() async {
        let h = makeHarness { $0.autoReconnectEnabled = false }
        await h.store.connect(countryCode: "JP")
        h.clock.advance(14.6)
        h.cli.setTunnel(running: false, stopReason: "lost")
        await h.store.pollStatus()

        XCTAssertEqual(h.history.sessions.count, 1)
        let session = h.history.sessions.first
        XCTAssertEqual(session?.countryCode, "JP")
        XCTAssertEqual(session?.endReason, .dropped)
        XCTAssertEqual(session?.duration ?? 0, 14.6, accuracy: 0.001)
        XCTAssertEqual(droppedEvents(h), 1)
    }

    /// "lost" is what the CLI writes when it finds the tunnel already dead: a
    /// drop, so auto-reconnect runs. "stopped" is a person: no reconnect.
    func testLostReconnectsButAStopFromATerminalDoesNot() async {
        let lost = makeHarness()
        await lost.store.connect(countryCode: "JP")
        lost.cli.setTunnel(running: false, stopReason: "lost")
        await lost.store.pollStatus()
        let scheduled = await waitFor { lost.sleeper.waitingCount == 1 }
        XCTAssertTrue(scheduled, "state: \(lost.store.reconnectState)")
        lost.store.cancelAutoReconnect()

        let stopped = makeHarness()
        await stopped.store.connect(countryCode: "JP")
        stopped.clock.advance(45)
        stopped.cli.setTunnel(running: false, stopReason: "stopped")
        await stopped.store.pollStatus()
        try? await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(stopped.store.reconnectState, .idle)
        XCTAssertEqual(stopped.sleeper.delays, [])
        XCTAssertEqual(stopped.history.sessions.first?.endReason, .user)
    }

    /// A tunnel replaced behind the app's back (a terminal `vpn start --switch`,
    /// `vpn watch` reconnecting) is a new OpenVPN process. History must close
    /// the old session instead of filing both under the first country.
    func testATunnelReplacedOutsideTheAppStartsANewHistorySession() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        h.clock.advance(600)
        h.cli.setTunnel(running: true, country: "JP", ip: "203.0.113.9")
        await h.store.pollStatus()

        XCTAssertEqual(h.history.sessions.count, 1, "the US session never ended")
        XCTAssertEqual(h.history.sessions.first?.countryCode, "US")
        XCTAssertEqual(h.history.sessions.first?.duration, 600)
        XCTAssertEqual(h.store.activeSession?.snapshot.countryCode, "JP")
        XCTAssertEqual(h.store.activeSession?.startedAt, h.clock.now)
    }

    /// A poll that only lost the exit lookup (same process, empty country) is
    /// not a new tunnel.
    func testAPollWithAnEmptyEgressIsNotANewTunnel() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "JP")
        h.clock.advance(60)
        await h.store.pollStatus()
        XCTAssertTrue(h.history.sessions.isEmpty)
        XCTAssertEqual(connectedEvents(h), 1)
    }

    /// A stop seen by the poll ends the session when the CLI says it stopped,
    /// not up to 8 s later when the poll happened to look.
    func testAStopSeenByThePollEndsTheSessionAtTheRecordedStopTime() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        let connectedAt = h.clock.now
        h.clock.advance(100)
        let stoppedAt = h.clock.now.timeIntervalSince1970
        h.clock.advance(7)
        h.cli.setTunnel(running: false, stopReason: "stopped", stoppedAt: stoppedAt)
        await h.store.pollStatus()

        XCTAssertEqual(h.history.sessions.first?.endedAt, Date(timeIntervalSince1970: stoppedAt))
        XCTAssertEqual(h.history.sessions.first?.startedAt, connectedAt)
    }

    // MARK: Auto-reconnect

    /// A relay that accepts the reconnect and dies seconds later must not
    /// restart the three-attempt budget forever.
    func testATunnelThatKeepsDyingRightAfterReconnectingEventuallyGivesUp() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "JP")
        h.clock.advance(300)

        for round in 1...6 {
            h.cli.setTunnel(running: false)
            await h.store.pollStatus()
            if case .failed = h.store.reconnectState { break }
            let waiting = await waitFor { h.sleeper.waitingCount == 1 }
            guard waiting else { break }
            h.sleeper.releaseNext()
            let back = await waitFor { h.store.status.running && h.store.reconnectState == .idle }
            XCTAssertTrue(back, "round \(round): \(h.store.reconnectState)")
            h.clock.advance(5)
        }

        guard case .failed(let country, _) = h.store.reconnectState else {
            return XCTFail("still reconnecting after six quick drops: \(h.store.reconnectState), starts: \(h.cli.startCalls.count)")
        }
        XCTAssertEqual(country, "JP")
        XCTAssertLessThanOrEqual(h.cli.startCalls.count, 1 + h.store.reconnectPolicy.maxAttempts)
        // Notifications share one slot: the give-up must be the one left showing.
        guard case .reconnectFailed? = h.notifier.events.last else {
            return XCTFail("the drop notice replaced the give-up: \(h.notifier.events.suffix(2))")
        }
    }

    /// A tunnel that ran a good while after reconnecting earns a fresh budget.
    func testADropLongAfterAReconnectStartsAFreshBudget() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "JP")
        for _ in 1...4 {
            h.clock.advance(600)
            h.cli.setTunnel(running: false)
            await h.store.pollStatus()
            _ = await waitFor { h.sleeper.waitingCount == 1 }
            XCTAssertEqual(h.store.reconnectState, .waiting(country: "JP", attempt: 1, maxAttempts: 3, delay: 2))
            h.sleeper.releaseNext()
            _ = await waitFor { h.store.status.running && h.store.reconnectState == .idle }
        }
        XCTAssertEqual(h.cli.startCalls.count, 5)
    }

    /// Offline drop with "reconnect when the network comes back" off: the app
    /// must not promise a reconnect it will not make.
    func testAnOfflineDropMakesNoPromiseWhenNetworkReturnReconnectIsOff() async {
        let h = makeHarness { $0.reconnectWhenNetworkReturns = false }
        await h.store.connect(countryCode: "US")
        h.store.handleNetworkChange(online: false)
        h.cli.setTunnel(running: false)
        await h.store.pollStatus()

        XCTAssertEqual(h.store.reconnectState, .idle, "banner says it will reconnect when the network is back")
        h.store.handleNetworkChange(online: true)
        try? await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(h.cli.startCalls.count, 1)
    }

    /// Same setting, but the Mac goes offline during the first retry's wait.
    /// Starting with no network cannot work, and the setting said not to wait
    /// for the network: the loop ends quietly instead of burning its attempts
    /// and posting "Could not reconnect".
    func testGoingOfflineMidBackoffEndsTheLoopQuietlyWhenNetworkReturnReconnectIsOff() async {
        let h = makeHarness { $0.reconnectWhenNetworkReturns = false }
        await h.store.connect(countryCode: "US")
        h.cli.setTunnel(running: false)
        await h.store.pollStatus()
        let waiting = await waitFor { h.sleeper.waitingCount == 1 }
        XCTAssertTrue(waiting, "state: \(h.store.reconnectState)")

        h.store.handleNetworkChange(online: false)
        h.sleeper.releaseNext()
        let ended = await waitFor { h.store.reconnectState == .idle }
        XCTAssertTrue(ended, "state: \(h.store.reconnectState)")
        try? await Task.sleep(for: .milliseconds(40))
        while h.sleeper.waitingCount > 0 { h.sleeper.releaseNext(); try? await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(h.cli.startCalls.count, 1, "started with no network")
        XCTAssertFalse(h.notifier.events.contains { if case .reconnectFailed = $0 { return true }; return false })

        h.store.handleNetworkChange(online: true)
        try? await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(h.cli.startCalls.count, 1, "the network's return reconnected anyway")
        XCTAssertEqual(h.store.reconnectState, .idle)
    }

    /// Wi-Fi blinks off and on while the first retry waits: the retry still happens.
    func testNetworkFlappingDuringTheBackoffStillReconnects() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        h.cli.setTunnel(running: false)
        await h.store.pollStatus()
        _ = await waitFor { h.sleeper.waitingCount == 1 }

        h.store.handleNetworkChange(online: false)
        h.sleeper.releaseNext()
        let parked = await waitFor { h.store.reconnectState == .waitingForNetwork(country: "US") }
        XCTAssertTrue(parked, "state: \(h.store.reconnectState)")
        h.store.handleNetworkChange(online: true)
        h.store.handleNetworkChange(online: false)
        h.store.handleNetworkChange(online: true)
        let waiting = await waitFor { h.sleeper.waitingCount >= 1 }
        XCTAssertTrue(waiting, "state: \(h.store.reconnectState)")
        while h.sleeper.waitingCount > 0 { h.sleeper.releaseNext() }
        let back = await waitFor { h.store.status.running && h.store.reconnectState == .idle }
        XCTAssertTrue(back, "state: \(h.store.reconnectState)")
        XCTAssertEqual(h.cli.startCalls.count, 2, "one retry, not one per network flap")
    }

    // MARK: Sleep / wake

    /// Waking with the tunnel process alive but traffic leaving elsewhere moves
    /// to another server; waking with it gone is a drop.
    func testWakeWhileConnectedChecksTheExit() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        h.clock.advance(3600)
        h.cli.setEgress("NOT_US")
        h.store.handleWake()
        let rotated = await waitFor { h.cli.recordedCalls.contains { $0.count > 1 && $0[1] == "rotate" } }
        XCTAssertTrue(rotated)
        _ = await waitFor { !h.store.phase.isTransitioning }

        let gone = makeHarness { $0.autoReconnectEnabled = false }
        await gone.store.connect(countryCode: "US")
        gone.clock.advance(3600)
        gone.cli.setTunnel(running: false)
        gone.store.handleWake()
        let dropped = await waitFor { gone.history.sessions.first?.endReason == .dropped }
        XCTAssertTrue(dropped)
    }

    func testWakeWhileDisconnectedStartsNothing() async {
        let h = makeHarness()
        await h.store.pollStatus()
        h.store.handleWake()
        _ = await waitFor { h.cli.statusCalls.count == 2 }
        try? await Task.sleep(for: .milliseconds(30))
        XCTAssertTrue(h.cli.startCalls.isEmpty)
        XCTAssertEqual(h.store.phase, .disconnected)
        XCTAssertTrue(h.notifier.events.isEmpty)
    }

    // MARK: Launch

    /// At login Wi-Fi is often not up yet. Auto-connect waits for it instead of
    /// failing once and giving up.
    func testAutoConnectAtLoginWaitsForTheNetwork() async {
        let h = makeHarness {
            $0.autoConnectOnLaunch = true
            $0.defaultCountryCode = "JP"
        }
        h.store.handleNetworkChange(online: false)
        await h.store.loadInitialData()
        await h.store.performLaunchActions()
        XCTAssertTrue(h.cli.startCalls.isEmpty, "connecting with no network can only fail")

        h.store.handleNetworkChange(online: true)
        let connected = await waitFor { h.store.status.running }
        XCTAssertTrue(connected)
        XCTAssertEqual(h.cli.startCalls.count, 1)
        XCTAssertEqual(h.cli.startCalls.first?[3], "JP")

        // Later network changes never connect again.
        await h.store.disconnect()
        h.store.handleNetworkChange(online: false)
        h.store.handleNetworkChange(online: true)
        try? await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(h.cli.startCalls.count, 1)
    }

    func testAnOutdatedHelperBlocksUnattendedConnects() async {
        let h = makeHarness { $0.autoConnectOnLaunch = true }
        h.cli.setHelper(installed: true, upToDate: false)
        await h.store.loadInitialData()
        await h.store.performLaunchActions()
        XCTAssertTrue(h.store.needsHelperUpdate)
        XCTAssertFalse(h.store.isOneClickEnabled)
        XCTAssertTrue(h.cli.startCalls.isEmpty)
    }

    // MARK: Speed test

    /// The first exit lookup filling in the IP mid-test is the same tunnel.
    func testASpeedTestSurvivesTheExitIPBeingFilledIn() async {
        let h = makeHarness()
        h.cli.setStartReportsIP(false)
        await h.store.connect(countryCode: "US")
        XCTAssertEqual(h.store.status.ip, "")
        let gate = h.cli.hold { $0.count > 1 && $0[1] == "speedtest" }
        let test = Task { await h.store.runSpeedTest() }
        _ = await waitFor { h.cli.recordedCalls.contains { $0.count > 1 && $0[1] == "speedtest" } }
        await h.store.refreshStatus(checkEgress: true)
        XCTAssertEqual(h.store.status.ip, "198.51.100.10")
        gate.open()
        await test.value
        XCTAssertNotNil(h.store.speedTestResult, "the result was thrown away as if the tunnel had changed")
    }

    func testASpeedTestFromTheOldTunnelIsDroppedAfterAnOutsideReplacement() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US")
        let gate = h.cli.hold { $0.count > 1 && $0[1] == "speedtest" }
        let test = Task { await h.store.runSpeedTest() }
        _ = await waitFor { h.cli.recordedCalls.contains { $0.count > 1 && $0[1] == "speedtest" } }
        h.cli.setTunnel(running: true, country: "US", ip: "198.51.100.99")
        await h.store.pollStatus()
        gate.open()
        await test.value
        XCTAssertNil(h.store.speedTestResult)
    }

    // MARK: Server lists

    /// Picking a provider and then Any in quick succession starts two probes
    /// of the expanded country. The older, filtered one finishing last used to
    /// replace the full list and leave the spinner off while the newer probe
    /// was still running.
    func testAnOlderServerProbeCannotOverwriteTheCurrentFilter() async {
        let h = makeHarness()
        let filteredGate = h.cli.hold { $0.count > 1 && $0[1] == "list" && $0.contains("--provider") }
        let unfilteredGate = h.cli.hold { $0.count > 1 && $0[1] == "list" && !$0.contains("--provider") }
        h.store.selectedProviderId = "riseup"
        let first = Task { await h.store.toggleExpandedCountry("JP") }
        _ = await waitFor { h.cli.recordedCalls.contains { $0.count > 1 && $0[1] == "list" } }

        h.store.selectProvider(nil)
        _ = await waitFor { h.cli.recordedCalls.filter { $0.count > 1 && $0[1] == "list" }.count == 2 }
        filteredGate.open()
        await first.value
        XCTAssertTrue(h.store.loadingServersFor.contains("JP"), "the newer probe is still running")

        unfilteredGate.open()
        _ = await waitFor { !h.store.loadingServersFor.contains("JP") }
        XCTAssertEqual(Set(h.store.serversByCountry["JP"]?.map(\.provider) ?? []), ["vpngate", "riseup"])
        XCTAssertEqual(Set(h.store.providerDetailsByCountry["JP"]?.map(\.id) ?? []), ["vpngate", "riseup"])

        // And the reverse order: the filtered answer is stale, so it is dropped.
        let h2 = makeHarness()
        let g1 = h2.cli.hold { $0.count > 1 && $0[1] == "list" && $0.contains("--provider") }
        h2.store.selectedProviderId = "riseup"
        let a = Task { await h2.store.toggleExpandedCountry("JP") }
        _ = await waitFor { h2.cli.recordedCalls.contains { $0.count > 1 && $0[1] == "list" } }
        h2.store.selectProvider(nil)
        _ = await waitFor { h2.store.serversByCountry["JP"]?.count == 2 }
        g1.open()
        await a.value
        XCTAssertEqual(h2.store.serversByCountry["JP"]?.count, 2, "a stale filtered probe replaced the full list")
        XCTAssertFalse(h2.store.loadingServersFor.contains("JP"))

        // Back to a filter whose list is cached: no new probe, and the one
        // still out for the abandoned filter must not land either.
        let h3 = makeHarness()
        await h3.store.toggleExpandedCountry("JP")
        XCTAssertEqual(h3.store.serversByCountry["JP"]?.count, 2)
        let g3 = h3.cli.hold { $0.count > 1 && $0[1] == "list" && $0.contains("--provider") }
        h3.store.selectProvider("riseup")
        _ = await waitFor { h3.cli.recordedCalls.filter { $0.count > 1 && $0[1] == "list" }.count == 2 }
        h3.store.selectProvider(nil)
        _ = await waitFor { !h3.store.loadingServersFor.contains("JP") }
        g3.open()
        try? await Task.sleep(for: .milliseconds(40))
        XCTAssertEqual(h3.store.serversByCountry["JP"]?.count, 2)
        XCTAssertFalse(h3.store.loadingServersFor.contains("JP"))
    }

    /// A probe where one provider's feed failed lists only the others. The
    /// country row used to take that shorter list as its providers, so the
    /// provider filter then hid the country until the next full refresh.
    func testAProbeMissingAProviderDoesNotHideTheCountryFromThatFilter() async {
        let h = makeHarness()
        h.cli.setRaw("countries", #"{"ok": true, "countries": [{"code": "JP", "name": "Japan", "region": "Asia-Pacific", "servers": 9, "providers": ["vpngate", "riseup"]}]}"#)
        h.cli.setRaw("list", #"{"ok": true, "country": "JP", "servers": [{"id": "jp-1", "provider": "vpngate"}], "providers": [{"id": "vpngate", "name": "VPNGate", "servers": 7, "best_ping_ms": 80, "measured_ping_ms": 80}], "provider_errors": {"riseup": "timeout"}}"#)
        await h.store.fetchCountries()
        await h.store.toggleExpandedCountry("JP")
        XCTAssertEqual(h.store.countries.first?.bestPingMs, 80, "the probe still refreshes the row")

        h.store.selectedProviderId = "riseup"
        XCTAssertEqual(h.store.filteredCountries.map(\.code), ["JP"])
    }

    // MARK: Menu bar label and VoiceOver

    func testMenuBarVoiceOverTextNamesTheRightCountryInEveryPhase() async {
        let h = makeHarness()
        h.store.barSpeedEnabled = false
        await h.store.pollStatus()
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Disconnected")
        XCTAssertNil(h.store.menuBarLabelText)

        h.store.handleNetworkChange(online: false)
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Offline")
        XCTAssertEqual(h.store.menuBarLabelText, "Offline")
        h.store.handleNetworkChange(online: true)

        // Fresh connect.
        let startGate = h.cli.hold { $0.count > 1 && $0[1] == "start" }
        let connect = Task { await h.store.connect(countryCode: "US") }
        _ = await waitFor { h.store.phase == .connecting }
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Connecting to United States")
        XCTAssertEqual(h.store.menuBarLabelText, "…")
        startGate.open()
        await connect.value
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Connected to United States")

        // OpenVPN alive but between relays: not "Connected".
        h.cli.setRaw("status", """
        {"ok": true, "running": true, "pid": 4242, "country": "US", "country_name": "United States",
         "egress": "UNKNOWN", "tunnel_state": "RECONNECTING", "servers": []}
        """)
        await h.store.pollStatus()
        XCTAssertTrue(h.store.status.relayReconnecting)
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Reconnecting to United States")
        h.cli.setRaw("status", nil)

        // Switch: the old US tunnel stays up until the start returns.
        let switchGate = h.cli.hold { $0.count > 1 && $0[1] == "start" }
        let switchTask = Task { await h.store.connect(countryCode: "JP") }
        _ = await waitFor { h.store.phase == .connecting }
        XCTAssertTrue(h.store.status.running)
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Switching to Japan",
                       "VoiceOver named the country being left")
        switchGate.open()
        await switchTask.value
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Connected to Japan")

        let rotateGate = h.cli.hold { $0.count > 1 && $0[1] == "rotate" }
        let rotate = Task { await h.store.rotate() }
        _ = await waitFor { h.store.phase == .rotating }
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Changing server")
        rotateGate.open()
        await rotate.value

        let stopGate = h.cli.hold { $0.count > 1 && $0[1] == "stop" }
        let stop = Task { await h.store.disconnect() }
        _ = await waitFor { h.store.phase == .disconnecting }
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Disconnecting")
        stopGate.open()
        await stop.value
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Disconnected")
    }

    func testMenuBarVoiceOverTextDuringAutoReconnect() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "JP")
        h.cli.setTunnel(running: false)
        await h.store.pollStatus()
        _ = await waitFor { h.sleeper.waitingCount == 1 }
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Reconnecting to Japan")
        XCTAssertEqual(h.store.menuBarLabelText, "…")

        h.store.handleNetworkChange(online: false)
        h.sleeper.releaseNext()
        _ = await waitFor { h.store.reconnectState == .waitingForNetwork(country: "JP") }
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Offline, will reconnect to Japan when the network is back")

        h.store.cancelAutoReconnect()
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Offline")
    }

    func testKillSwitchBlockingIsAnAlertInTheMenuBar() async {
        let h = makeHarness()
        h.cli.setRaw("status", #"{"ok": true, "running": false, "firewall": true, "stop_reason": "lost"}"#)
        await h.store.pollStatus()
        XCTAssertTrue(h.store.status.killSwitchBlocked)
        XCTAssertEqual(h.store.menuBarSymbolName, "exclamationmark.shield.fill")
        XCTAssertEqual(h.store.menuBarAccessibilityLabel, "FreeVPN, Internet blocked by the kill switch")
    }
}

final class SingleInstancePolicyTests: XCTestCase {
    func testHandsOffOnlyToAnotherLiveCopy() {
        typealias C = SingleInstancePolicy.Candidate
        let me: pid_t = 200
        XCTAssertNil(SingleInstancePolicy.instanceToHandOffTo(bundleIdentifier: "com.usproxy.freevpn", candidates: [C(pid: me)], currentPID: me))
        XCTAssertEqual(
            SingleInstancePolicy.instanceToHandOffTo(bundleIdentifier: "com.usproxy.freevpn", candidates: [C(pid: me), C(pid: 150)], currentPID: me),
            150
        )
        // `swift run` has no bundle: never hands off.
        XCTAssertNil(SingleInstancePolicy.instanceToHandOffTo(bundleIdentifier: nil, candidates: [C(pid: 150)], currentPID: me))
        XCTAssertNil(SingleInstancePolicy.instanceToHandOffTo(bundleIdentifier: "", candidates: [C(pid: 150)], currentPID: me))
        // Quit and relaunched while the exited copy is still listed: handing
        // off to it would leave no FreeVPN running at all.
        XCTAssertNil(SingleInstancePolicy.instanceToHandOffTo(
            bundleIdentifier: "com.usproxy.freevpn",
            candidates: [C(pid: 150, isTerminated: true), C(pid: me)],
            currentPID: me
        ))
        XCTAssertEqual(SingleInstancePolicy.instanceToHandOffTo(
            bundleIdentifier: "com.usproxy.freevpn",
            candidates: [C(pid: 150, isTerminated: true), C(pid: 160), C(pid: me)],
            currentPID: me
        ), 160)
    }
}
