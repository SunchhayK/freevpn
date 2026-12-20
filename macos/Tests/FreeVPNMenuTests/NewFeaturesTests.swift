import AppKit
import Carbon.HIToolbox
import Foundation
import XCTest
@testable import FreeVPNCore

// MARK: - Test Doubles

/// Scriptable `us-proxy` stand-in: tests flip `running` to simulate drops and
/// `failStarts` to make reconnect attempts fail.
final class ScriptedVPNCLI: CLIExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var running = false
    private var country = ""
    private var provider = ""
    private var requestedProvider = ""
    private var ip = ""
    private var pid = 100
    private var rotateCount = 0
    private var failStarts = false
    private var helperInstalled = true
    private var stopReason = ""
    private var calls: [[String]] = []

    /// `stopReason` is what `vpn.state` records for a deliberate stop; a crash
    /// leaves it empty.
    func setRunning(_ value: Bool, country: String = "US", ip: String = "198.51.100.10", stopReason: String = "") {
        lock.withLock {
            running = value
            self.stopReason = value ? "" : stopReason
            if value {
                self.country = country
                self.ip = ip
                provider = "vpngate"
                pid += 1
            }
        }
    }

    func setFailStarts(_ value: Bool) {
        lock.withLock { failStarts = value }
    }

    func setHelperInstalled(_ value: Bool) {
        lock.withLock { helperInstalled = value }
    }

    var recordedCalls: [[String]] {
        lock.withLock { calls }
    }

    var startCalls: [[String]] {
        recordedCalls.filter { $0.count > 1 && $0[1] == "start" }
    }

    func execute(arguments: [String]) async throws -> CLIOutput {
        let json: String = lock.withLock {
            calls.append(arguments)
            let command = arguments.count > 1 ? arguments[1] : ""
            switch command {
            case "start":
                if failStarts {
                    return #"{"ok": false, "running": false, "error": "No reachable servers"}"#
                }
                country = Self.value(after: "--country", in: arguments) ?? "US"
                requestedProvider = Self.value(after: "--provider", in: arguments) ?? ""
                provider = requestedProvider.isEmpty ? "vpngate" : requestedProvider
                running = true
                stopReason = ""
                pid += 1
                ip = country == "JP" ? "203.0.113.7" : "198.51.100.10"
                return statusLocked()
            case "stop":
                let was = running
                running = false
                stopReason = "stopped"
                return #"{"ok": true, "stopped": true, "was_running": \#(was), "firewall": false}"#
            case "rotate":
                rotateCount += 1
                ip = "198.51.100.\(50 + rotateCount)"
                return statusLocked()
            case "status":
                return statusLocked()
            case "helper":
                return #"{"ok": true, "installed": \#(helperInstalled), "up_to_date": \#(helperInstalled), "version": "4", "helper_path": "", "sudoers_path": ""}"#
            default:
                return #"{"ok": false, "error": "unsupported"}"#
            }
        }
        return CLIOutput(exitCode: 0, stdout: Data(json.utf8), stderr: Data())
    }

    private func statusLocked() -> String {
        let name = country == "JP" ? "Japan" : (country.isEmpty ? "" : "United States")
        return """
        {
          "ok": true,
          "running": \(running),
          "pid": \(running ? String(pid) : "null"),
          "country": "\(country)",
          "country_name": "\(name)",
          "provider": "\(provider)",
          "provider_name": "\(provider == "riseup" ? "RiseupVPN" : "VPNGate")",
          "server": "srv-\(country.lowercased())-\(pid)",
          "ip": "\(running ? ip : "")",
          "requested_provider": "\(requestedProvider)",
          "helper_installed": \(helperInstalled),
          "stop_reason": "\(running ? "" : stopReason)",
          "connected_at": \(running ? "1700000000.0" : "null")
        }
        """
    }

    private static func value(after flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }
}

@MainActor
final class RecordingNotifier: ConnectionNotifying {
    private(set) var events: [ConnectionEvent] = []
    func post(_ event: ConnectionEvent) { events.append(event) }
}

@MainActor
final class TestClock {
    var now = Date(timeIntervalSince1970: 1_800_000_000)
    func advance(_ seconds: TimeInterval) { now = now.addingTimeInterval(seconds) }
}

/// Records backoff delays. `blocking` makes each sleep wait until cancelled.
final class SleepRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [TimeInterval] = []
    let blocking: Bool

    init(blocking: Bool = false) {
        self.blocking = blocking
    }

    var delays: [TimeInterval] { lock.withLock { recorded } }

    var sleeper: VPNStore.Sleeper {
        { [self] seconds in
            lock.withLock { recorded.append(seconds) }
            if blocking {
                try await Task.sleep(for: .seconds(3600))
            }
        }
    }
}

/// Returns queued doctor results in order; the last one repeats.
final class SequencedCLI: CLIExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var outputs: [Result<CLIOutput, Error>]
    private(set) var callCount = 0

    init(_ outputs: [Result<CLIOutput, Error>]) {
        self.outputs = outputs
    }

    static func json(_ text: String, exitCode: Int32 = 0) -> Result<CLIOutput, Error> {
        .success(CLIOutput(exitCode: exitCode, stdout: Data(text.utf8), stderr: Data()))
    }

    static func failure(_ stderr: String, exitCode: Int32 = 2) -> Result<CLIOutput, Error> {
        .success(CLIOutput(exitCode: exitCode, stdout: Data(), stderr: Data(stderr.utf8)))
    }

    func execute(arguments: [String]) async throws -> CLIOutput {
        let next: Result<CLIOutput, Error> = lock.withLock {
            callCount += 1
            return outputs.count > 1 ? outputs.removeFirst() : outputs[0]
        }
        return try next.get()
    }
}

@MainActor
private func makeIsolatedDefaults() -> UserDefaults {
    let suiteName = "com.usproxy.freevpn.newfeatures.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defaults.removePersistentDomain(forName: suiteName)
    return defaults
}

@MainActor
private func waitUntil(
    timeout: TimeInterval = 3,
    _ condition: @MainActor () -> Bool
) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() > deadline { return false }
        try? await Task.sleep(for: .milliseconds(5))
    }
    return true
}

// MARK: - AppSettings

@MainActor
final class AppSettingsTests: XCTestCase {
    func testDefaultsWhenNothingStored() {
        let settings = AppSettings(defaults: makeIsolatedDefaults())
        XCTAssertNil(settings.defaultCountryCode)
        XCTAssertNil(settings.defaultProviderId)
        XCTAssertFalse(settings.autoConnectOnLaunch)
        XCTAssertTrue(settings.notificationsEnabled)
        XCTAssertTrue(settings.autoReconnectEnabled)
        XCTAssertTrue(settings.reconnectWhenNetworkReturns)
        XCTAssertEqual(settings.menuBarDisplayMode, .countryCode)
        XCTAssertEqual(settings.toggleHotKey, .defaultToggle)
    }

    func testValuesPersistAcrossInstances() {
        let defaults = makeIsolatedDefaults()
        let first = AppSettings(defaults: defaults)
        first.defaultCountryCode = "jp"
        first.defaultProviderId = "riseup"
        first.autoConnectOnLaunch = true
        first.notificationsEnabled = false
        first.autoReconnectEnabled = false
        first.reconnectWhenNetworkReturns = false
        first.menuBarDisplayMode = .ping
        first.toggleHotKey = HotKeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey | shiftKey))

        let second = AppSettings(defaults: defaults)
        XCTAssertEqual(second.defaultCountryCode, "JP", "country codes are stored uppercased")
        XCTAssertEqual(second.defaultProviderId, "riseup")
        XCTAssertTrue(second.autoConnectOnLaunch)
        XCTAssertFalse(second.notificationsEnabled)
        XCTAssertFalse(second.autoReconnectEnabled)
        XCTAssertFalse(second.reconnectWhenNetworkReturns)
        XCTAssertEqual(second.menuBarDisplayMode, .ping)
        XCTAssertEqual(second.toggleHotKey, HotKeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey | shiftKey)))
    }

    func testResettingOptionalValuesRemovesKeys() {
        let defaults = makeIsolatedDefaults()
        let settings = AppSettings(defaults: defaults)
        settings.defaultCountryCode = "US"
        settings.defaultProviderId = "vpngate"
        XCTAssertNotNil(defaults.string(forKey: AppSettings.Keys.defaultCountry))

        settings.defaultCountryCode = nil
        settings.defaultProviderId = ""
        XCTAssertNil(defaults.object(forKey: AppSettings.Keys.defaultCountry))
        XCTAssertNil(defaults.object(forKey: AppSettings.Keys.defaultProvider))

        let reloaded = AppSettings(defaults: defaults)
        XCTAssertNil(reloaded.defaultCountryCode)
        XCTAssertNil(reloaded.defaultProviderId)
    }

    func testClearedHotKeyStaysClearedInsteadOfFallingBackToDefault() {
        let defaults = makeIsolatedDefaults()
        let settings = AppSettings(defaults: defaults)
        settings.toggleHotKey = nil
        XCTAssertEqual(defaults.data(forKey: AppSettings.Keys.hotKey), Data())

        XCTAssertNil(AppSettings(defaults: defaults).toggleHotKey)
    }

    func testCorruptOrUnknownStoredValuesFallBack() {
        let defaults = makeIsolatedDefaults()
        defaults.set("sideways", forKey: AppSettings.Keys.menuBarMode)
        defaults.set("   ", forKey: AppSettings.Keys.defaultCountry)
        defaults.set(Data("not json".utf8), forKey: AppSettings.Keys.hotKey)

        let settings = AppSettings(defaults: defaults)
        XCTAssertEqual(settings.menuBarDisplayMode, .countryCode)
        XCTAssertNil(settings.defaultCountryCode)
        XCTAssertNil(settings.toggleHotKey)
    }

    func testMenuBarDisplayModeLabels() {
        XCTAssertNil(MenuBarDisplayMode.iconOnly.label(countryCode: "US", pingMs: 20))
        XCTAssertEqual(MenuBarDisplayMode.countryCode.label(countryCode: "US", pingMs: 20), "US")
        XCTAssertEqual(MenuBarDisplayMode.flag.label(countryCode: "US", pingMs: nil), "🇺🇸")
        XCTAssertEqual(MenuBarDisplayMode.ping.label(countryCode: "US", pingMs: 42), "42 ms")
        XCTAssertEqual(MenuBarDisplayMode.ping.label(countryCode: "US", pingMs: nil), "US")
        XCTAssertEqual(Set(MenuBarDisplayMode.allCases.map(\.title)).count, MenuBarDisplayMode.allCases.count)
    }
}

// MARK: - ConnectionHistory

@MainActor
final class ConnectionHistoryTests: XCTestCase {
    private let base = Date(timeIntervalSince1970: 1_800_000_000)

    private func session(
        _ code: String,
        start: TimeInterval,
        duration: TimeInterval,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        reason: ConnectionSession.EndReason = .user
    ) -> ConnectionSession {
        ConnectionSession(
            countryCode: code,
            startedAt: base.addingTimeInterval(start),
            endedAt: base.addingTimeInterval(start + duration),
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            endReason: reason
        )
    }

    private func tempFileURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("freevpn-history-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("history.json")
    }

    func testRecordInsertsNewestFirstAndSkipsSubSecondBlips() {
        let store = ConnectionHistoryStore(fileURL: nil)
        store.record(session("US", start: 0, duration: 60))
        store.record(session("JP", start: 100, duration: 30))
        store.record(session("DE", start: 200, duration: 0.4))

        XCTAssertEqual(store.sessions.map(\.countryCode), ["JP", "US"])
    }

    func testSessionNormalizesCodeAndClampsEndBeforeStart() {
        let s = ConnectionSession(
            countryCode: "ch",
            startedAt: base,
            endedAt: base.addingTimeInterval(-50),
            bytesIn: 10,
            bytesOut: 5
        )
        XCTAssertEqual(s.countryCode, "CH")
        XCTAssertEqual(s.duration, 0)
        XCTAssertEqual(s.totalBytes, 15)
    }

    func testHistoryIsCappedAtMaxSessions() {
        let store = ConnectionHistoryStore(fileURL: nil)
        let total = ConnectionHistoryStore.maxSessions + 7
        for idx in 0..<total {
            store.record(session("US", start: TimeInterval(idx * 10), duration: 5))
        }
        XCTAssertEqual(store.sessions.count, ConnectionHistoryStore.maxSessions)
        // The oldest entries are trimmed, the newest stays first.
        XCTAssertEqual(store.sessions.first?.startedAt, base.addingTimeInterval(TimeInterval((total - 1) * 10)))
        XCTAssertEqual(store.sessions.last?.startedAt, base.addingTimeInterval(70))
    }

    func testSummaryTotals() {
        let sessions = [
            session("US", start: 0, duration: 3600, bytesIn: 1_000, bytesOut: 100),
            session("JP", start: 4000, duration: 600, bytesIn: 500, bytesOut: 50, reason: .dropped),
            session("US", start: 5000, duration: 1200, bytesIn: 250, bytesOut: 25, reason: .rotated),
            session("JP", start: 7000, duration: 60, reason: .dropped),
        ]
        let summary = HistorySummary(sessions: sessions)
        XCTAssertEqual(summary.sessionCount, 4)
        XCTAssertEqual(summary.totalDuration, 5460)
        XCTAssertEqual(summary.totalBytesIn, 1_750)
        XCTAssertEqual(summary.totalBytesOut, 175)
        XCTAssertEqual(summary.dropCount, 2)
        XCTAssertEqual(summary.topCountryCode, "US")
    }

    func testSummaryTieBreaksAlphabeticallyAndHandlesEmpty() {
        let tie = HistorySummary(sessions: [
            session("US", start: 0, duration: 100),
            session("CA", start: 200, duration: 100),
        ])
        XCTAssertEqual(tie.topCountryCode, "CA")

        let empty = HistorySummary(sessions: [])
        XCTAssertEqual(empty.sessionCount, 0)
        XCTAssertNil(empty.topCountryCode)
    }

    func testClearEmptiesSessionsAndFile() throws {
        let url = tempFileURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = ConnectionHistoryStore(fileURL: url)
        store.record(session("US", start: 0, duration: 60))
        store.clear()

        XCTAssertTrue(store.sessions.isEmpty)
        XCTAssertTrue(ConnectionHistoryStore(fileURL: url).sessions.isEmpty)
    }

    func testJSONPersistenceRoundTrip() throws {
        let url = tempFileURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let original = ConnectionHistoryStore(fileURL: url)
        let first = ConnectionSession(
            countryCode: "US", countryName: "United States", provider: "vpngate", providerName: "VPNGate",
            server: "gw1", ip: "198.51.100.1", startedAt: base, endedAt: base.addingTimeInterval(90),
            bytesIn: 4_096, bytesOut: 1_024, endReason: .dropped
        )
        let second = session("JP", start: 200, duration: 30, reason: .switched)
        original.record(first)
        original.record(second)
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))

        let reloaded = ConnectionHistoryStore(fileURL: url)
        XCTAssertEqual(reloaded.sessions, [second, first])
    }

    func testLoadSortsNewestFirstAndToleratesCorruptFile() throws {
        let url = tempFileURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let older = session("US", start: 0, duration: 60)
        let newer = session("JP", start: 1000, duration: 60)
        try encoder.encode([older, newer]).write(to: url)
        XCTAssertEqual(ConnectionHistoryStore(fileURL: url).sessions.map(\.countryCode), ["JP", "US"])

        try Data("{ not json".utf8).write(to: url)
        XCTAssertTrue(ConnectionHistoryStore(fileURL: url).sessions.isEmpty)
    }

    func testActiveSessionFinishedCarriesSnapshotAndBytes() {
        var active = ActiveSession(
            snapshot: TunnelSnapshot(countryCode: "nl", countryName: "Netherlands", provider: "riseup", server: "gw", ip: "203.0.113.1"),
            startedAt: base
        )
        active.bytesIn = 300
        active.bytesOut = 30
        let done = active.finished(at: base.addingTimeInterval(45), reason: .rotated)
        XCTAssertEqual(done.countryCode, "NL")
        XCTAssertEqual(done.countryName, "Netherlands")
        XCTAssertEqual(done.provider, "riseup")
        XCTAssertEqual(done.ip, "203.0.113.1")
        XCTAssertEqual(done.duration, 45)
        XCTAssertEqual(done.bytesIn, 300)
        XCTAssertEqual(done.bytesOut, 30)
        XCTAssertEqual(done.endReason, .rotated)
    }

    func testHistoryViewHourFormatting() {
        XCTAssertEqual(HistoryView.formatHours(42), "42s")
        XCTAssertEqual(HistoryView.formatHours(125), "2m")
        XCTAssertEqual(HistoryView.formatHours(3 * 3600 + 5 * 60 + 9), "3h 5m")
        XCTAssertEqual(HistoryView.formatHours(-5), "0s")
    }
}

// MARK: - ConnectionEvents

final class ConnectionEventsTests: XCTestCase {
    private func status(
        running: Bool,
        country: String = "US",
        server: String = "gw1",
        ip: String = "198.51.100.1",
        pid: Int? = 10
    ) -> VPNStatusResponse {
        VPNStatusResponse(
            running: running,
            pid: running ? pid : nil,
            country: country,
            countryName: country == "JP" ? "Japan" : "United States",
            provider: "vpngate",
            providerName: "VPNGate",
            server: server,
            ip: running ? ip : ""
        )
    }

    func testDeliberateStopSeenByAPollIsADisconnectNotADrop() {
        let up = status(running: true)
        let before = TunnelSnapshot(status: up)
        let stopped = VPNStatusResponse(running: false, country: "US", stopReason: "stopped")
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: stopped, intent: .poll),
            .disconnected(before)
        )
        let switched = VPNStatusResponse(running: false, country: "US", stopReason: "switched")
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: switched, intent: .poll),
            .disconnected(before)
        )
        // No reason at all is a crash; "rollback" is a start that failed.
        let crashed = VPNStatusResponse(running: false, country: "US")
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: crashed, intent: .poll),
            .dropped(before)
        )
        let rolledBack = VPNStatusResponse(running: false, country: "US", stopReason: "rollback")
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: rolledBack, intent: .poll),
            .dropped(before)
        )
    }

    func testStopReasonDecodesFromTheStatusJSON() throws {
        let json = Data(#"{"ok": true, "running": false, "stop_reason": "stopped", "stopped_at": 1700000000.5}"#.utf8)
        let decoded = try JSONDecoder().decode(VPNStatusResponse.self, from: json)
        XCTAssertEqual(decoded.stopReason, "stopped")
        XCTAssertEqual(decoded.stoppedAt, 1_700_000_000.5)
        XCTAssertTrue(decoded.isDeliberateStop)
        let older = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "running": false}"#.utf8))
        XCTAssertEqual(older.stopReason, "")
        XCTAssertFalse(older.isDeliberateStop)
    }

    func testConnectedFromDown() {
        let event = ConnectionEventClassifier.classify(previous: status(running: false), current: status(running: true), intent: .connect)
        guard case .connected(let snap, let reconnected)? = event else {
            return XCTFail("expected .connected, got \(String(describing: event))")
        }
        XCTAssertEqual(snap.countryCode, "US")
        XCTAssertEqual(snap.ip, "198.51.100.1")
        XCTAssertFalse(reconnected)

        let viaReconnect = ConnectionEventClassifier.classify(
            previous: status(running: false), current: status(running: true), intent: .connect, reconnecting: true
        )
        XCTAssertEqual(viaReconnect, .connected(TunnelSnapshot(status: status(running: true)), reconnected: true))
    }

    func testUserDisconnectVersusDrop() {
        let up = status(running: true)
        let down = status(running: false)
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: down, intent: .disconnect),
            .disconnected(TunnelSnapshot(status: up))
        )
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: down, intent: .connect),
            .disconnected(TunnelSnapshot(status: up)),
            "a failed switch the user started is not a surprise drop"
        )
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: down, intent: .poll),
            .dropped(TunnelSnapshot(status: up))
        )
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: down, intent: .rotate),
            .dropped(TunnelSnapshot(status: up))
        )
    }

    func testRotateDetectsNewIPOrServerAndIgnoresNoop() {
        let before = status(running: true, ip: "198.51.100.1")
        let newIP = status(running: true, ip: "198.51.100.2")
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: before, current: newIP, intent: .rotate),
            .rotated(from: TunnelSnapshot(status: before), to: TunnelSnapshot(status: newIP))
        )
        let newServer = status(running: true, server: "gw2")
        XCTAssertNotNil(ConnectionEventClassifier.classify(previous: before, current: newServer, intent: .rotate))
        XCTAssertNil(ConnectionEventClassifier.classify(previous: before, current: before, intent: .rotate))
        // An unknown (empty) new IP is not a rotation by itself.
        let unknownIP = status(running: true, ip: "")
        XCTAssertNil(ConnectionEventClassifier.classify(previous: before, current: unknownIP, intent: .rotate))
    }

    func testCountrySwitchWhileConnected() {
        let us = status(running: true, country: "US")
        let jp = status(running: true, country: "JP", server: "gw-jp", ip: "203.0.113.7", pid: 11)
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: us, current: jp, intent: .connect),
            .connected(TunnelSnapshot(status: jp), reconnected: false)
        )
        XCTAssertNil(ConnectionEventClassifier.classify(previous: us, current: us, intent: .connect))
    }

    func testPollsWithoutChangesAreSilent() {
        let up = status(running: true)
        XCTAssertNil(ConnectionEventClassifier.classify(previous: up, current: up, intent: .poll))
        // Same OpenVPN process with other details (an exit lookup that failed
        // and left the country empty) is not a new tunnel.
        XCTAssertNil(ConnectionEventClassifier.classify(
            previous: up, current: status(running: true, country: ""), intent: .poll
        ))
        // A new process the app did not start (terminal switch, `vpn watch`)
        // is a new tunnel, so History closes the old session.
        let replaced = status(running: true, country: "JP", pid: 99)
        XCTAssertEqual(
            ConnectionEventClassifier.classify(previous: up, current: replaced, intent: .poll),
            .connected(TunnelSnapshot(status: replaced), reconnected: false)
        )
        XCTAssertNil(ConnectionEventClassifier.classify(previous: status(running: false), current: status(running: false), intent: .poll))
        XCTAssertNil(ConnectionEventClassifier.classify(previous: up, current: status(running: true, ip: "x"), intent: .disconnect))
    }

    func testTunnelSnapshotLabels() {
        XCTAssertEqual(TunnelSnapshot(countryCode: "us", countryName: "United States").countryLabel, "United States (US)")
        XCTAssertEqual(TunnelSnapshot(countryCode: "jp").countryLabel, "JP")
        XCTAssertEqual(TunnelSnapshot(countryCode: "", countryName: "Nowhere").countryLabel, "Nowhere")
        XCTAssertEqual(TunnelSnapshot(countryCode: "").countryLabel, "Unknown country")
    }

    func testReconnectPolicyBackoff() {
        let policy = ReconnectPolicy.standard
        XCTAssertEqual((0...4).map { policy.delay(beforeAttempt: $0) }, [nil, 2, 4, 8, nil])

        let capped = ReconnectPolicy(maxAttempts: 6, baseDelay: 5, multiplier: 3, maxDelay: 30)
        XCTAssertEqual((1...6).compactMap { capped.delay(beforeAttempt: $0) }, [5, 15, 30, 30, 30, 30])

        let clamped = ReconnectPolicy(maxAttempts: 0, baseDelay: -1, multiplier: 0.5, maxDelay: -10)
        XCTAssertEqual(clamped.maxAttempts, 1)
        XCTAssertEqual(clamped.baseDelay, 0)
        XCTAssertEqual(clamped.maxDelay, 0, "maxDelay is clamped against the clamped base, never negative")
        XCTAssertEqual(clamped.delay(beforeAttempt: 1), 0)
    }

    func testReconnectStateDescriptions() {
        XCTAssertFalse(ReconnectState.idle.isActive)
        XCTAssertNil(ReconnectState.idle.country)
        XCTAssertEqual(ReconnectState.idle.message, "")

        let waiting = ReconnectState.waiting(country: "US", attempt: 2, maxAttempts: 3, delay: 4)
        XCTAssertTrue(waiting.isActive)
        XCTAssertEqual(waiting.country, "US")
        XCTAssertTrue(waiting.message.contains("in 4 s"))
        XCTAssertTrue(waiting.message.contains("attempt 2 of 3"))

        XCTAssertTrue(ReconnectState.connecting(country: "JP", attempt: 1, maxAttempts: 3).isActive)
        XCTAssertTrue(ReconnectState.waitingForNetwork(country: "JP").isActive)

        let failed = ReconnectState.failed(country: "DE", attempts: 3)
        XCTAssertFalse(failed.isActive)
        XCTAssertEqual(failed.country, "DE")
        XCTAssertEqual(failed.message, "Could not reconnect to DE after 3 attempts.")
    }

    func testNotificationContentForEachEvent() {
        let snap = TunnelSnapshot(countryCode: "US", countryName: "United States", providerName: "VPNGate", ip: "198.51.100.1")
        let connected = NotificationContent.make(for: .connected(snap, reconnected: false))
        XCTAssertEqual(connected.title, "🇺🇸 Connected to United States (US)")
        XCTAssertEqual(connected.body, "Egress IP 198.51.100.1 · VPNGate")

        XCTAssertTrue(NotificationContent.make(for: .connected(snap, reconnected: true)).title.contains("Reconnected"))
        XCTAssertEqual(NotificationContent.make(for: .disconnected(snap)).title, "Disconnected")
        XCTAssertEqual(NotificationContent.make(for: .dropped(snap)).body, "Lost United States (US) (198.51.100.1).")

        let noIP = TunnelSnapshot(countryCode: "JP", provider: "riseup")
        XCTAssertEqual(NotificationContent.make(for: .rotated(from: snap, to: noIP)).body, "New egress IP pending · riseup")
        XCTAssertTrue(NotificationContent.make(for: .reconnectFailed(snap, attempts: 3)).body.contains("after 3 attempts"))
    }
}

// MARK: - Diagnostics

@MainActor
final class DiagnosticsTests: XCTestCase {
    private let goodReport = """
    {"ok": true, "checks": [
      {"id": "python", "label": "Python", "status": "pass", "detail": "3.12"},
      {"id": "helper", "label": "Helper", "status": "WARN", "detail": "outdated"}
    ]}
    """

    func testDoctorReportDecodesAndCounts() throws {
        let report = try JSONDecoder().decode(DoctorReport.self, from: Data(goodReport.utf8))
        XCTAssertTrue(report.ok)
        XCTAssertEqual(report.checks.map(\.id), ["python", "helper"])
        XCTAssertEqual(report.checks[1].status, .warn, "status is case-insensitive")
        XCTAssertEqual(report.count(.pass), 1)
        XCTAssertEqual(report.count(.warn), 1)
        XCTAssertEqual(report.count(.fail), 0)
    }

    func testDoctorCheckUnknownStatusAndMissingFields() throws {
        let json = """
        {"checks": [
          {"id": "dns", "status": "exploded"},
          {"id": "pf"},
          {"id": "openvpn", "label": "OpenVPN", "status": "fail", "detail": "missing", "hint": "Run 'brew install openvpn'."}
        ]}
        """
        let report = try JSONDecoder().decode(DoctorReport.self, from: Data(json.utf8))
        XCTAssertEqual(report.checks[0].status, .unknown)
        XCTAssertEqual(report.checks[0].label, "dns", "label falls back to id")
        XCTAssertEqual(report.checks[0].detail, "")
        XCTAssertEqual(report.checks[0].hint, "", "hint is optional")
        XCTAssertEqual(report.checks[2].hint, "Run 'brew install openvpn'.")
        XCTAssertTrue(DiagnosticsView.reportText(report).contains("missing (Run 'brew install openvpn'.)"), "Copy Report keeps the hint")
        XCTAssertEqual(report.checks[1].status, .unknown)
        XCTAssertEqual(report.checks[2].status, .fail)
        XCTAssertFalse(report.ok, "missing ok is derived from failing checks")

        let allPass = try JSONDecoder().decode(DoctorReport.self, from: Data(#"{"checks": [{"id": "a", "status": "pass"}]}"#.utf8))
        XCTAssertTrue(allPass.ok)
    }

    func testDoctorReportRequiresChecksAndIds() {
        XCTAssertThrowsError(try JSONDecoder().decode(DoctorReport.self, from: Data(#"{"ok": true}"#.utf8)))
        XCTAssertThrowsError(try JSONDecoder().decode(DoctorReport.self, from: Data(#"{"checks": [{"label": "x"}]}"#.utf8)))
    }

    func testDoctorReportEncodeRoundTrip() throws {
        let report = DoctorReport(ok: false, checks: [
            DoctorCheck(id: "a", label: "A", status: .pass, detail: "fine"),
            DoctorCheck(id: "b", label: "B", status: .fail),
        ])
        let decoded = try JSONDecoder().decode(DoctorReport.self, from: JSONEncoder().encode(report))
        XCTAssertEqual(decoded, report)
    }

    func testModelLoadsReport() async {
        let cli = SequencedCLI([SequencedCLI.json(goodReport)])
        let model = DiagnosticsModel(cli: cli)
        XCTAssertEqual(model.state, .idle)
        XCTAssertTrue(model.isAvailable)
        XCTAssertNil(model.lastRun)

        await model.run()

        guard case .loaded(let report) = model.state else {
            return XCTFail("expected loaded, got \(model.state)")
        }
        XCTAssertEqual(report.checks.count, 2)
        XCTAssertNotNil(model.lastRun)
        XCTAssertFalse(model.isLoading)
        XCTAssertTrue(model.isAvailable)
    }

    func testModelBecomesUnavailableWhenCommandIsUnsupported() async {
        let cli = SequencedCLI([SequencedCLI.failure("us-proxy: error: invalid choice: 'doctor'")])
        let model = DiagnosticsModel(cli: cli)

        await model.run()

        guard case .unavailable(let message) = model.state else {
            return XCTFail("expected unavailable, got \(model.state)")
        }
        XCTAssertTrue(message.contains("invalid choice"))
        XCTAssertFalse(model.isAvailable)
        XCTAssertNil(model.lastRun)
    }

    func testTransientFailureKeepsPreviousReport() async throws {
        let cli = SequencedCLI([
            SequencedCLI.json(goodReport),
            .failure(CLIError.executableNotFound("/nope")),
        ])
        let model = DiagnosticsModel(cli: cli)
        await model.run()
        let firstRun = try XCTUnwrap(model.lastRun)
        guard case .loaded(let before) = model.state else { return XCTFail("first run should load") }

        await model.run()

        XCTAssertEqual(model.state, .loaded(before))
        XCTAssertEqual(model.lastRun, firstRun, "a failed re-run does not bump the timestamp")
        XCTAssertTrue(model.isAvailable)
        XCTAssertEqual(cli.callCount, 2)
    }

    func testInvalidJSONShowsErrorInsteadOfHidingTab() async {
        let model = DiagnosticsModel(cli: SequencedCLI([SequencedCLI.json("not json at all")]))
        await model.run()
        guard case .failed(let message) = model.state else {
            return XCTFail("expected failed, got \(model.state)")
        }
        XCTAssertTrue(message.contains("Invalid JSON"))
        XCTAssertTrue(model.isAvailable, "only an unknown doctor command hides the tab")
    }

    func testSeedLoadsFixture() {
        let model = DiagnosticsModel(cli: SequencedCLI([SequencedCLI.json(goodReport)]))
        let report = DoctorReport(ok: true, checks: [DoctorCheck(id: "x", label: "X", status: .pass)])
        model.seed(report)
        XCTAssertEqual(model.state, .loaded(report))
        XCTAssertNotNil(model.lastRun)
    }
}

// MARK: - GlobalHotKey

@MainActor
final class HotKeyComboTests: XCTestCase {
    func testDefaultToggleDisplay() {
        XCTAssertEqual(HotKeyCombo.defaultToggle.displayString, "⌃⌥⌘V")
    }

    func testDisplayStringUsesMacMenuModifierOrder() {
        let all = HotKeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey | shiftKey | optionKey | controlKey))
        XCTAssertEqual(all.displayString, "⌃⌥⇧⌘K")
        XCTAssertEqual(HotKeyCombo(keyCode: UInt32(kVK_F5), modifiers: UInt32(cmdKey)).displayString, "⌘F5")
        XCTAssertEqual(HotKeyCombo(keyCode: UInt32(kVK_F12), modifiers: UInt32(optionKey)).displayString, "⌥F12")
        XCTAssertEqual(HotKeyCombo(keyCode: UInt32(kVK_Space), modifiers: UInt32(controlKey)).displayString, "⌃Space")
        XCTAssertEqual(HotKeyCombo(keyCode: 0xFFFF, modifiers: UInt32(cmdKey)).displayString, "⌘?")
    }

    func testParsingFromKeyEvent() throws {
        let combo = try XCTUnwrap(HotKeyCombo(keyCode: UInt16(kVK_ANSI_P), modifierFlags: [.command, .shift, .capsLock]))
        XCTAssertEqual(combo.keyCode, UInt32(kVK_ANSI_P))
        XCTAssertEqual(combo.modifiers, UInt32(cmdKey | shiftKey), "non-modifier flags such as caps lock are ignored")
        XCTAssertEqual(combo.displayString, "⇧⌘P")

        let control = try XCTUnwrap(HotKeyCombo(keyCode: UInt16(kVK_ANSI_1), modifierFlags: [.control, .option]))
        XCTAssertEqual(control.displayString, "⌃⌥1")
    }

    func testParsingRejectsBareOrShiftOnlyAndUnknownKeys() {
        XCTAssertNil(HotKeyCombo(keyCode: UInt16(kVK_ANSI_A), modifierFlags: []))
        XCTAssertNil(HotKeyCombo(keyCode: UInt16(kVK_ANSI_A), modifierFlags: [.shift]))
        XCTAssertNil(HotKeyCombo(keyCode: UInt16(kVK_Command), modifierFlags: [.command]))
        XCTAssertNil(HotKeyCombo(keyCode: 0x7F, modifierFlags: [.command]))
    }

    func testKeyNamesCoverLettersDigitsAndFunctionKeys() {
        XCTAssertEqual(HotKeyCombo.keyNames[UInt32(kVK_ANSI_Z)], "Z")
        XCTAssertEqual(HotKeyCombo.keyNames[UInt32(kVK_ANSI_0)], "0")
        XCTAssertEqual(HotKeyCombo.keyNames[UInt32(kVK_F1)], "F1")
        XCTAssertEqual(HotKeyCombo.keyNames[UInt32(kVK_F12)], "F12")
        XCTAssertEqual(HotKeyCombo.keyNames.values.filter { $0.hasPrefix("F") && $0.count > 1 }.count, 12)
    }

    func testEqualityAndCodableRoundTrip() throws {
        let a = HotKeyCombo(keyCode: 9, modifiers: UInt32(cmdKey))
        XCTAssertEqual(a, HotKeyCombo(keyCode: 9, modifiers: UInt32(cmdKey)))
        XCTAssertNotEqual(a, HotKeyCombo(keyCode: 9, modifiers: UInt32(optionKey)))
        XCTAssertNotEqual(a, HotKeyCombo(keyCode: 10, modifiers: UInt32(cmdKey)))

        let data = try JSONEncoder().encode(HotKeyCombo.defaultToggle)
        XCTAssertEqual(try JSONDecoder().decode(HotKeyCombo.self, from: data), .defaultToggle)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["keyCode", "modifiers"])
    }

    func testRegisteringNilIsANoopSuccess() {
        let hotKey = GlobalHotKey()
        XCTAssertTrue(hotKey.register(nil) {})
        XCTAssertNil(hotKey.registeredCombo)
        hotKey.unregister()
        XCTAssertNil(hotKey.registeredCombo)
    }
}

// MARK: - AppController

@MainActor
final class AppControllerTests: XCTestCase {
    private func makeController() -> AppController {
        let store = VPNStore(cli: ScriptedVPNCLI(), defaults: makeIsolatedDefaults(), isPreviewMode: true)
        return AppController(store: store, diagnostics: DiagnosticsModel(cli: SequencedCLI([SequencedCLI.json("{}")])))
    }

    func testInitInstallsOpenSettingsHandler() {
        let controller = makeController()
        XCTAssertNotNil(controller.store.openSettingsHandler)
        XCTAssertNil(controller.hotKeyError)
    }

    func testStoreOpenSettingsForwardsTab() {
        let store = VPNStore(cli: ScriptedVPNCLI(), defaults: makeIsolatedDefaults(), isPreviewMode: true)
        var opened: [SettingsTab] = []
        store.openSettingsHandler = { opened.append($0) }
        store.openSettings(.history)
        store.openSettings()
        XCTAssertEqual(opened, [.history, .general])
    }

    func testStartIsIdempotentAndInertInPreviewMode() {
        let controller = makeController()
        controller.start()
        controller.start()
        controller.setHotKeySuspended(true)
        controller.setHotKeySuspended(true)
        controller.setHotKeySuspended(false)
        XCTAssertNil(controller.hotKeyError)
        XCTAssertEqual(controller.store.reconnectState, .idle)
        XCTAssertTrue(controller.store.networkOnline)
    }

    func testSettingsTabMetadata() {
        XCTAssertEqual(SettingsTab.allCases.count, 5)
        XCTAssertEqual(Set(SettingsTab.allCases.map(\.title)).count, 5)
        XCTAssertEqual(Set(SettingsTab.allCases.map(\.symbolName)).count, 5)
        XCTAssertEqual(SettingsNavigation().tab, .general)
        XCTAssertEqual(SettingsNavigation(tab: .diagnostics).tab, .diagnostics)
    }
}

// MARK: - VPNStore: banner, history, auto-reconnect

@MainActor
final class VPNStoreNewFeaturesTests: XCTestCase {
    private struct Harness {
        let store: VPNStore
        let cli: ScriptedVPNCLI
        let notifier: RecordingNotifier
        let history: ConnectionHistoryStore
        let clock: TestClock
        let sleeps: SleepRecorder
    }

    func testStopFromOutsideTheAppIsNotTreatedAsADrop() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(120)
        // `./us-proxy vpn stop` in a terminal records why the tunnel went down.
        h.cli.setRunning(false, stopReason: "stopped")
        await h.store.refreshStatus(checkEgress: false)

        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.cli.startCalls.count, 1, "no reconnect may undo a deliberate stop")
        XCTAssertTrue(h.history.sessions.contains { $0.endReason == .user })
        XCTAssertFalse(h.history.sessions.contains { $0.endReason == .dropped })
        XCTAssertTrue(h.notifier.events.contains { if case .disconnected = $0 { return true }; return false })
        XCTAssertFalse(h.notifier.events.contains { if case .dropped = $0 { return true }; return false })
    }

    func testCrashWithoutAStopReasonStillCountsAsADrop() async {
        let h = makeHarness()
        await connectThenDrop(h)
        XCTAssertTrue(h.history.sessions.contains { $0.endReason == .dropped })
        let reconnected = await waitUntil { h.cli.startCalls.count == 2 && h.store.status.running }
        XCTAssertTrue(reconnected, "a crash still gets the auto-reconnect; state: \(h.store.reconnectState)")
    }

    func testDropWithoutTheHelperExplainsInsteadOfPromptingForAPassword() async {
        let h = makeHarness()
        h.cli.setHelperInstalled(false)
        await connectThenDrop(h)

        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.store.droppedWithoutHelper, "US")
        XCTAssertEqual(h.cli.startCalls.count, 1, "an unattended reconnect would be a password dialog")
        h.store.dismissDroppedWithoutHelper()
        XCTAssertNil(h.store.droppedWithoutHelper)
    }

    private func makeHarness(
        blockingSleeps: Bool = false,
        configure: (AppSettings) -> Void = { _ in }
    ) -> Harness {
        let defaults = makeIsolatedDefaults()
        let settings = AppSettings(defaults: defaults)
        configure(settings)
        let cli = ScriptedVPNCLI()
        let notifier = RecordingNotifier()
        let history = ConnectionHistoryStore(fileURL: nil)
        let clock = TestClock()
        let sleeps = SleepRecorder(blocking: blockingSleeps)
        let store = VPNStore(
            cli: cli,
            defaults: defaults,
            isPreviewMode: true,
            settings: settings,
            history: history,
            notifier: notifier,
            reconnectPolicy: .standard,
            sleeper: sleeps.sleeper,
            clock: { clock.now }
        )
        return Harness(store: store, cli: cli, notifier: notifier, history: history, clock: clock, sleeps: sleeps)
    }

    /// Connects to `country`, lets `seconds` pass, then makes the tunnel die
    /// and polls so the store sees the drop.
    private func connectThenDrop(_ h: Harness, country: String = "US", provider: String? = nil, after seconds: TimeInterval = 300) async {
        await h.store.connect(countryCode: country, providerId: provider, serverId: nil)
        XCTAssertTrue(h.store.status.running)
        h.clock.advance(seconds)
        h.cli.setRunning(false)
        await h.store.refreshStatus(checkEgress: false)
    }

    func testConnectStartsSessionAndNotifies() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)

        XCTAssertEqual(h.store.phase, .connected)
        XCTAssertEqual(h.store.activeSession?.snapshot.countryCode, "US")
        XCTAssertEqual(h.store.activeSession?.startedAt, h.clock.now)
        XCTAssertTrue(h.history.sessions.isEmpty)
        guard case .connected(let snap, let reconnected)? = h.notifier.events.last else {
            return XCTFail("expected connected event, got \(h.notifier.events)")
        }
        XCTAssertEqual(snap.countryCode, "US")
        XCTAssertFalse(reconnected)
    }

    func testUserDisconnectRecordsUserSession() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(120)
        await h.store.disconnect()

        XCTAssertFalse(h.store.status.running)
        XCTAssertNil(h.store.activeSession)
        XCTAssertEqual(h.history.sessions.count, 1)
        XCTAssertEqual(h.history.sessions.first?.endReason, .user)
        XCTAssertEqual(h.history.sessions.first?.duration, 120)
        XCTAssertEqual(h.history.sessions.first?.countryCode, "US")
        guard case .disconnected? = h.notifier.events.last else {
            return XCTFail("expected disconnected event, got \(h.notifier.events)")
        }
        XCTAssertEqual(h.store.reconnectState, .idle)
    }

    func testCountrySwitchRecordsSwitchedSession() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(60)
        await h.store.connect(countryCode: "JP", providerId: nil, serverId: nil)

        XCTAssertEqual(h.history.sessions.map(\.endReason), [.switched])
        XCTAssertEqual(h.history.sessions.first?.countryCode, "US")
        XCTAssertEqual(h.store.activeSession?.snapshot.countryCode, "JP")
        XCTAssertEqual(h.notifier.events.count, 2)
        guard case .connected(let snap, _)? = h.notifier.events.last else { return XCTFail("expected connected") }
        XCTAssertEqual(snap.countryCode, "JP")
    }

    func testRotateRecordsRotatedSession() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(30)
        await h.store.rotate()

        XCTAssertEqual(h.history.sessions.map(\.endReason), [.rotated])
        guard case .rotated(let from, let to)? = h.notifier.events.last else {
            return XCTFail("expected rotated event, got \(h.notifier.events)")
        }
        XCTAssertNotEqual(from.ip, to.ip)
        XCTAssertEqual(h.store.activeSession?.snapshot.ip, to.ip)
    }

    func testFirstPollAdoptsRunningTunnelSilently() async {
        let h = makeHarness()
        h.cli.setRunning(true, country: "JP")
        await h.store.refreshStatus(checkEgress: false)

        XCTAssertEqual(h.store.activeSession?.snapshot.countryCode, "JP")
        XCTAssertEqual(h.store.activeSession?.startedAt, Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertTrue(h.notifier.events.isEmpty)
        XCTAssertTrue(h.history.sessions.isEmpty)
    }

    func testNotificationsDisabledSuppressesEventsButKeepsHistory() async {
        let h = makeHarness { $0.notificationsEnabled = false }
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(10)
        await h.store.disconnect()

        XCTAssertTrue(h.notifier.events.isEmpty)
        XCTAssertEqual(h.history.sessions.count, 1)
    }

    func testDropWithAutoReconnectDisabledOnlyRecordsAndNotifies() async {
        let h = makeHarness { $0.autoReconnectEnabled = false }
        await connectThenDrop(h)

        XCTAssertEqual(h.history.sessions.map(\.endReason), [.dropped])
        XCTAssertEqual(h.history.sessions.first?.duration, 300)
        guard case .dropped(let snap)? = h.notifier.events.last else {
            return XCTFail("expected dropped event, got \(h.notifier.events)")
        }
        XCTAssertEqual(snap.countryCode, "US")
        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.cli.startCalls.count, 1)
        XCTAssertTrue(h.sleeps.delays.isEmpty)
    }

    func testDropAutoReconnectsToSameCountry() async {
        let h = makeHarness()
        await connectThenDrop(h, country: "JP")

        let reconnected = await waitUntil { h.store.status.running && h.store.reconnectState == .idle }
        XCTAssertTrue(reconnected, "state: \(h.store.reconnectState)")
        XCTAssertEqual(h.sleeps.delays, [2])
        XCTAssertEqual(h.cli.startCalls.count, 2)
        let retry = h.cli.startCalls.last
        XCTAssertEqual(retry?[3], "JP")
        XCTAssertFalse(retry?.contains("--provider") ?? true, "auto-routed tunnels reconnect in auto mode")
        guard case .connected(let snap, let wasReconnect)? = h.notifier.events.last else {
            return XCTFail("expected reconnected event, got \(h.notifier.events)")
        }
        XCTAssertEqual(snap.countryCode, "JP")
        XCTAssertTrue(wasReconnect)
        XCTAssertEqual(h.history.sessions.first?.endReason, .dropped)
        XCTAssertEqual(h.store.activeSession?.snapshot.countryCode, "JP")
    }

    func testReconnectKeepsPinnedProvider() async {
        let h = makeHarness()
        await connectThenDrop(h, provider: "riseup")

        let done = await waitUntil { h.cli.startCalls.count == 2 && h.store.reconnectState == .idle }
        XCTAssertTrue(done)
        let retry = h.cli.startCalls.last ?? []
        let idx = retry.firstIndex(of: "--provider")
        XCTAssertNotNil(idx)
        XCTAssertEqual(idx.map { retry[$0 + 1] }, "riseup")
    }

    func testReconnectGivesUpAfterMaxAttempts() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.cli.setFailStarts(true)
        h.cli.setRunning(false)
        await h.store.refreshStatus(checkEgress: false)

        let failed = await waitUntil { h.store.reconnectState == .failed(country: "US", attempts: 3) }
        XCTAssertTrue(failed, "state: \(h.store.reconnectState)")
        XCTAssertEqual(h.sleeps.delays, [2, 4, 8])
        XCTAssertEqual(h.cli.startCalls.count, 4)
        XCTAssertFalse(h.store.status.running)
        guard case .reconnectFailed(let snap, let attempts)? = h.notifier.events.last else {
            return XCTFail("expected reconnectFailed, got \(h.notifier.events)")
        }
        XCTAssertEqual(snap.countryCode, "US")
        XCTAssertEqual(attempts, 3)

        h.store.dismissReconnectFailure()
        XCTAssertEqual(h.store.reconnectState, .idle)
    }

    func testCancelAutoReconnectWhileWaiting() async {
        let h = makeHarness(blockingSleeps: true)
        await connectThenDrop(h)

        let waiting = await waitUntil {
            h.store.reconnectState == .waiting(country: "US", attempt: 1, maxAttempts: 3, delay: 2)
        }
        XCTAssertTrue(waiting, "state: \(h.store.reconnectState)")
        XCTAssertTrue(h.store.reconnectState.isActive)
        XCTAssertEqual(h.store.menuBarLabelText, "…")

        h.store.cancelAutoReconnect()
        XCTAssertEqual(h.store.reconnectState, .idle)
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.cli.startCalls.count, 1, "cancelled retries never call start")
    }

    func testTogglePowerWhileReconnectWaitsCancelsInsteadOfConnecting() async {
        let h = makeHarness(blockingSleeps: true)
        await connectThenDrop(h)
        _ = await waitUntil { h.store.reconnectState.isActive }

        await h.store.toggleConnection()

        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertFalse(h.store.status.running)
        XCTAssertEqual(h.cli.startCalls.count, 1)
    }

    func testManualConnectCancelsPendingReconnect() async {
        let h = makeHarness(blockingSleeps: true)
        await connectThenDrop(h)
        _ = await waitUntil { h.store.reconnectState.isActive }

        await h.store.connect(countryCode: "JP", providerId: nil, serverId: nil)

        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.store.status.country, "JP")
    }

    func testDropWhileOfflineWaitsForNetworkThenReconnects() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.store.handleNetworkChange(online: false)
        XCTAssertFalse(h.store.networkOnline)
        h.cli.setRunning(false)
        await h.store.refreshStatus(checkEgress: false)

        XCTAssertEqual(h.store.reconnectState, .waitingForNetwork(country: "US"))
        XCTAssertTrue(h.sleeps.delays.isEmpty)
        XCTAssertEqual(h.store.menuBarLabelText, "…")

        h.store.handleNetworkChange(online: true)
        let reconnected = await waitUntil { h.store.status.running && h.store.reconnectState == .idle }
        XCTAssertTrue(reconnected, "state: \(h.store.reconnectState)")
        XCTAssertEqual(h.cli.startCalls.count, 2)
    }

    func testOfflineDropWithoutNetworkReturnReconnectPromisesNothing() async {
        let h = makeHarness { $0.reconnectWhenNetworkReturns = false }
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.store.handleNetworkChange(online: false)
        h.cli.setRunning(false)
        await h.store.refreshStatus(checkEgress: false)
        // "Will reconnect when the network is back" would be a promise the
        // app does not keep with this setting off.
        XCTAssertEqual(h.store.reconnectState, .idle)

        h.store.handleNetworkChange(online: true)

        XCTAssertEqual(h.store.reconnectState, .idle)
        try? await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(h.cli.startCalls.count, 1)
    }

    func testOfflineDropWithBothReconnectSettingsOffStaysIdle() async {
        let h = makeHarness {
            $0.autoReconnectEnabled = false
            $0.reconnectWhenNetworkReturns = false
        }
        await h.store.connect(countryCode: "US", providerId: nil, serverId: nil)
        h.clock.advance(90)
        h.store.handleNetworkChange(online: false)
        h.cli.setRunning(false)
        await h.store.refreshStatus(checkEgress: false)

        XCTAssertEqual(h.store.reconnectState, .idle)
        XCTAssertEqual(h.history.sessions.first?.endReason, .dropped)
    }

    func testNetworkChangeIgnoresRepeatsAndOfflineLabel() {
        let h = makeHarness()
        XCTAssertTrue(h.store.networkOnline)
        XCTAssertNil(h.store.menuBarLabelText)

        h.store.handleNetworkChange(online: false)
        h.store.handleNetworkChange(online: false)
        XCTAssertFalse(h.store.networkOnline)
        XCTAssertEqual(h.store.menuBarLabelText, "Offline")

        h.store.handleNetworkChange(online: true)
        XCTAssertTrue(h.store.networkOnline)
        XCTAssertNil(h.store.menuBarLabelText)
    }

    func testMenuBarLabelFollowsDisplayMode() async {
        let h = makeHarness()
        await h.store.connect(countryCode: "JP", providerId: nil, serverId: nil)
        h.store.barSpeedEnabled = false

        h.store.settings.menuBarDisplayMode = .countryCode
        XCTAssertEqual(h.store.menuBarLabelText, "JP")
        h.store.settings.menuBarDisplayMode = .flag
        XCTAssertEqual(h.store.menuBarLabelText, "🇯🇵")
        h.store.settings.menuBarDisplayMode = .iconOnly
        XCTAssertNil(h.store.menuBarLabelText)

        h.store.barSpeedEnabled = true
        let speedOnly = h.store.menuBarLabelText ?? ""
        XCTAssertTrue(speedOnly.hasPrefix("↓"), speedOnly)
        h.store.settings.menuBarDisplayMode = .countryCode
        XCTAssertTrue((h.store.menuBarLabelText ?? "").hasPrefix("JP ↓"))
    }

    func testSettingsChangesRepublishThroughStore() {
        let h = makeHarness()
        var fired = 0
        let token = h.store.objectWillChange.sink { fired += 1 }
        h.store.settings.menuBarDisplayMode = .ping
        token.cancel()
        XCTAssertGreaterThan(fired, 0)
    }

    func testLaunchActionsApplyDefaultsAndAutoConnectOnce() async {
        let h = makeHarness {
            $0.defaultCountryCode = "JP"
            $0.defaultProviderId = "riseup"
            $0.autoConnectOnLaunch = true
        }
        // Launch order: the first status load (which says whether the helper
        // is installed) comes before the launch actions.
        await h.store.loadInitialData()
        await h.store.performLaunchActions()

        XCTAssertEqual(h.store.selectedCountryCode, "JP")
        XCTAssertEqual(h.store.selectedProviderId, "riseup")
        XCTAssertTrue(h.store.status.running)
        XCTAssertEqual(h.cli.startCalls.count, 1)
        XCTAssertEqual(h.cli.startCalls.first?[3], "JP")

        await h.store.disconnect()
        await h.store.performLaunchActions()
        XCTAssertEqual(h.cli.startCalls.count, 1, "launch actions run once per launch")
    }

    func testAutoConnectOnLaunchWaitsForTheHelper() async {
        let h = makeHarness {
            $0.defaultCountryCode = "JP"
            $0.autoConnectOnLaunch = true
        }
        h.cli.setHelperInstalled(false)
        await h.store.loadInitialData()
        await h.store.performLaunchActions()

        // Connecting now would put a password dialog on the login screen.
        XCTAssertEqual(h.store.selectedCountryCode, "JP")
        XCTAssertFalse(h.store.status.running)
        XCTAssertEqual(h.cli.startCalls.count, 0)
    }

    func testLaunchActionsSkipWhenTunnelAlreadyRunning() async {
        let h = makeHarness {
            $0.defaultCountryCode = "JP"
            $0.autoConnectOnLaunch = true
        }
        h.cli.setRunning(true, country: "US")
        await h.store.refreshStatus(checkEgress: false)
        await h.store.performLaunchActions()

        XCTAssertEqual(h.store.selectedCountryCode, "US")
        XCTAssertTrue(h.cli.startCalls.isEmpty)
    }

    func testLaunchActionsWithoutAutoConnectOnlySelect() async {
        let h = makeHarness { $0.defaultCountryCode = "JP" }
        await h.store.performLaunchActions()
        XCTAssertEqual(h.store.selectedCountryCode, "JP")
        XCTAssertFalse(h.store.status.running)
        XCTAssertTrue(h.cli.startCalls.isEmpty)
    }

    func testPreviewStoresDefaultToInMemoryHistoryAndSafeNotifier() {
        let store = VPNStore(cli: ScriptedVPNCLI(), defaults: makeIsolatedDefaults(), isPreviewMode: true)
        XCTAssertNil(store.history.fileURL)
        XCTAssertEqual(store.reconnectPolicy, .standard)
        store.startPolling()
        XCTAssertTrue(store.networkOnline)
        store.stopPolling()
    }
}
