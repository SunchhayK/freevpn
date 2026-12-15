import Foundation
import XCTest
@testable import FreeVPNCore

actor MockCLIState {
    var recordedArgs: [[String]] = []
    var running = false
    var firewall = false
    var country = ""
    var countryName = ""
    var provider = ""
    var providerName = ""
    var requestedProvider = ""
    var ip = ""
    var serverId = ""
    var rotateCount = 0
    var helperInstalled = false
    var helperUpToDate = false
    /// Artificial latency for `vpn start`, so tests can act mid-connect.
    var startDelayNanos: UInt64 = 0
    /// Artificial latency for `vpn speedtest`, so a switch can land mid-test.
    var speedTestDelayNanos: UInt64 = 0
    /// Artificial latency for `vpn status` after the answer is formed, so a
    /// stale answer can arrive after a transition began.
    var statusDelayNanos: UInt64 = 0
    /// Newer CLIs embed `vpn status --no-egress --json` in `vpn stop --json`.
    var embedStatusInStop = false

    func setEmbedStatusInStop(_ embed: Bool) {
        embedStatusInStop = embed
    }

    func setStatusDelay(nanos: UInt64) {
        statusDelayNanos = nanos
    }

    func setStartDelay(nanos: UInt64) {
        startDelayNanos = nanos
    }

    func setSpeedTestDelay(nanos: UInt64) {
        speedTestDelayNanos = nanos
    }

    func setHelperState(installed: Bool, upToDate: Bool) {
        helperInstalled = installed
        helperUpToDate = upToDate
    }

    func record(_ args: [String]) {
        recordedArgs.append(args)
    }

    func handle(_ args: [String]) -> Data {
        record(args)
        guard args.count >= 2, args[0] == "vpn" else {
            return Data("{\"ok\":false,\"error\":\"bad args\"}".utf8)
        }
        switch args[1] {
        case "providers":
            return Data("""
            {
              "ok": true,
              "providers": [
                {"id": "vpngate", "name": "VPNGate", "description": "Relay", "requires_auth": false, "available": true, "server_count": 30, "country_count": 10, "error": null},
                {"id": "riseup", "name": "RiseupVPN", "description": "EIP", "requires_auth": false, "available": true, "server_count": 8, "country_count": 4, "error": null}
              ]
            }
            """.utf8)
        case "countries":
            return Data("""
            {
              "ok": true,
              "countries": [
                {"code": "US", "name": "United States", "region": "Americas", "servers": 20, "providers": ["vpngate", "riseup"], "best_ping_ms": 25, "best_speed_mbps": 100.0},
                {"code": "JP", "name": "Japan", "region": "Asia-Pacific", "servers": 18, "providers": ["vpngate"], "best_ping_ms": 95, "best_speed_mbps": 140.0}
              ],
              "providers_queried": ["vpngate", "riseup"],
              "provider_errors": {}
            }
            """.utf8)
        case "list":
            let cc = value(after: "--country", in: args) ?? "US"
            let prov = value(after: "--provider", in: args) ?? "vpngate"
            let provName = prov == "riseup" ? "RiseupVPN" : "VPNGate"
            let probed = args.contains("--probe")
            let measured = probed ? ", \"measured_ping_ms\": 30, \"reachable\": true" : ""
            let providersField: String
            if probed {
                if let explicitProv = value(after: "--provider", in: args) {
                    let display = explicitProv == "riseup" ? "RiseupVPN" : "VPNGate"
                    let ping = explicitProv == "riseup" ? 18 : 30
                    providersField = """
                      "providers": [
                        {"id": "\(explicitProv)", "name": "\(display)", "servers": 4, "best_ping_ms": \(ping), "measured_ping_ms": \(ping), "reachable": true}
                      ],
                    """
                } else {
                    providersField = """
                      "providers": [
                        {"id": "riseup", "name": "RiseupVPN", "servers": 4, "best_ping_ms": 22, "measured_ping_ms": 22, "reachable": true},
                        {"id": "vpngate", "name": "VPNGate", "servers": 12, "best_ping_ms": 30, "measured_ping_ms": 30, "reachable": true}
                      ],
                    """
                }
            } else {
                providersField = ""
            }
            return Data("""
            {
              "ok": true,
              "country": "\(cc)",
              "country_name": "\(cc == "JP" ? "Japan" : "United States")",
              \(providersField)
              "servers": [
                {
                  "id": "srv-\(cc.lowercased())-\(prov)-1",
                  "provider": "\(prov)",
                  "provider_name": "\(provName)",
                  "hostname": "node1.\(prov).\(cc.lowercased()).opengw.net",
                  "ip": "198.51.100.11",
                  "port": 1194,
                  "proto": "udp",
                  "country_code": "\(cc)",
                  "country_name": "\(cc == "JP" ? "Japan" : "United States")",
                  "city": "Metro",
                  "score": 9000,
                  "ping_ms": 30,
                  "speed_mbps": 90.0,
                  "sessions": 5,
                  "uptime": 3600\(measured)
                }
              ]
            }
            """.utf8)
        case "start":
            let cc = value(after: "--country", in: args) ?? "US"
            let prov = value(after: "--provider", in: args) ?? "vpngate"
            let noKS = args.contains("--no-killswitch")
            running = true
            firewall = !noKS
            country = cc
            countryName = cc == "JP" ? "Japan" : "United States"
            provider = prov
            providerName = prov == "riseup" ? "RiseupVPN" : "VPNGate"
            requestedProvider = value(after: "--provider", in: args) ?? ""
            serverId = value(after: "--server-id", in: args) ?? "auto"
            ip = cc == "JP" ? "203.0.113.77" : "198.51.100.42"
            return statusJSON(started: true)
        case "stop":
            let was = running
            running = false
            firewall = false
            let embedded = embedStatusInStop
                ? ", \"status\": " + String(decoding: statusJSON(started: nil, omitEgressIP: true), as: UTF8.self)
                : ""
            return Data("""
            {"ok": true, "stopped": true, "was_running": \(was), "firewall": false, "error": null\(embedded)}
            """.utf8)
        case "rotate":
            rotateCount += 1
            ip = "198.51.100.\(50 + rotateCount)"
            return statusJSON(started: nil)
        case "speedtest":
            return Data("""
            {"ok": true, "download_mbps": 88.5, "latency_ms": 27.1, "ip": "198.51.100.42", "country_code": "US", "error": null}
            """.utf8)
        case "status":
            let noEgress = args.contains("--no-egress")
            return statusJSON(started: nil, omitEgressIP: noEgress)
        case "helper":
            let sub = args.count > 2 ? args[2] : "status"
            switch sub {
            case "install":
                helperInstalled = true
                helperUpToDate = true
            case "uninstall":
                helperInstalled = false
                helperUpToDate = false
            default:
                break
            }
            return Data("""
            {
              "ok": true,
              "installed": \(helperInstalled),
              "up_to_date": \(helperUpToDate),
              "version": "2.3.0",
              "helper_path": "/usr/local/libexec/us-proxy-helper",
              "sudoers_path": "/etc/sudoers.d/us-proxy",
              "error": null
            }
            """.utf8)
        default:
            return Data("{\"ok\":false,\"error\":\"unknown\"}".utf8)
        }
    }

    private func value(after flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
        return args[idx + 1]
    }

    private func statusJSON(started: Bool?, omitEgressIP: Bool = false) -> Data {
        let startedField = started.map { ", \"started\": \($0)" } ?? ""
        let egressLabel = running ? (omitEgressIP ? "UNKNOWN" : country) : "DOWN"
        let reportedIP = omitEgressIP ? "" : ip
        let reportedCity = omitEgressIP ? "" : "Test City"
        return Data("""
        {
          "ok": true,
          "running": \(running),
          "pid": \(running ? "9999" : "null"),
          "country": "\(country)",
          "country_name": "\(countryName)",
          "provider": "\(provider)",
          "provider_name": "\(providerName)",
          "server": "\(ip):1194",
          "remote": "\(ip)",
          "hostname": "vpn.test.net",
          "ip": "\(reportedIP)",
          "city": "\(reportedCity)",
          "egress": "\(egressLabel)",
          "firewall": \(firewall),
          "dns": "1.1.1.1",
          "tunnel_if": "utun99",
          "connected_at": \(running ? "1700000000.0" : "null"),
          "ping_ms": \(running ? "25" : "null"),
          "speed_mbps": \(running ? "95.0" : "null"),
          "bytes_in": 1000,
          "bytes_out": 500,
          "servers": [],
          "helper_installed": \(helperInstalled),
          "requested_provider": "\(requestedProvider)",
          "auto_provider": \(requestedProvider.isEmpty),
          "error": null\(startedField)
        }
        """.utf8)
    }
}

final class MockCLIExecutor: CLIExecuting {
    let state = MockCLIState()

    func execute(arguments: [String]) async throws -> CLIOutput {
        if arguments.prefix(2) == ["vpn", "start"] {
            let delay = await state.startDelayNanos
            if delay > 0 { try? await Task.sleep(nanoseconds: delay) }
        }
        if arguments.prefix(2) == ["vpn", "speedtest"] {
            let delay = await state.speedTestDelayNanos
            if delay > 0 { try? await Task.sleep(nanoseconds: delay) }
        }
        let statusDelay = arguments.prefix(2) == ["vpn", "status"] ? await state.statusDelayNanos : 0
        let data = await state.handle(arguments)
        if statusDelay > 0 { try? await Task.sleep(nanoseconds: statusDelay) }
        return CLIOutput(exitCode: 0, stdout: data, stderr: Data())
    }
}

@MainActor
final class VPNStoreTests: XCTestCase {
    private func makeIsolatedDefaults() -> UserDefaults {
        let suiteName = "com.usproxy.freevpn.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        return defaults
    }

    func testInitialLoadPopulatesProvidersCountriesAndStatus() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.loadInitialData()

        XCTAssertEqual(store.providers.count, 2)
        XCTAssertEqual(store.countries.count, 2)
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
    }

    func testASecondConnectWhileOneIsRunningIsIgnored() async {
        let cli = MockCLIExecutor()
        await cli.state.setStartDelay(nanos: 300_000_000)
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()

        let first = Task { await store.connect(countryCode: "US") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(store.phase, .connecting)
        await store.connect(countryCode: "JP")  // ignored: one connect at a time
        await first.value

        let starts = await cli.state.recordedArgs.filter { $0.prefix(2) == ["vpn", "start"] }
        XCTAssertEqual(starts.count, 1)
        XCTAssertEqual(store.status.country, "US")
        XCTAssertEqual(store.phase, .connected)
    }

    func testAStatusAnswerFromBeforeAConnectCannotFlipThePhaseBack() async {
        let cli = MockCLIExecutor()
        await cli.state.setStatusDelay(nanos: 300_000_000)
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        let stalePoll = Task { await store.refreshStatus(checkEgress: false) }  // answers "not running", late
        try? await Task.sleep(nanoseconds: 50_000_000)
        await cli.state.setStatusDelay(nanos: 0)
        await store.connect(countryCode: "US")
        XCTAssertEqual(store.phase, .connected)

        await stalePoll.value
        XCTAssertEqual(store.phase, .connected, "a status requested before the connect must not resurrect the power button")
        XCTAssertTrue(store.status.running)
    }

    func testBackgroundPollFailuresStayQuiet() async {
        struct FailingCLI: CLIExecuting {
            func execute(arguments: [String]) async throws -> CLIOutput {
                throw CLIError.nonZeroExit(code: 1, message: "boom")
            }
        }
        let store = VPNStore(cli: FailingCLI(), defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.refreshStatus(checkEgress: false, surfaceErrors: false)
        XCTAssertNil(store.lastError)
        await store.refreshStatus(checkEgress: false)
        XCTAssertEqual(store.lastError, "boom")
    }

    func testMenuBarWarnsWhenTheKillSwitchBlocksWithNoTunnel() async {
        struct BlockedCLI: CLIExecuting {
            func execute(arguments: [String]) async throws -> CLIOutput {
                CLIOutput(exitCode: 0, stdout: Data(#"{"ok": true, "running": false, "firewall": true}"#.utf8), stderr: Data())
            }
        }
        let store = VPNStore(cli: BlockedCLI(), defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.refreshStatus(checkEgress: false)
        XCTAssertTrue(store.status.killSwitchBlocked)
        XCTAssertEqual(store.menuBarSymbolName, "exclamationmark.shield.fill")
    }

    func testConnectSwitchDisconnectAndNoKillSwitchFlags() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()

        store.killSwitchEnabled = false
        await store.connect(countryCode: "US", providerId: "riseup", serverId: "srv-us-1")

        XCTAssertTrue(store.status.running)
        XCTAssertEqual(store.phase, .connected)
        XCTAssertEqual(store.status.country, "US")
        XCTAssertEqual(store.status.provider, "riseup")
        XCTAssertFalse(store.status.firewall)

        // Switching to JP while connected must pass --switch
        store.killSwitchEnabled = true
        await store.connect(countryCode: "JP", providerId: "vpngate", serverId: nil)
        XCTAssertEqual(store.status.country, "JP")
        XCTAssertTrue(store.status.firewall)

        let recorded = await cli.state.recordedArgs
        let startUS = recorded.first { $0.prefix(2) == ["vpn", "start"] && $0.contains("US") }
        XCTAssertNotNil(startUS)
        XCTAssertTrue(startUS?.contains("--no-killswitch") == true)
        XCTAssertTrue(startUS?.contains("--server-id") == true)
        // Every start carries --switch: a no-op when nothing runs, and the only
        // way a tunnel the app did not know about gets replaced, not refused.
        XCTAssertTrue(startUS?.contains("--switch") == true)

        let startJP = recorded.first { $0.prefix(2) == ["vpn", "start"] && $0.contains("JP") }
        XCTAssertNotNil(startJP)
        XCTAssertTrue(startJP?.contains("--switch") == true)

        await store.disconnect()
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
    }

    func testCancelWhileConnectingUndoesTheConnect() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await cli.state.setStartDelay(nanos: 300_000_000)

        let connect = Task { await store.connect(countryCode: "US") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(store.phase, .connecting)

        store.cancelConnect()
        XCTAssertTrue(store.cancelRequested)
        await connect.value

        // The stop went out at once (the backend start gives up when it sees
        // it), and what the start still brought up was undone, silently.
        XCTAssertFalse(store.cancelRequested)
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNil(store.lastError)
        XCTAssertTrue(store.history.sessions.isEmpty, "a cancelled connect must not be recorded")
        let recorded = await cli.state.recordedArgs
        // The mock records a start only once its delay is over, so a stop
        // recorded before it was sent while the start was still running.
        let startIndex = recorded.firstIndex { $0.prefix(2) == ["vpn", "start"] }
        let firstStop = recorded.firstIndex { $0.prefix(2) == ["vpn", "stop"] }
        let lastStop = recorded.lastIndex { $0.prefix(2) == ["vpn", "stop"] }
        XCTAssertNotNil(startIndex)
        if let startIndex, let firstStop, let lastStop {
            XCTAssertLessThan(firstStop, startIndex, "Cancel must not wait for the start to return")
            XCTAssertGreaterThan(lastStop, startIndex, "a tunnel the start still reported up is stopped")
        } else {
            XCTFail("expected a stop around the start: \(recorded)")
        }

        // Cancel is a no-op outside of Connecting.
        store.cancelConnect()
        XCTAssertFalse(store.cancelRequested)
    }

    func testSpeedTestResultClearsWhenTheTunnelChanges() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await store.connect(countryCode: "US")
        await store.runSpeedTest()
        XCTAssertNotNil(store.speedTestResult)

        await store.connect(countryCode: "JP")
        XCTAssertNil(store.speedTestResult, "a result measured through the US tunnel must not survive a switch to JP")

        await store.runSpeedTest()
        XCTAssertNotNil(store.speedTestResult)
        await store.rotate()
        XCTAssertNil(store.speedTestResult, "rotating replaces the tunnel, so the result goes too")
    }

    func testSpeedTestResultArrivingAfterASwitchIsDropped() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await store.connect(countryCode: "US")

        await cli.state.setSpeedTestDelay(nanos: 300_000_000)
        let test = Task { await store.runSpeedTest() }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertTrue(store.isRunningSpeedTest)
        await store.connect(countryCode: "JP")   // lands while the test is still running
        XCTAssertEqual(store.status.country, "JP")
        await test.value

        XCTAssertNil(store.speedTestResult, "a result measured through the US tunnel must not appear on the JP tunnel")
        XCTAssertNil(store.lastError)
        XCTAssertFalse(store.isRunningSpeedTest)
    }

    func testCancelDuringSwitchCountsAsUserDisconnectNotDrop() async {
        let cli = MockCLIExecutor()
        let notifier = RecordingNotifier()
        let clock = TestClock()
        let store = VPNStore(
            cli: cli,
            defaults: makeIsolatedDefaults(),
            isPreviewMode: true,
            notifier: notifier,
            clock: { clock.now }
        )
        await store.loadInitialData()
        store.settings.autoReconnectEnabled = true
        await store.connect(countryCode: "US")
        XCTAssertTrue(store.status.running)
        clock.advance(30)

        await cli.state.setStartDelay(nanos: 300_000_000)
        let switchTask = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(store.phase, .connecting)
        store.cancelConnect()
        await switchTask.value

        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertEqual(store.reconnectState, .idle, "a cancel must never schedule an auto-reconnect")
        XCTAssertEqual(store.history.sessions.count, 1)
        XCTAssertEqual(store.history.sessions.first?.endReason, .user)
        let dropped = notifier.events.contains { if case .dropped = $0 { return true } else { return false } }
        XCTAssertFalse(dropped, "cancel must not be reported as a drop: \(notifier.events)")
    }

    func testForceDisconnectEndsAHungSwitchAsUserDisconnect() async {
        let cli = MockCLIExecutor()
        let notifier = RecordingNotifier()
        let clock = TestClock()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true, notifier: notifier, clock: { clock.now })
        await store.loadInitialData()
        store.settings.autoReconnectEnabled = true
        await store.connect(countryCode: "US")
        clock.advance(30)

        await cli.state.setStartDelay(nanos: 400_000_000)
        let switchTask = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertNotNil(store.transitionStartedAt)

        await store.forceDisconnect()
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.reconnectState, .idle)
        await switchTask.value   // the late start returns and is undone too

        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertNil(store.transitionStartedAt)
        XCTAssertEqual(store.reconnectState, .idle)
        XCTAssertEqual(store.history.sessions.first?.endReason, .user)
        let dropped = notifier.events.contains { if case .dropped = $0 { return true } else { return false } }
        XCTAssertFalse(dropped, "\(notifier.events)")
    }

    func testDisconnectUsesTheStatusTheStopEmbeds() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await store.connect(countryCode: "US")
        XCTAssertTrue(store.status.running)
        await cli.state.setEmbedStatusInStop(true)

        let before = await cli.state.recordedArgs.count
        await store.disconnect()

        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        let after = Array(await cli.state.recordedArgs.dropFirst(before))
        XCTAssertEqual(after.map { Array($0.prefix(2)) }, [["vpn", "stop"]],
                       "the embedded status replaces the second `vpn status` process: \(after)")
    }

    func testDisconnectAgainstAnOlderCLIStillReadsTheStatus() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await store.connect(countryCode: "US")

        let before = await cli.state.recordedArgs.count
        await store.disconnect()

        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        let after = Array(await cli.state.recordedArgs.dropFirst(before))
        XCTAssertEqual(after.map { Array($0.prefix(2)) }, [["vpn", "stop"], ["vpn", "status"]])
        XCTAssertTrue(after.last?.contains("--no-egress") == true)
    }

    func testForceDisconnectUsesTheEmbeddedStatus() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await store.connect(countryCode: "US")
        await cli.state.setEmbedStatusInStop(true)

        await cli.state.setStartDelay(nanos: 300_000_000)
        let switchTask = Task { await store.connect(countryCode: "JP") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        let before = await cli.state.recordedArgs.count
        await store.forceDisconnect()

        // Down as soon as the stop returns, with no status call of its own.
        XCTAssertFalse(store.status.running)
        let duringForce = Array(await cli.state.recordedArgs.dropFirst(before))
        XCTAssertEqual(duringForce.map { Array($0.prefix(2)) }, [["vpn", "stop"]])
        await switchTask.value
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
    }

    func testCancelSendsTheStopWhileTheStartIsStillRunning() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await cli.state.setStartDelay(nanos: 400_000_000)

        let connect = Task { await store.connect(countryCode: "US") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        store.cancelConnect()
        store.cancelConnect()   // a second tap sends no second stop
        try? await Task.sleep(nanoseconds: 100_000_000)

        // The start has not returned yet, but the stop is already out.
        XCTAssertEqual(store.phase, .connecting)
        let early = await cli.state.recordedArgs
        XCTAssertEqual(early.filter { $0.prefix(2) == ["vpn", "stop"] }.count, 1)
        XCTAssertFalse(early.contains { $0.prefix(2) == ["vpn", "start"] })

        await connect.value
        XCTAssertFalse(store.status.running)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertFalse(store.cancelRequested)
    }

    func testCancelWhileConnectingAlsoStopsAutoReconnect() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        await cli.state.setStartDelay(nanos: 300_000_000)

        let connect = Task { await store.connect(countryCode: "US") }
        try? await Task.sleep(nanoseconds: 50_000_000)
        store.cancelConnect()
        await connect.value

        XCTAssertEqual(store.reconnectState, .idle)
        XCTAssertFalse(store.status.running)
    }

    func testRotateAndSpeedTest() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.connect(countryCode: "US", providerId: "vpngate", serverId: nil)
        let firstIP = store.status.displayIP

        await store.rotate()
        XCTAssertNotEqual(store.status.displayIP, firstIP)
        XCTAssertEqual(store.phase, .connected)

        await store.runSpeedTest()
        XCTAssertEqual(store.speedTestResult?.downloadMbps, 88.5)
        XCTAssertEqual(store.speedTestResult?.latencyMs, 27.1)
    }

    func testLazyServerListCachesPerCountry() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.toggleExpandedCountry("JP")
        XCTAssertEqual(store.expandedCountryCode, "JP")
        XCTAssertEqual(store.serversByCountry["JP"]?.count, 1)

        // Collapse and expand again -> should use cache
        await store.toggleExpandedCountry("JP")
        XCTAssertNil(store.expandedCountryCode)
        await store.toggleExpandedCountry("JP")

        let listCalls = await cli.state.recordedArgs.filter { $0.prefix(2) == ["vpn", "list"] }
        XCTAssertEqual(listCalls.count, 1)
    }

    func testFavoritesPersistenceAndMenuBarSpeedLabel() async {
        let defaults = makeIsolatedDefaults()
        let cli = MockCLIExecutor()
        let meter = TrafficMeter(interfaceReader: { _ in nil })
        let store = VPNStore(cli: cli, trafficMeter: meter, defaults: defaults, isPreviewMode: true)

        store.toggleFavorite("jp")
        XCTAssertTrue(store.isFavorite("JP"))

        let storeReloaded = VPNStore(cli: cli, defaults: defaults, isPreviewMode: true)
        XCTAssertTrue(storeReloaded.isFavorite("JP"))

        await store.connect(countryCode: "US", providerId: "vpngate", serverId: nil)
        store.barSpeedEnabled = true
        meter.seedPreviewSamples(
            [TrafficSample(id: 1, downloadBytesPerSec: 1_572_864, uploadBytesPerSec: 524_288)],
            totalIn: 1_572_864,
            totalOut: 524_288
        )
        XCTAssertEqual(store.menuBarLabelText, "US ↓1.5M ↑512K")

        store.barSpeedEnabled = false
        XCTAssertEqual(store.menuBarLabelText, "US")
    }

    func testNoEgressPollPreservesIPAndCity() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.connect(countryCode: "US", providerId: "vpngate", serverId: nil)
        XCTAssertEqual(store.status.displayIP, "198.51.100.42")
        XCTAssertEqual(store.status.city, "Test City")

        // Fast --no-egress poll returns running:true, pid:9999, ip:"", city:""
        await store.refreshStatus(checkEgress: false)
        XCTAssertEqual(store.status.displayIP, "198.51.100.42")
        XCTAssertEqual(store.status.city, "Test City")
    }

    func testSelectProviderRefreshesExpandedCountryServers() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.toggleExpandedCountry("US")
        XCTAssertEqual(store.serversByCountry["US"]?.first?.provider, "vpngate")

        store.selectProvider("riseup")
        // Wait briefly for the spawned refresh Task to complete
        for _ in 0..<20 {
            if store.serversByCountry["US"]?.first?.provider == "riseup" {
                break
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(store.serversByCountry["US"]?.first?.provider, "riseup")
    }

    func testEnableAndDisableOneClickHelper() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.loadInitialData()
        XCTAssertFalse(store.isOneClickEnabled)
        XCTAssertEqual(store.helperStatus?.installed, false)

        await store.enableOneClick()
        XCTAssertTrue(store.isOneClickEnabled)
        XCTAssertEqual(store.helperStatus?.installed, true)
        XCTAssertEqual(store.helperStatus?.upToDate, true)
        XCTAssertNil(store.lastError)

        await store.disableOneClick()
        XCTAssertFalse(store.isOneClickEnabled)
        XCTAssertEqual(store.helperStatus?.installed, false)
        XCTAssertNil(store.lastError)
    }

    func testNeedsHelperUpdateAndAutoRefreshOnStatusMismatch() async {
        let cli = MockCLIExecutor()
        await cli.state.setHelperState(installed: true, upToDate: false)
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.loadInitialData()
        XCTAssertTrue(store.needsHelperUpdate)
        XCTAssertFalse(store.isOneClickEnabled)

        // Updating via enableOneClick transitions to up-to-date
        await store.enableOneClick()
        XCTAssertFalse(store.needsHelperUpdate)
        XCTAssertTrue(store.isOneClickEnabled)

        // Uninstalling clears needsHelperUpdate
        await store.disableOneClick()
        XCTAssertFalse(store.needsHelperUpdate)
        XCTAssertFalse(store.isOneClickEnabled)

        // External CLI helper change (status reports helper_installed: true while cached isOneClickEnabled is false)
        await cli.state.setHelperState(installed: true, upToDate: true)
        await store.refreshStatus(checkEgress: false)
        for _ in 0..<20 {
            if store.isOneClickEnabled {
                break
            }
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(store.isOneClickEnabled)
        XCTAssertFalse(store.needsHelperUpdate)
        let helperStatusCalls = await cli.state.recordedArgs.filter { $0.prefix(2) == ["vpn", "helper"] && $0.contains("status") }
        XCTAssertGreaterThanOrEqual(helperStatusCalls.count, 2)
    }

    func testRotateOmitsProviderInAutoModeAndKeepsPinnedProvider() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.connect(countryCode: "US")
        XCTAssertTrue(store.status.autoProvider)
        XCTAssertTrue(store.isAutoRouting)
        XCTAssertEqual(store.activeProviderBadgeText, "VPNGate")
        await store.rotate()

        // Pinning a provider while connected in Auto mode switches the tunnel.
        await store.connect(countryCode: "US", providerId: "riseup")
        XCTAssertFalse(store.status.autoProvider)
        XCTAssertEqual(store.status.requestedProvider, "riseup")
        XCTAssertEqual(store.pinnedProviderId, "riseup")
        XCTAssertEqual(store.activeProviderBadgeText, "RiseupVPN")
        await store.rotate()

        let recorded = await cli.state.recordedArgs
        let starts = recorded.filter { $0.prefix(2) == ["vpn", "start"] }
        XCTAssertFalse(starts[0].contains("--provider"))
        XCTAssertTrue(starts[1].contains("--switch"))
        XCTAssertEqual(starts[1].firstIndex(of: "--provider").map { starts[1][$0 + 1] }, "riseup")

        let rotates = recorded.filter { $0.prefix(2) == ["vpn", "rotate"] }
        XCTAssertEqual(rotates.count, 2)
        XCTAssertFalse(rotates[0].contains("--provider"), "Auto rotate must span every provider")
        XCTAssertTrue(rotates[0].contains("--country"))
        XCTAssertEqual(rotates[1].firstIndex(of: "--provider").map { rotates[1][$0 + 1] }, "riseup")
    }

    func testForceAutoSwitchesFromPinnedProviderBackToAuto() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)

        await store.connect(countryCode: "US", providerId: "riseup")
        XCTAssertFalse(store.status.autoProvider)

        store.selectProvider("riseup")  // forceAuto ignores the provider filter
        await store.connect(countryCode: "US", providerId: nil, serverId: nil, forceAuto: true)
        XCTAssertTrue(store.status.autoProvider)

        // Already in Auto for this country: a second Auto request is a no-op.
        await store.connect(countryCode: "US", forceAuto: true)

        let starts = await cli.state.recordedArgs.filter { $0.prefix(2) == ["vpn", "start"] }
        XCTAssertEqual(starts.count, 2)
        XCTAssertFalse(starts[1].contains("--provider"))
        XCTAssertTrue(starts[1].contains("--switch"))
    }

    func testExpandingCountryProbesLatencyAndPopulatesProviderDetails() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()
        XCTAssertEqual(store.activeProviderDisplayName, "Any provider")

        await store.toggleExpandedCountry("US")
        XCTAssertEqual(store.providerDetailsByCountry["US"]?.map(\.id), ["riseup", "vpngate"])
        XCTAssertEqual(store.serversByCountry["US"]?.first?.measuredPingMs, 30)
        let us = store.countries.first { $0.code == "US" }
        XCTAssertEqual(us?.bestProvider, "riseup")
        XCTAssertEqual(us?.bestPingMs, 22)
        XCTAssertEqual(store.providerDetails(for: us!).first?.name, "RiseupVPN")

        // Fallback to the country's provider list before any probe.
        let jp = store.countries.first { $0.code == "JP" }!
        XCTAssertEqual(store.providerDetails(for: jp).map(\.id), ["vpngate"])

        await store.loadServersIfNeeded(for: "US", forceProbe: true)
        let lists = await cli.state.recordedArgs.filter { $0.prefix(2) == ["vpn", "list"] }
        XCTAssertEqual(lists.count, 2)
        XCTAssertTrue(lists.allSatisfy { $0.contains("--probe") })
    }

    func testFilteredProviderProbePreservesOtherProvidersForAuto() async {
        let cli = MockCLIExecutor()
        let store = VPNStore(cli: cli, defaults: makeIsolatedDefaults(), isPreviewMode: true)
        await store.loadInitialData()

        store.selectProvider("riseup")
        await store.toggleExpandedCountry("US")
        let merged = store.providerDetails(for: store.countries.first { $0.code == "US" }!)
        XCTAssertEqual(Set(merged.map(\.id)), Set(["riseup", "vpngate"]))
        XCTAssertEqual(merged.first { $0.id == "riseup" }?.measuredPingMs, 18)

        // Switching back to Auto still keeps both providers in the chooser.
        store.selectProvider(nil)
        let afterAuto = store.providerDetails(for: store.countries.first { $0.code == "US" }!)
        XCTAssertEqual(Set(afterAuto.map(\.id)), Set(["riseup", "vpngate"]))
    }
}
