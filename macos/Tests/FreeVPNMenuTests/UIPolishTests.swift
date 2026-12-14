import Foundation
import XCTest
@testable import FreeVPNCore

// MARK: - Diagnostics availability

@MainActor
final class DiagnosticsAvailabilityTests: XCTestCase {
    /// What argparse prints for `us-proxy doctor --json` on a CLI without doctor.
    private let argparseUnknown = """
    usage: us-proxy [-h] [--version] [--profile NAME] [--config PATH]
                    <command> ...
    us-proxy: error: argument <command>: invalid choice: 'doctor' (choose from 'start', 'stop', 'status', 'vpn')
    """

    func testOnlyArgparseUnknownCommandCountsAsUnsupported() {
        XCTAssertTrue(DiagnosticsModel.isUnsupportedCommand(CLIError.nonZeroExit(code: 2, message: argparseUnknown)))
        XCTAssertFalse(DiagnosticsModel.isUnsupportedCommand(CLIError.nonZeroExit(code: 1, message: "Traceback: PermissionError")))
        XCTAssertFalse(
            DiagnosticsModel.isUnsupportedCommand(CLIError.nonZeroExit(code: 2, message: "argument --log-level: invalid choice: 'loud'")),
            "an invalid choice for another argument is not a missing command"
        )
        XCTAssertFalse(DiagnosticsModel.isUnsupportedCommand(CLIError.executableNotFound("/usr/local/bin/us-proxy")))
        XCTAssertFalse(DiagnosticsModel.isUnsupportedCommand(CLIError.invalidJSON("bad")))
        XCTAssertFalse(DiagnosticsModel.isUnsupportedCommand(CLIError.backendError("invalid choice: 'doctor'")))
    }

    func testUnknownCommandHidesTab() async {
        let model = DiagnosticsModel(cli: SequencedCLI([SequencedCLI.failure(argparseUnknown)]))
        await model.run()
        guard case .unavailable = model.state else {
            return XCTFail("expected unavailable, got \(model.state)")
        }
        XCTAssertFalse(model.isAvailable)
    }

    func testCrashKeepsTabWithErrorAndRunAgainRecovers() async {
        let good = #"{"ok": true, "checks": [{"id": "python", "label": "Python", "status": "pass"}]}"#
        let cli = SequencedCLI([
            SequencedCLI.failure("PermissionError: [Errno 13] Permission denied", exitCode: 1),
            SequencedCLI.json(good),
        ])
        let model = DiagnosticsModel(cli: cli)

        await model.run()
        guard case .failed(let message) = model.state else {
            return XCTFail("expected failed, got \(model.state)")
        }
        XCTAssertTrue(message.contains("Permission denied"))
        XCTAssertTrue(model.isAvailable)
        XCTAssertNil(model.lastRun)

        await model.run()
        guard case .loaded(let report) = model.state else {
            return XCTFail("Run Again should load, got \(model.state)")
        }
        XCTAssertEqual(report.checks.map(\.id), ["python"])
        XCTAssertNotNil(model.lastRun)
    }

    func testMissingCLIKeepsTab() async {
        let model = DiagnosticsModel(cli: SequencedCLI([.failure(CLIError.executableNotFound("/nope"))]))
        await model.run()
        guard case .failed(let message) = model.state else {
            return XCTFail("expected failed, got \(model.state)")
        }
        XCTAssertEqual(message, CLIError.executableNotFound("/nope").localizedDescription)
        XCTAssertTrue(model.isAvailable)
    }
}

// MARK: - Notification text

final class KillSwitchNotificationTests: XCTestCase {
    private let snap = TunnelSnapshot(countryCode: "us", countryName: "United States", ip: "198.51.100.1")

    func testReconnectFailedWithKillSwitchBlockingSaysInternetIsBlocked() {
        let content = NotificationContent.make(for: .reconnectFailed(snap, attempts: 3), killSwitchBlocking: true)
        XCTAssertEqual(content.title, "Internet blocked by the kill switch")
        XCTAssertEqual(
            content.body,
            "Could not reconnect to United States (US) after 3 attempts. Open FreeVPN to pick another country or restore your network."
        )
    }

    func testReconnectFailedWithoutKillSwitchKeepsPlainText() {
        let plain = NotificationContent.make(for: .reconnectFailed(snap, attempts: 3))
        XCTAssertEqual(plain.title, "Reconnect failed")
        XCTAssertEqual(plain, NotificationContent.make(for: .reconnectFailed(snap, attempts: 3), killSwitchBlocking: false))
    }

    func testFlagOnlyChangesReconnectFailed() {
        let events: [ConnectionEvent] = [
            .connected(snap, reconnected: false),
            .disconnected(snap),
            .dropped(snap),
            .rotated(from: snap, to: snap),
        ]
        for event in events {
            XCTAssertEqual(
                NotificationContent.make(for: event, killSwitchBlocking: true),
                NotificationContent.make(for: event),
                "\(event)"
            )
        }
    }
}

// MARK: - Failure-state preview fixtures

@MainActor
final class FailurePreviewFixtureTests: XCTestCase {
    func testKillSwitchBlockedFixture() async {
        let store = await VPNStore.previewKillSwitchBlocked()
        XCTAssertTrue(store.status.killSwitchBlocked)
        XCTAssertEqual(store.phase, .disconnected)
        XCTAssertFalse(store.countries.isEmpty, "the region list is loaded")
        XCTAssertNil(store.lastError)
    }

    func testReconnectFailedFixtureReachesFailedBanner() async {
        let store = await VPNStore.previewReconnectFailed()
        XCTAssertEqual(store.reconnectState, .failed(country: "US", attempts: ReconnectPolicy.standard.maxAttempts))
        XCTAssertTrue(store.status.killSwitchBlocked)

        let open = await VPNStore.previewReconnectFailed(killSwitch: false)
        XCTAssertEqual(open.reconnectState, .failed(country: "US", attempts: ReconnectPolicy.standard.maxAttempts))
        XCTAssertFalse(open.status.killSwitchBlocked)
    }

    func testReconnectingFixtureWaitsBeforeFirstAttempt() async {
        let store = await VPNStore.previewReconnecting()
        guard case .waiting(let country, let attempt, _, _) = store.reconnectState else {
            return XCTFail("expected waiting, got \(store.reconnectState)")
        }
        XCTAssertEqual(country, "US")
        XCTAssertEqual(attempt, 1)
        store.cancelAutoReconnect()
    }

    func testErrorAndCLIMissingFixturesSetLastError() async {
        let error = await VPNStore.previewErrorAlert()
        XCTAssertEqual(error.lastError?.hasPrefix("Could not connect to Japan"), true)

        let missing = await VPNStore.previewCLIMissing()
        XCTAssertEqual(missing.lastError, CLIError.executableNotFound("/usr/local/bin/us-proxy").localizedDescription)
        XCTAssertTrue(missing.countries.isEmpty)
    }
}
