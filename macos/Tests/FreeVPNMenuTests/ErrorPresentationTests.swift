import XCTest
@testable import FreeVPNCore

final class ErrorPresentationTests: XCTestCase {
    func testKnownFailuresBecomePlainSentences() {
        XCTAssertEqual(
            UserFacingError.describe(message: "Could not start the tunnel: OpenVPN binary not found. Install it with 'brew install openvpn'."),
            "OpenVPN is not installed. In Terminal, run: brew install openvpn"
        )
        XCTAssertTrue(UserFacingError.describe(message: "execution error: User canceled. (-128)").contains("password prompt was cancelled"))
        XCTAssertTrue(
            UserFacingError.describe(message: "a tunnel to CA is already running; run './us-proxy vpn stop' before starting US")
                .hasPrefix("Another tunnel is already running")
        )
        XCTAssertEqual(
            UserFacingError.describe(CLIError.timedOut(command: "vpn start", seconds: 300)),
            "Connecting took longer than 300 s and was stopped. If this keeps happening, open Settings › Diagnostics."
        )
    }

    func testTracebackIsReducedToItsLastLine() {
        let raw = "Traceback (most recent call last):\n  File \"x.py\", line 1\nValueError: bad thing"
        XCTAssertEqual(UserFacingError.describe(message: raw), "The us-proxy tool hit an internal error: ValueError: bad thing")
    }

    func testStderrNoiseIsSkippedAndLongTextClipped() {
        let raw = "Stopping the local HTTP proxy before the tunnel takes over ...\nProxy is not running.\nSystem proxy disabled for 'Wi-Fi'.\nError: relay refused the handshake"
        XCTAssertEqual(UserFacingError.describe(message: raw), "relay refused the handshake")
        XCTAssertEqual(UserFacingError.describe(message: String(repeating: "x", count: 400)).count, 180)
    }

    func testPermissionDeniedTracebackReadsAsASentence() {
        let raw = """
        Traceback (most recent call last):
          File "us_proxy/commands/doctor_cmd.py", line 41, in run
        PermissionError: [Errno 13] Permission denied: '/var/run/us-proxy'
        """
        XCTAssertEqual(UserFacingError.describe(message: raw), "The us-proxy tool was denied access to /var/run/us-proxy.")
        XCTAssertFalse(UserFacingError.describe(message: raw).contains("Errno"))
        let doubleQuoted = "Traceback (most recent call last):\nPermissionError: [Errno 13] Permission denied: \"/tmp/o'brien\""
        XCTAssertEqual(UserFacingError.describe(message: doubleQuoted), "The us-proxy tool was denied access to /tmp/o'brien.")
        let bare = "Traceback (most recent call last):\nPermissionError: [Errno 1] Operation not permitted"
        XCTAssertEqual(UserFacingError.describe(message: bare), "The us-proxy tool was denied access to a file it needs.")
    }

    func testExecutableNotFoundNamesNoHomeFolder() {
        let text = UserFacingError.describe(CLIError.executableNotFound("/Users/someone/us-proxy"))
        XCTAssertFalse(text.contains("/Users/"))
        if CLIPathLocator.isDeveloperBuild {
            XCTAssertTrue(text.contains("US_PROXY_CLI"))
        } else {
            // A release app never consults US_PROXY_CLI, so it must not suggest it.
            XCTAssertFalse(text.contains("US_PROXY_CLI"))
            XCTAssertTrue(text.contains("app bundle"))
        }
    }

    func testProcessExecutorReadsQuickOutputAndTimesOut() async throws {
        let quick = ProcessCLIExecutor(cliPath: "/bin/echo", timeoutPolicy: { _ in 5 })
        let out = try await quick.execute(arguments: ["hello"])
        XCTAssertEqual(out.exitCode, 0)
        XCTAssertEqual(out.stdoutString, "hello")

        let slow = ProcessCLIExecutor(cliPath: "/bin/sleep", timeoutPolicy: { _ in 0.3 })
        do {
            _ = try await slow.execute(arguments: ["5"])
            XCTFail("expected a timeout")
        } catch let error as CLIError {
            guard case .timedOut(let command, _) = error else { return XCTFail("unexpected \(error)") }
            XCTAssertEqual(command, "5")
        }
    }

    func testASecondLookFindsTheToolAfterItAppears() async throws {
        // Launched with a stale path; Check Again resolves the real one and runs it.
        let exec = ProcessCLIExecutor(cliPath: "/nonexistent/us-proxy", pathResolver: { "/bin/echo" })
        let output = try await exec.execute(arguments: ["hello"])
        XCTAssertEqual(String(decoding: output.stdout, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines), "hello")
    }

    func testMissingExecutableFailsBeforeRunningAnything() async {
        // No path at launch and nothing to be found on a second look either.
        let exec = ProcessCLIExecutor(cliPath: nil, pathResolver: { nil })
        do {
            _ = try await exec.execute(arguments: ["vpn", "status"])
            XCTFail("expected executableNotFound")
        } catch let error as CLIError {
            // The error names the bundled path that was tried, for Diagnostics.
            XCTAssertEqual(error, .executableNotFound(CLIPathLocator.bundledPath(bundleURL: Bundle.main.bundleURL)))
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testTimeoutBudgetsPerCommand() {
        XCTAssertEqual(CLITimeouts.seconds(for: ["vpn", "start", "--country", "US", "--json"]), 300)
        XCTAssertEqual(CLITimeouts.seconds(for: ["vpn", "status", "--no-egress", "--json"]), 30)
        XCTAssertEqual(CLITimeouts.seconds(for: ["vpn", "status", "--json"]), 60)
        XCTAssertEqual(CLITimeouts.seconds(for: ["vpn", "helper", "status", "--json"]), 30)
        XCTAssertEqual(CLITimeouts.seconds(for: ["vpn", "helper", "install", "--json"]), 300)
    }
}
