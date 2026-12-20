import Darwin
import Foundation
import XCTest
@testable import FreeVPNCore

private final class Once: @unchecked Sendable {
    let lock = NSLock()
    var done = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

/// Resolves with the operation's result, or nil when it is still running at
/// the deadline. The operation keeps running in that case: these tests catch
/// calls that never return, so they must not wait on them.
private func outcome<T: Sendable>(
    within seconds: TimeInterval,
    _ operation: @escaping @Sendable () async throws -> T
) async -> Result<T, Error>? {
    let once = Once()
    return await withCheckedContinuation { (continuation: CheckedContinuation<Result<T, Error>?, Never>) in
        Task.detached {
            let result: Result<T, Error>
            do { result = .success(try await operation()) } catch { result = .failure(error) }
            if once.claim() { continuation.resume(returning: result) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + seconds) {
            if once.claim() { continuation.resume(returning: nil) }
        }
    }
}

private func openDescriptorCount() -> Int {
    // The listing opens one descriptor of its own; it is the same every call.
    (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1
}

final class CLIExecutorTests: XCTestCase {
    /// Every call used to keep both of its pipes open for the life of the app
    /// (a retain cycle kept each Process alive), so a long-running FreeVPN
    /// reached its descriptor limit and its CLI calls stopped returning.
    func testRepeatedCallsDoNotLeakDescriptors() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/echo", timeoutPolicy: { _ in 10 })
        // Warm up: the first calls open a few long-lived descriptors of
        // Foundation's own (the termination dispatch source, kqueue).
        for _ in 0..<3 { _ = try await exec.execute(arguments: ["{}"]) }
        try? await Task.sleep(nanoseconds: 200_000_000)
        let before = openDescriptorCount()

        for _ in 0..<50 {
            let out = try await exec.execute(arguments: ["{}"])
            XCTAssertEqual(out.stdoutString, "{}")
        }
        try? await Task.sleep(nanoseconds: 200_000_000)
        let after = openDescriptorCount()
        XCTAssertLessThan(after - before, 8, "50 CLI calls left \(after - before) descriptors open")
    }

    func testTimedOutCallsDoNotLeakDescriptorsEither() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sleep", timeoutPolicy: { _ in 0.05 })
        _ = try? await exec.execute(arguments: ["5"])
        try? await Task.sleep(nanoseconds: 200_000_000)
        let before = openDescriptorCount()
        for _ in 0..<15 {
            _ = try? await exec.execute(arguments: ["5"])
        }
        try? await Task.sleep(nanoseconds: 300_000_000)
        let after = openDescriptorCount()
        XCTAssertLessThan(after - before, 8, "15 timed-out calls left \(after - before) descriptors open")
    }

    /// A command that ignores SIGTERM still lets go of the app: SIGKILL after
    /// a short grace, and the call throws .timedOut instead of waiting.
    func testAChildThatIgnoresSIGTERMStillResolves() async {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 0.5 }, killGrace: 1)
        let started = Date()
        let result = await outcome(within: 10) {
            try await exec.execute(arguments: ["-c", "trap '' TERM; while :; do sleep 1; done"])
        }
        guard let result else { return XCTFail("execute() never returned for a child that ignores SIGTERM") }
        guard case .failure(let error) = result, case CLIError.timedOut = error else {
            return XCTFail("expected .timedOut, got \(result)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 4, "should resolve within budget + grace")
    }

    /// A grandchild that inherits stdout keeps the pipe open after the
    /// command itself exits. The call must not wait for that grandchild.
    func testAGrandchildHoldingThePipeDoesNotHangTheCall() async {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 30 }, killGrace: 1)
        let started = Date()
        let result = await outcome(within: 10) {
            try await exec.execute(arguments: ["-c", "sleep 20 & echo '{\"ok\":true}'"])
        }
        guard let result else { return XCTFail("execute() waited on a grandchild that holds stdout") }
        switch result {
        case .success(let out):
            XCTAssertEqual(out.exitCode, 0)
            XCTAssertEqual(out.stdoutString, #"{"ok":true}"#)
        case .failure(let error):
            XCTFail("unexpected \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    /// The command exits inside its budget, but a grandchild keeps stdout open
    /// until after the deadline. The command was not late: its own answer
    /// stands, it is not reported as timed out.
    func testACommandThatExitedBeforeTheDeadlineIsNotTimedOutWhileTheDrainFinishes() async {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 0.5 }, killGrace: 1, drainGrace: 1.5)
        let result = await outcome(within: 10) {
            try await exec.execute(arguments: ["-c", "sleep 20 & echo '{\"ok\":true}'"])
        }
        guard let result else { return XCTFail("execute() never returned") }
        switch result {
        case .success(let out):
            XCTAssertEqual(out.exitCode, 0)
            XCTAssertEqual(out.stdoutString, #"{"ok":true}"#)
        case .failure(let error):
            XCTFail("a command that finished in time was reported as \(error)")
        }
    }

    /// Same, but past the budget: the command is gone and a grandchild holds
    /// the pipe, so killing the command does not produce EOF.
    func testTimeoutResolvesEvenWhenAGrandchildHoldsThePipe() async {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 0.5 }, killGrace: 1)
        let started = Date()
        let result = await outcome(within: 10) {
            // The grandchild ignores SIGTERM (SIG_IGN survives exec), so it
            // outlives the command and keeps stdout open for 20 s.
            try await exec.execute(arguments: ["-c", "(trap '' TERM; sleep 20) & sleep 20"])
        }
        guard let result else { return XCTFail("execute() never returned") }
        guard case .failure(let error) = result, case CLIError.timedOut = error else {
            return XCTFail("expected .timedOut, got \(result)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5)
    }

    /// At the descriptor limit Pipe() and posix_spawn fail. Each call must
    /// come back promptly with a readable error, never hang or return empty
    /// output that later reads as "The data couldn't be read…".
    func testDescriptorExhaustionFailsFastWithAReadableError() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/echo", timeoutPolicy: { _ in 5 }, killGrace: 1)
        _ = try await exec.execute(arguments: ["warm"])

        var original = rlimit()
        XCTAssertEqual(getrlimit(RLIMIT_NOFILE, &original), 0)
        defer {
            var restore = original
            setrlimit(RLIMIT_NOFILE, &restore)
        }

        // A guessed headroom relative to a descriptor count is not reliable:
        // other threads of the test runner open and close descriptors
        // meanwhile (on CI the limit then never bit). Instead, lower the limit
        // a little and fill the table ourselves until open() refuses, so the
        // next pipe()/posix_spawn is guaranteed to hit it; then free a few
        // slots at a time so each failure point (first pipe, second pipe,
        // spawn) and finally a successful call are all exercised.
        var limited = original
        limited.rlim_cur = rlim_t(max(openDescriptorCount() + 24, 32))
        XCTAssertEqual(setrlimit(RLIMIT_NOFILE, &limited), 0)
        var fillers: [Int32] = []
        defer { fillers.forEach { close($0) } }
        while fillers.count < 4096 {
            let fd = open("/dev/null", O_RDONLY)
            if fd < 0 { break }
            fillers.append(fd)
        }
        XCTAssertFalse(fillers.isEmpty, "could not fill the descriptor table")

        var launchFailures: [String] = []
        var successes = 0
        for headroom in 0...6 {
            // Free exactly `headroom` slots (the first pass leaves none).
            if headroom > 0, let fd = fillers.popLast() { close(fd) }
            let result = await outcome(within: 8) {
                try await exec.execute(arguments: ["{}"])
            }
            guard let result else {
                return XCTFail("execute() hung with \(headroom) free descriptor slot(s)")
            }
            switch result {
            case .success(let out):
                // Enough room after all: the output must be the real one.
                XCTAssertEqual(out.stdoutString, "{}", "headroom \(headroom)")
                successes += 1
            case .failure(let error):
                guard case CLIError.launchFailed = error else {
                    return XCTFail("headroom \(headroom): expected .launchFailed, got \(error)")
                }
                launchFailures.append(UserFacingError.technicalDetail(error))
                let text = UserFacingError.describe(error)
                XCTAssertFalse(text.contains("couldn\u{2019}t") || text.contains("couldn't"), text)
                XCTAssertTrue(text.contains("FreeVPN"), text)
            }
        }
        XCTAssertFalse(launchFailures.isEmpty, "the limit never bit; the test proved nothing")
        XCTAssertGreaterThan(successes, 0, "with 6 slots free a call must succeed again")
        print("descriptor exhaustion outcomes:", launchFailures)
    }

    /// The status poll, a start and a server list run at the same time. No
    /// call may see another's output, wait on another's pipe, or leak.
    func testConcurrentCallsKeepTheirOwnOutput() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 20 })
        _ = try await exec.execute(arguments: ["-c", "true"])
        try? await Task.sleep(nanoseconds: 200_000_000)
        let before = openDescriptorCount()
        let started = Date()
        try await withThrowingTaskGroup(of: (Int, String).self) { group in
            for index in 0..<24 {
                group.addTask {
                    // Odd calls are slow, so fast ones finish while they run.
                    let pause = index % 2 == 1 ? "sleep 1; " : ""
                    let out = try await exec.execute(arguments: ["-c", "\(pause)echo call-\(index); echo err-\(index) >&2"])
                    XCTAssertEqual(out.stderrString, "err-\(index)")
                    return (index, out.stdoutString)
                }
            }
            for try await (index, text) in group {
                XCTAssertEqual(text, "call-\(index)")
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 5, "fast calls waited on slow ones")
        try? await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertLessThan(openDescriptorCount() - before, 8)
    }

    /// More than a pipe buffer on both streams: the child blocks on a full
    /// pipe unless both are drained while it runs.
    func testLargeOutputOnBothStreamsIsReadWhole() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 20 })
        let out = try await exec.execute(arguments: [
            "-c", "head -c 300000 /dev/zero | tr '\\0' e >&2; head -c 500000 /dev/zero | tr '\\0' o",
        ])
        XCTAssertEqual(out.exitCode, 0)
        XCTAssertEqual(out.stdout.count, 500_000)
        XCTAssertEqual(out.stderr.count, 300_000)
        XCTAssertTrue(out.stdout.allSatisfy { $0 == UInt8(ascii: "o") })
    }

    func testExitStatusIsReported() async throws {
        let exec = ProcessCLIExecutor(cliPath: "/bin/sh", timeoutPolicy: { _ in 5 })
        let out = try await exec.execute(arguments: ["-c", "echo '{\"ok\":false}'; exit 3"])
        XCTAssertEqual(out.exitCode, 3)
        XCTAssertEqual(out.stdoutString, #"{"ok":false}"#)
    }

    func testSpawnFailureIsALaunchError() async {
        // Exists but cannot be executed.
        let exec = ProcessCLIExecutor(cliPath: "/etc/hosts", pathResolver: { "/etc/hosts" })
        let result = await outcome(within: 5) { try await exec.execute(arguments: ["x"]) }
        guard let result else { return XCTFail("hung") }
        guard case .failure(let error) = result else { return XCTFail("expected a failure") }
        switch error {
        case CLIError.launchFailed, CLIError.executableNotFound:
            break
        default:
            XCTFail("unexpected \(error)")
        }
    }
}

@MainActor
final class LoginItemCacheTests: XCTestCase {
    /// Settings renders every second; smd must not be asked every time.
    func testStatusIsQueriedAtMostOncePerLifetime() {
        defer {
            LoginItem.queryStatus = LoginItem.systemStatus
            LoginItem.now = Date.init
            LoginItem.invalidateStatus()
        }
        var queries = 0
        var clock = Date(timeIntervalSince1970: 0)
        LoginItem.queryStatus = { queries += 1; return 1 }
        LoginItem.now = { clock }
        LoginItem.invalidateStatus()

        for _ in 0..<100 { _ = LoginItem.cachedStatusRaw() }
        XCTAssertEqual(queries, 1)

        clock = clock.addingTimeInterval(LoginItem.statusLifetime + 0.1)
        XCTAssertEqual(LoginItem.cachedStatusRaw(), 1)
        XCTAssertEqual(queries, 2)

        LoginItem.invalidateStatus()  // what setEnabled does after it registers
        _ = LoginItem.cachedStatusRaw()
        XCTAssertEqual(queries, 3)
    }
}

final class ElapsedTextTests: XCTestCase {
    func testDurationsReadLikeSpeech() {
        XCTAssertEqual(ElapsedText.humane(45), "45 s")
        XCTAssertEqual(ElapsedText.humane(60), "1 min")
        XCTAssertEqual(ElapsedText.humane(291), "4 min 51 s")
        XCTAssertEqual(ElapsedText.humane(7_800), "2 h 10 min")
        XCTAssertEqual(ElapsedText.humane(7_200), "2 h")
        // The banner in the bug report: "Still connecting after 291036 s".
        XCTAssertEqual(ElapsedText.humane(291_036), "3 d 8 h")
        XCTAssertEqual(ElapsedText.humane(-5), "0 s")
    }
}
