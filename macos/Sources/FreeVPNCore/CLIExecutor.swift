import Foundation

public struct CLIOutput: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: Data
    public let stderr: Data

    public init(exitCode: Int32, stdout: Data, stderr: Data) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }

    public var stderrString: String {
        String(data: stderr, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    public var stdoutString: String {
        String(data: stdout, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
}

public protocol CLIExecuting: Sendable {
    func execute(arguments: [String]) async throws -> CLIOutput
}

public enum CLIError: Error, LocalizedError, Equatable {
    /// The `us-proxy` launcher could not be found (the path tried, or "").
    case executableNotFound(String)
    case nonZeroExit(code: Int32, message: String)
    case invalidJSON(String)
    case backendError(String)
    /// The command ran past its budget and was terminated.
    case timedOut(command: String, seconds: Int)
    /// The system would not start the command (no free file descriptors,
    /// not executable, out of processes). The detail is for Diagnostics.
    case launchFailed(String)
    /// The command exited cleanly but printed nothing at all.
    case emptyOutput(command: String)

    public var errorDescription: String? {
        switch self {
        case .executableNotFound:
            if CLIPathLocator.isDeveloperBuild {
                return "FreeVPN can't find its us-proxy tool. Move FreeVPN.app back into the us-vpn-free folder "
                    + "and check again, or set US_PROXY_CLI to the tool's path."
            }
            // A release app runs only its bundled copy, so the fixes above do
            // not apply: the bundle itself is incomplete.
            return "FreeVPN can't find the us-proxy tool inside its app bundle. "
                + "Reinstall FreeVPN, or rebuild it with macos/build-app.sh."
        case .nonZeroExit(let code, let message):
            return message.isEmpty ? "CLI exited with status \(code)" : message
        case .invalidJSON(let detail):
            return "Invalid JSON from us-proxy: \(detail)"
        case .backendError(let message):
            return message
        case .timedOut(let command, let seconds):
            return "\(command) took longer than \(seconds) s and was stopped."
        case .launchFailed(let detail):
            return "Could not start us-proxy: \(detail)"
        case .emptyOutput(let command):
            return "us-proxy \(command) exited without printing anything."
        }
    }
}

/// Finds the `us-proxy` launcher the app will execute.
///
/// A release app runs only the copy shipped inside its bundle (`build-app.sh`
/// copies `us-proxy` and the `us_proxy` package into `Contents/Resources`):
/// it must never run a `us-proxy` it finds elsewhere on disk, nor let a saved
/// default or the environment redirect it.  Developer builds (`swift run`, the
/// test target) also honour a path saved under `configuredPathKey`, then
/// `US_PROXY_CLI`, walk up from the bundle or executable to find the checkout,
/// and try a few conventional checkout locations.  The current directory is
/// never searched.
public enum CLIPathLocator {
    /// Defaults key for a path a developer chose by hand (developer builds only).
    public static let configuredPathKey = "com.usproxy.freevpn.cliPath"

    /// True for `swift build`/`swift test` (debug) binaries, false for the
    /// release bundle `build-app.sh` produces.
    public static let isDeveloperBuild: Bool = {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }()

    /// The CLI shipped inside the app bundle.
    public static func bundledPath(bundleURL: URL) -> String {
        bundleURL.appendingPathComponent("Contents/Resources/us-proxy").path
    }

    /// Kept for callers that still spell it this way.
    public static func fallbackPath(bundleURL: URL) -> String {
        bundledPath(bundleURL: bundleURL)
    }

    public static func resolveCLIPath(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        configuredPath: String? = UserDefaults.standard.string(forKey: CLIPathLocator.configuredPathKey),
        bundleURL: URL = Bundle.main.bundleURL,
        executablePath: String? = CommandLine.arguments.first,
        developerBuild: Bool = isDeveloperBuild,
        homeDirectory: String = NSHomeDirectory(),
        isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) -> String? {
        let bundled = bundledPath(bundleURL: bundleURL)
        if isExecutable(bundled) {
            return bundled
        }
        guard developerBuild else {
            // Release build without its bundled CLI: nothing is found, and the
            // app says so, instead of picking a stray file somewhere on disk.
            return nil
        }

        if let configured = configuredPath?.trimmingCharacters(in: .whitespacesAndNewlines),
           !configured.isEmpty, isExecutable(configured) {
            return configured
        }
        if let envPath = environment["US_PROXY_CLI"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envPath.isEmpty {
            return envPath
        }

        var searchRoots: [URL] = [bundleURL]
        if let executablePath, !executablePath.isEmpty {
            let resolved = URL(fileURLWithPath: executablePath).resolvingSymlinksInPath()
            searchRoots.append(resolved.deletingLastPathComponent())
        }

        for root in searchRoots {
            var current = root.standardizedFileURL
            for _ in 0..<8 {
                let candidate = current.appendingPathComponent("us-proxy").path
                if isExecutable(candidate) {
                    return candidate
                }
                let parent = current.deletingLastPathComponent()
                if parent.path == current.path {
                    break
                }
                current = parent
            }
        }

        for candidate in conventionalPaths(homeDirectory: homeDirectory) where isExecutable(candidate) {
            return candidate
        }
        return nil
    }

    /// Where a checkout usually lives when a developer build is not run from inside it.
    static func conventionalPaths(homeDirectory: String) -> [String] {
        let home = URL(fileURLWithPath: homeDirectory, isDirectory: true)
        return [
            home.appendingPathComponent("Home/Projects/us-vpn-free/us-proxy").path,
            home.appendingPathComponent("Projects/us-vpn-free/us-proxy").path,
            home.appendingPathComponent("Developer/us-vpn-free/us-proxy").path,
            home.appendingPathComponent("us-vpn-free/us-proxy").path,
            "/usr/local/bin/us-proxy",
            "/opt/homebrew/bin/us-proxy",
        ]
    }
}

/// How long each CLI command may run before the app stops waiting. A start
/// probes relays and may try several provider batches; a stop can queue
/// behind a start for the backend's 180 s lifecycle lock; a status call
/// should be quick, egress lookup included.
public enum CLITimeouts {
    public static func seconds(for arguments: [String]) -> TimeInterval {
        let head = Array(arguments.prefix(3))
        guard head.first == "vpn" || head.first == "doctor" else { return 120 }
        if head.first == "doctor" { return 120 }
        switch head.count > 1 ? head[1] : "" {
        case "start", "rotate":
            return 300
        case "stop":
            return 240
        case "helper":
            // Install / uninstall wait on a password dialog.
            return head.count > 2 && head[2] == "status" ? 30 : 300
        case "speedtest":
            return 120
        case "status":
            return arguments.contains("--no-egress") ? 30 : 60
        case "list", "countries", "providers":
            return 120
        default:
            return 120
        }
    }
}

public final class ProcessCLIExecutor: CLIExecuting, Sendable {
    public let cliPath: String?
    private let timeoutPolicy: @Sendable ([String]) -> TimeInterval
    private let pathResolver: @Sendable () -> String?
    /// How long a command that ignored SIGTERM gets before SIGKILL, and how
    /// long after that the call gives up on it outright.
    private let killGrace: TimeInterval
    /// How long to keep reading after the command exited. A process it
    /// started that kept stdout open must not hold the call hostage.
    private let drainGrace: TimeInterval

    public init(
        cliPath: String? = CLIPathLocator.resolveCLIPath(),
        timeoutPolicy: @escaping @Sendable ([String]) -> TimeInterval = { CLITimeouts.seconds(for: $0) },
        pathResolver: @escaping @Sendable () -> String? = { CLIPathLocator.resolveCLIPath() },
        killGrace: TimeInterval = 5,
        drainGrace: TimeInterval = 2
    ) {
        self.cliPath = cliPath
        self.timeoutPolicy = timeoutPolicy
        self.pathResolver = pathResolver
        self.killGrace = killGrace
        self.drainGrace = drainGrace
    }

    /// The path given at launch, or a fresh lookup when that one is missing, so
    /// moving the app back into its folder and pressing Check Again works
    /// without a relaunch.
    private var usablePath: String? {
        if let cliPath, !cliPath.isEmpty, FileManager.default.isExecutableFile(atPath: cliPath) {
            return cliPath
        }
        return pathResolver()
    }

    /// Always resolves: with the output, or with an error, within the
    /// command's budget plus `killGrace` twice over, whatever the child does
    /// and even when the system refuses to start it.
    public func execute(arguments: [String]) async throws -> CLIOutput {
        guard let resolvedPath = usablePath else {
            // Name the path that was tried, for Diagnostics.
            throw CLIError.executableNotFound(
                cliPath ?? CLIPathLocator.bundledPath(bundleURL: Bundle.main.bundleURL)
            )
        }
        let run = CLIProcessRun(
            path: resolvedPath,
            arguments: arguments,
            timeout: timeoutPolicy(arguments),
            killGrace: killGrace,
            drainGrace: drainGrace,
            commandLabel: arguments.prefix(2).joined(separator: " ")
        )
        return try await withCheckedThrowingContinuation { continuation in
            run.start(continuation)
        }
    }
}

/// One child process and everything it holds: two pipes, two read sources,
/// the timers. All state changes happen on `queue`, the continuation resumes
/// exactly once, and `finish` releases every descriptor and breaks every
/// reference cycle no matter which path got there first.
private final class CLIProcessRun: @unchecked Sendable {
    private let path: String
    private let arguments: [String]
    private let timeout: TimeInterval
    private let killGrace: TimeInterval
    private let drainGrace: TimeInterval
    private let commandLabel: String
    private let queue = DispatchQueue(label: "com.usproxy.freevpn.cli-run")

    private var continuation: CheckedContinuation<CLIOutput, Error>?
    private var process: Process?
    private var stdoutSource: DispatchSourceRead?
    private var stderrSource: DispatchSourceRead?
    private var stdout = Data()
    private var stderr = Data()
    private var stdoutOpen = false
    private var stderrOpen = false
    private var exitStatus: Int32?
    private var timedOut = false
    private var timers: [DispatchSourceTimer] = []

    init(path: String, arguments: [String], timeout: TimeInterval, killGrace: TimeInterval,
         drainGrace: TimeInterval, commandLabel: String) {
        self.path = path
        self.arguments = arguments
        self.timeout = timeout
        self.killGrace = killGrace
        self.drainGrace = drainGrace
        self.commandLabel = commandLabel
    }

    func start(_ continuation: CheckedContinuation<CLIOutput, Error>) {
        queue.async { self.launch(continuation) }
    }

    private func launch(_ continuation: CheckedContinuation<CLIOutput, Error>) {
        self.continuation = continuation

        // Our own pipes, so a failure is an error and not an object with dead
        // descriptors that later reads as empty output from a clean exit.
        var outFDs: [Int32] = [-1, -1]
        var errFDs: [Int32] = [-1, -1]
        guard pipe(&outFDs) == 0 else {
            return finish(.failure(CLIError.launchFailed(Self.posixMessage(errno, "pipe"))))
        }
        guard pipe(&errFDs) == 0 else {
            let code = errno
            outFDs.forEach { close($0) }
            return finish(.failure(CLIError.launchFailed(Self.posixMessage(code, "pipe"))))
        }
        // No other child (a concurrent call's) may inherit these: a write end
        // held elsewhere would keep this call's reader waiting for EOF.
        for fd in outFDs + errFDs { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = FileHandle(fileDescriptor: outFDs[1], closeOnDealloc: false)
        process.standardError = FileHandle(fileDescriptor: errFDs[1], closeOnDealloc: false)
        // Strong captures throughout: the sources, timers and this handler
        // keep the run alive while it is in flight, and `finish` cancels or
        // clears every one of them, so nothing outlives the call.
        process.terminationHandler = { proc in
            let status = proc.terminationStatus
            self.queue.async { self.processExited(status) }
        }
        self.process = process

        do {
            try process.run()
        } catch {
            (outFDs + errFDs).forEach { close($0) }
            return finish(.failure(CLIError.launchFailed(Self.launchMessage(error))))
        }
        // The child has its copies; ours would keep EOF from ever arriving.
        close(outFDs[1])
        close(errFDs[1])

        stdoutOpen = true
        stderrOpen = true
        stdoutSource = makeReader(fd: outFDs[0], isStdout: true)
        stderrSource = makeReader(fd: errFDs[0], isStdout: false)

        if timeout > 0 {
            schedule(after: timeout) { $0.deadlinePassed() }
        }
    }

    private func makeReader(fd: Int32, isStdout: Bool) -> DispatchSourceRead {
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
                if count > 0 {
                    if isStdout { self.stdout.append(contentsOf: buffer[0..<count]) }
                    else { self.stderr.append(contentsOf: buffer[0..<count]) }
                    continue
                }
                if count < 0 && (errno == EAGAIN || errno == EINTR) { return }
                // EOF, or an error that will not go away.
                source.cancel()
                return
            }
        }
        // The descriptor is closed here and only here, once the source is done with it.
        source.setCancelHandler {
            close(fd)
            if isStdout { self.stdoutOpen = false } else { self.stderrOpen = false }
            self.settleIfDone()
        }
        source.resume()
        return source
    }

    private func processExited(_ status: Int32) {
        guard continuation != nil else { return }
        exitStatus = status
        if stdoutOpen || stderrOpen {
            // Usually EOF is a moment away. If something the command started
            // kept stdout open, take what arrived and stop waiting.
            schedule(after: drainGrace) { $0.stopReading() }
        }
        settleIfDone()
    }

    private func deadlinePassed() {
        guard continuation != nil else { return }
        // The command already exited in time and only EOF is pending: it was
        // not late. The drain timer set at exit settles it with its output.
        guard exitStatus == nil else { return }
        timedOut = true
        if let process, process.isRunning {
            process.terminate()
            let pid = process.processIdentifier
            // A command that ignores SIGTERM (stuck in a privileged helper
            // call) still has to let go of the app.
            schedule(after: killGrace) { run in
                if run.exitStatus == nil { kill(pid, SIGKILL) }
            }
        }
        // Even if no termination is ever reported, the call ends here.
        schedule(after: killGrace * 2) { run in
            run.finish(.failure(CLIError.timedOut(command: run.commandLabel, seconds: Int(run.timeout))))
        }
        settleIfDone()
    }

    private func stopReading() {
        stdoutSource?.cancel()
        stderrSource?.cancel()
    }

    private func settleIfDone() {
        guard continuation != nil, let status = exitStatus, !stdoutOpen, !stderrOpen else { return }
        if timedOut {
            finish(.failure(CLIError.timedOut(command: commandLabel, seconds: Int(timeout))))
        } else {
            finish(.success(CLIOutput(exitCode: status, stdout: stdout, stderr: stderr)))
        }
    }

    private func finish(_ result: Result<CLIOutput, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        timers.forEach { $0.cancel() }
        timers.removeAll()
        stopReading()
        stdoutSource = nil
        stderrSource = nil
        process?.terminationHandler = nil
        process = nil
        continuation.resume(with: result)
    }

    /// Wall-clock timers: a budget means real time, sleep included, so a call
    /// started before the Mac slept does not run on for its whole budget again.
    private func schedule(after seconds: TimeInterval, _ action: @escaping (CLIProcessRun) -> Void) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(wallDeadline: .now() + seconds)
        timer.setEventHandler { action(self) }
        timers.append(timer)
        timer.resume()
    }

    private static func posixMessage(_ code: Int32, _ call: String) -> String {
        "\(call) failed: \(String(cString: strerror(code))) (errno \(code))"
    }

    private static func launchMessage(_ error: Error) -> String {
        let nsError = error as NSError
        if nsError.domain == NSPOSIXErrorDomain {
            return posixMessage(Int32(nsError.code), "posix_spawn")
        }
        if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError,
           underlying.domain == NSPOSIXErrorDomain {
            return posixMessage(Int32(underlying.code), "posix_spawn")
        }
        return "\(nsError.domain) \(nsError.code)"
    }
}

public extension CLIExecuting {
    func runJSON<T: Decodable>(_ arguments: [String], as type: T.Type) async throws -> T {
        let output = try await execute(arguments: arguments)
        let decoder = JSONDecoder()
        let command = arguments.prefix(2).joined(separator: " ")

        var firstFailure: Error?
        for candidate in CLIJSON.candidates(in: output.stdout) {
            do {
                return try decoder.decode(T.self, from: candidate)
            } catch {
                if firstFailure == nil { firstFailure = error }
            }
            if let errEnvelope = try? decoder.decode(ErrorEnvelope.self, from: candidate),
               let msg = errEnvelope.error, !msg.isEmpty {
                throw CLIError.backendError(msg)
            }
        }

        if output.exitCode != 0 {
            let detail = output.stderrString.isEmpty ? output.stdoutString : output.stderrString
            throw CLIError.nonZeroExit(code: output.exitCode, message: detail)
        }
        if output.stdoutString.isEmpty {
            throw CLIError.emptyOutput(command: command)
        }
        throw CLIError.invalidJSON(CLIJSON.detail(for: firstFailure, stdout: output.stdout))
    }
}

/// Finds the JSON object in a CLI's stdout. `--json` output is one object,
/// but a library may print a warning line before it, or a stray line after.
enum CLIJSON {
    static func candidates(in stdout: Data) -> [Data] {
        let bytes = [UInt8](stdout)
        guard !bytes.isEmpty else { return [] }
        var result = [stdout]
        let newline = UInt8(ascii: "\n")
        let open = UInt8(ascii: "{")
        let close = UInt8(ascii: "}")
        // The end of the last line whose last non-space byte is "}".
        var end = bytes.count
        while end > 0, bytes[end - 1] == newline || bytes[end - 1] == UInt8(ascii: " ")
            || bytes[end - 1] == UInt8(ascii: "\r") || bytes[end - 1] == UInt8(ascii: "\t") {
            end -= 1
        }
        if end > 0, bytes[end - 1] != close, let lastClose = bytes[..<end].lastIndex(of: close) {
            end = lastClose + 1
        }
        for index in bytes.indices where bytes[index] == open && (index == 0 || bytes[index - 1] == newline) {
            guard index < end else { break }
            let slice = Data(bytes[index..<end])
            if slice != stdout { result.append(slice) }
        }
        return result
    }

    /// The technical detail Diagnostics shows: what the decoder said and how
    /// the output began. Never shown in the popover.
    static func detail(for error: Error?, stdout: Data) -> String {
        var reason = "unreadable output"
        if let error = error as? DecodingError {
            switch error {
            case .dataCorrupted(let context): reason = context.debugDescription
            case .keyNotFound(let key, _): reason = "missing key '\(key.stringValue)'"
            case .typeMismatch(_, let context): reason = "type mismatch: \(context.debugDescription)"
            case .valueNotFound(_, let context): reason = "missing value: \(context.debugDescription)"
            @unknown default: reason = "\(error)"
            }
        }
        let preview = String(decoding: stdout.prefix(120), as: UTF8.self)
            .replacingOccurrences(of: "\n", with: " ")
        return "\(reason); output began: \(preview)"
    }
}

private struct ErrorEnvelope: Decodable {
    let ok: Bool?
    let error: String?
}

/// A deadline around any CLI call, independent of the executor. The real
/// executor already resolves within its budget; this keeps the store from
/// ever depending on that, whatever `CLIExecuting` it was given.
enum CLIDeadline {
    private final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private var open = true
        func claim() -> Bool {
            lock.withLock {
                defer { open = false }
                return open
            }
        }
    }

    /// The operation's result, or `CLIError.timedOut` once `seconds` of wall
    /// time have passed. A late result is dropped; the operation is told to
    /// cancel but may keep running.
    static func run<T: Sendable>(
        seconds: TimeInterval,
        command: String,
        _ operation: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        guard seconds > 0 else { return try await operation() }
        let gate = Gate()
        return try await withCheckedThrowingContinuation { continuation in
            let task = Task.detached {
                let result: Result<T, Error>
                do { result = .success(try await operation()) } catch { result = .failure(error) }
                if gate.claim() { continuation.resume(with: result) }
            }
            DispatchQueue.global().asyncAfter(wallDeadline: .now() + seconds) {
                guard gate.claim() else { return }
                task.cancel()
                continuation.resume(throwing: CLIError.timedOut(command: command, seconds: Int(seconds.rounded())))
            }
        }
    }
}
