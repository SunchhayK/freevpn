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

    public init(
        cliPath: String? = CLIPathLocator.resolveCLIPath(),
        timeoutPolicy: @escaping @Sendable ([String]) -> TimeInterval = { CLITimeouts.seconds(for: $0) },
        pathResolver: @escaping @Sendable () -> String? = { CLIPathLocator.resolveCLIPath() }
    ) {
        self.cliPath = cliPath
        self.timeoutPolicy = timeoutPolicy
        self.pathResolver = pathResolver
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

    public func execute(arguments: [String]) async throws -> CLIOutput {
        guard let resolvedPath = usablePath else {
            // Name the path that was tried, for Diagnostics.
            throw CLIError.executableNotFound(
                cliPath ?? CLIPathLocator.bundledPath(bundleURL: Bundle.main.bundleURL)
            )
        }
        let timeout = timeoutPolicy(arguments)
        let commandLabel = arguments.prefix(2).joined(separator: " ")

        return try await Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: resolvedPath)
            process.arguments = arguments

            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe

            return try await withCheckedThrowingContinuation { continuation in
                let group = DispatchGroup()
                final class Box: @unchecked Sendable {
                    let lock = NSLock()
                    var stdout = Data()
                    var stderr = Data()
                    var timedOut = false
                    var timeoutItem: DispatchWorkItem?
                }
                let box = Box()

                let timeoutItem = DispatchWorkItem {
                    box.lock.lock()
                    box.timedOut = true
                    box.lock.unlock()
                    guard process.isRunning else { return }
                    process.terminate()
                    // A command that ignores SIGTERM (stuck in a privileged
                    // helper call) still has to let go of the app.
                    DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
                        if process.isRunning {
                            kill(process.processIdentifier, SIGKILL)
                        }
                    }
                }

                box.timeoutItem = timeoutItem

                process.terminationHandler = { proc in
                    group.wait()
                    box.lock.lock()
                    box.timeoutItem?.cancel()
                    let timedOut = box.timedOut
                    let stdout = box.stdout
                    let stderr = box.stderr
                    box.lock.unlock()
                    if timedOut {
                        continuation.resume(
                            throwing: CLIError.timedOut(command: commandLabel, seconds: Int(timeout))
                        )
                    } else {
                        continuation.resume(
                            returning: CLIOutput(exitCode: proc.terminationStatus, stdout: stdout, stderr: stderr)
                        )
                    }
                }

                // Enter before launching: a command that exits at once must
                // not find the group empty and report before its output is read.
                group.enter()
                group.enter()
                do {
                    try process.run()
                } catch {
                    group.leave()
                    group.leave()
                    continuation.resume(throwing: error)
                    return
                }

                DispatchQueue.global(qos: .userInitiated).async {
                    let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    box.lock.lock()
                    box.stdout = data
                    box.lock.unlock()
                    group.leave()
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    let data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    box.lock.lock()
                    box.stderr = data
                    box.lock.unlock()
                    group.leave()
                }
                if timeout > 0 {
                    DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timeoutItem)
                }
            }
        }.value
    }
}

public extension CLIExecuting {
    func runJSON<T: Decodable>(_ arguments: [String], as type: T.Type) async throws -> T {
        let output = try await execute(arguments: arguments)
        let decoder = JSONDecoder()

        if !output.stdout.isEmpty {
            if let decoded = try? decoder.decode(T.self, from: output.stdout) {
                return decoded
            }
            if let errEnvelope = try? decoder.decode(ErrorEnvelope.self, from: output.stdout),
               let msg = errEnvelope.error, !msg.isEmpty {
                throw CLIError.backendError(msg)
            }
        }

        if output.exitCode != 0 {
            let detail = output.stderrString.isEmpty ? output.stdoutString : output.stderrString
            throw CLIError.nonZeroExit(code: output.exitCode, message: detail)
        }

        do {
            return try decoder.decode(T.self, from: output.stdout)
        } catch {
            throw CLIError.invalidJSON(error.localizedDescription)
        }
    }
}

private struct ErrorEnvelope: Decodable {
    let ok: Bool?
    let error: String?
}
