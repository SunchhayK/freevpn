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
    case executableNotFound(String)
    case nonZeroExit(code: Int32, message: String)
    case invalidJSON(String)
    case backendError(String)

    public var errorDescription: String? {
        switch self {
        case .executableNotFound(let path):
            return "us-proxy CLI not found at \(path)"
        case .nonZeroExit(let code, let message):
            return message.isEmpty ? "CLI exited with status \(code)" : message
        case .invalidJSON(let detail):
            return "Invalid JSON from us-proxy: \(detail)"
        case .backendError(let message):
            return message
        }
    }
}

public enum CLIPathLocator {
    /// True for `swift build`/`swift test` (debug) binaries, false for the
    /// release bundle `build-app.sh` produces.
    public static let isDeveloperBuild: Bool = {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }()

    /// The CLI shipped inside the app bundle (`build-app.sh` copies `us-proxy`
    /// and the `us_proxy` package into `Contents/Resources`).
    public static func bundledPath(bundleURL: URL) -> String {
        bundleURL.appendingPathComponent("Contents/Resources/us-proxy").path
    }

    /// Kept for callers that still spell it this way.
    public static func fallbackPath(bundleURL: URL) -> String {
        bundledPath(bundleURL: bundleURL)
    }

    /// Resolve the CLI the app will execute.
    ///
    /// The bundled copy always wins when it exists: a release app must never
    /// run a `us-proxy` it finds elsewhere on disk, and must not let the
    /// environment redirect it.  Developer builds (`swift run`, the test
    /// target, `us-proxy-menu`) additionally honour `US_PROXY_CLI` and look
    /// for the repo checkout by walking up from the bundle or executable.
    /// The current directory is never searched.
    public static func resolveCLIPath(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        bundleURL: URL = Bundle.main.bundleURL,
        executablePath: String? = CommandLine.arguments.first,
        developerBuild: Bool = isDeveloperBuild,
        isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }
    ) -> String {
        let bundled = bundledPath(bundleURL: bundleURL)
        if isExecutable(bundled) {
            return bundled
        }
        guard developerBuild else {
            // Release build without its bundled CLI: executing this path fails
            // with a clear "not executable" error instead of picking a stray file.
            return bundled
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

        return bundled
    }
}

public final class ProcessCLIExecutor: CLIExecuting, Sendable {
    public let cliPath: String

    public init(cliPath: String = CLIPathLocator.resolveCLIPath()) {
        self.cliPath = cliPath
    }

    public func execute(arguments: [String]) async throws -> CLIOutput {
        let resolvedPath = cliPath
        return try await Task.detached(priority: .userInitiated) {
            guard FileManager.default.isExecutableFile(atPath: resolvedPath) else {
                throw CLIError.executableNotFound(resolvedPath)
            }

            let process = Process()
            process.executableURL = URL(fileURLWithPath: resolvedPath)
            process.arguments = arguments

            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe

            return try await withCheckedThrowingContinuation { continuation in
                let group = DispatchGroup()
                final class DataBox: @unchecked Sendable {
                    var data = Data()
                }
                let stdoutBox = DataBox()
                let stderrBox = DataBox()

                process.terminationHandler = { proc in
                    group.wait()
                    continuation.resume(
                        returning: CLIOutput(
                            exitCode: proc.terminationStatus,
                            stdout: stdoutBox.data,
                            stderr: stderrBox.data
                        )
                    )
                }

                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: error)
                    return
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    stdoutBox.data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    stderrBox.data = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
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
