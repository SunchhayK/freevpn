import Foundation

/// One row of `us-proxy doctor --json`.
public struct DoctorCheck: Codable, Identifiable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable {
        case pass
        case warn
        case fail
        case unknown

        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Status(rawValue: raw.lowercased()) ?? .unknown
        }
    }

    public let id: String
    public let label: String
    public let status: Status
    public let detail: String
    /// What to do about it, when the CLI has a suggestion (often a command to run).
    public let hint: String

    public init(id: String, label: String, status: Status, detail: String = "", hint: String = "") {
        self.id = id
        self.label = label
        self.status = status
        self.detail = detail
        self.hint = hint
    }

    enum CodingKeys: String, CodingKey {
        case id, label, status, detail, hint
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        label = try container.decodeIfPresent(String.self, forKey: .label) ?? id
        status = try container.decodeIfPresent(Status.self, forKey: .status) ?? .unknown
        detail = try container.decodeIfPresent(String.self, forKey: .detail) ?? ""
        hint = try container.decodeIfPresent(String.self, forKey: .hint) ?? ""
    }
}

/// `us-proxy doctor --json`: `{ok, checks: [{id, label, status, detail, hint}]}`.
public struct DoctorReport: Codable, Equatable, Sendable {
    public let ok: Bool
    public let checks: [DoctorCheck]

    public init(ok: Bool, checks: [DoctorCheck]) {
        self.ok = ok
        self.checks = checks
    }

    enum CodingKeys: String, CodingKey {
        case ok, checks
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        checks = try container.decode([DoctorCheck].self, forKey: .checks)
        ok = try container.decodeIfPresent(Bool.self, forKey: .ok) ?? !checks.contains { $0.status == .fail }
    }

    public func count(_ status: DoctorCheck.Status) -> Int {
        checks.filter { $0.status == status }.count
    }
}

/// Runs the doctor command for the Diagnostics tab. `.unavailable` means the
/// CLI has no doctor command (older build) and the tab should hide itself;
/// any other error is `.failed`, shown in the tab with a way to run again.
@MainActor
public final class DiagnosticsModel: ObservableObject {
    public enum State: Equatable {
        case idle
        case loading
        case loaded(DoctorReport)
        case failed(String)
        case unavailable(String)
    }

    @Published public private(set) var state: State = .idle
    @Published public private(set) var lastRun: Date?

    private let cli: CLIExecuting

    public init(cli: CLIExecuting) {
        self.cli = cli
    }

    public var isAvailable: Bool {
        if case .unavailable = state { return false }
        return true
    }

    public var isLoading: Bool {
        state == .loading
    }

    /// True only when argparse rejected `doctor` as an unknown command:
    /// "us-proxy: error: argument <command>: invalid choice: 'doctor' (choose from ...)".
    /// A missing CLI, a crash or bad JSON is a problem the tab should show.
    public nonisolated static func isUnsupportedCommand(_ error: Error) -> Bool {
        guard case CLIError.nonZeroExit(_, let message) = error else { return false }
        let text = message.lowercased()
        return text.contains("invalid choice") && text.contains("'doctor'")
    }

    public func run() async {
        guard state != .loading else { return }
        let previous = state
        state = .loading
        do {
            let report = try await cli.runJSON(["doctor", "--json"], as: DoctorReport.self)
            state = .loaded(report)
            lastRun = Date()
        } catch {
            if Self.isUnsupportedCommand(error) {
                state = .unavailable(error.localizedDescription)
            } else if case .loaded = previous {
                // Keep an earlier good report if a re-run fails transiently.
                state = previous
            } else {
                state = .failed(error.localizedDescription)
            }
        }
    }

    /// Fixture for previews.
    public func seed(_ report: DoctorReport) {
        state = .loaded(report)
        lastRun = Date()
    }
}
