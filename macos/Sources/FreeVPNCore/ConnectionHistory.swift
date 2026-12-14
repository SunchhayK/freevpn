import Foundation

/// One finished tunnel session in the local history log.
public struct ConnectionSession: Codable, Identifiable, Equatable, Sendable {
    public enum EndReason: String, Codable, Sendable {
        case user
        case dropped
        case rotated
        case switched
        case unknown
    }

    public let id: UUID
    public let countryCode: String
    public let countryName: String
    public let provider: String
    public let providerName: String
    public let server: String
    public let ip: String
    /// "City, Region" the session exited in; nil in entries saved before it was recorded.
    public let location: String?
    public let startedAt: Date
    public let endedAt: Date
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    public let endReason: EndReason

    public init(
        id: UUID = UUID(),
        countryCode: String,
        countryName: String = "",
        provider: String = "",
        providerName: String = "",
        server: String = "",
        ip: String = "",
        location: String? = nil,
        startedAt: Date,
        endedAt: Date,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        endReason: EndReason = .user
    ) {
        self.id = id
        self.countryCode = countryCode.uppercased()
        self.countryName = countryName
        self.provider = provider
        self.providerName = providerName
        self.server = server
        self.ip = ip
        self.location = (location?.isEmpty ?? true) ? nil : location
        self.startedAt = startedAt
        self.endedAt = max(startedAt, endedAt)
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.endReason = endReason
    }

    public var duration: TimeInterval {
        endedAt.timeIntervalSince(startedAt)
    }

    public var totalBytes: UInt64 {
        bytesIn &+ bytesOut
    }
}

/// Aggregate numbers shown at the top of the History view.
public struct HistorySummary: Equatable, Sendable {
    public let sessionCount: Int
    public let totalDuration: TimeInterval
    public let totalBytesIn: UInt64
    public let totalBytesOut: UInt64
    public let dropCount: Int
    /// Country with the most connected time, if any.
    public let topCountryCode: String?

    public init(sessions: [ConnectionSession]) {
        sessionCount = sessions.count
        totalDuration = sessions.reduce(0) { $0 + $1.duration }
        totalBytesIn = sessions.reduce(0) { $0 &+ $1.bytesIn }
        totalBytesOut = sessions.reduce(0) { $0 &+ $1.bytesOut }
        dropCount = sessions.filter { $0.endReason == .dropped }.count
        var byCountry: [String: TimeInterval] = [:]
        for session in sessions where !session.countryCode.isEmpty {
            byCountry[session.countryCode, default: 0] += session.duration
        }
        topCountryCode = byCountry.max { lhs, rhs in
            lhs.value == rhs.value ? lhs.key > rhs.key : lhs.value < rhs.value
        }?.key
    }
}

/// The session currently being recorded; becomes a `ConnectionSession` when it ends.
public struct ActiveSession: Equatable, Sendable {
    public var snapshot: TunnelSnapshot
    public var startedAt: Date
    public var bytesIn: UInt64 = 0
    public var bytesOut: UInt64 = 0

    public init(snapshot: TunnelSnapshot, startedAt: Date) {
        self.snapshot = snapshot
        self.startedAt = startedAt
    }

    public func finished(at endedAt: Date, reason: ConnectionSession.EndReason) -> ConnectionSession {
        ConnectionSession(
            countryCode: snapshot.countryCode,
            countryName: snapshot.countryName,
            provider: snapshot.provider,
            providerName: snapshot.providerName,
            server: snapshot.server,
            ip: snapshot.ip,
            location: snapshot.location,
            startedAt: startedAt,
            endedAt: endedAt,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            endReason: reason
        )
    }
}

/// Newest-first session log stored as JSON in Application Support.
@MainActor
public final class ConnectionHistoryStore: ObservableObject {
    public static let maxSessions = 500

    @Published public private(set) var sessions: [ConnectionSession] = []

    /// nil keeps history in memory only (previews and tests).
    public let fileURL: URL?

    public init(fileURL: URL?) {
        self.fileURL = fileURL
        self.sessions = Self.load(from: fileURL)
    }

    /// `~/Library/Application Support/FreeVPN/history.json`
    public static var defaultFileURL: URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        return base
            .appendingPathComponent("FreeVPN", isDirectory: true)
            .appendingPathComponent("history.json")
    }

    public var summary: HistorySummary {
        HistorySummary(sessions: sessions)
    }

    public func record(_ session: ConnectionSession) {
        // Sub-second blips (a failed switch, a status race) are noise.
        guard session.duration >= 1 else { return }
        sessions.insert(session, at: 0)
        if sessions.count > Self.maxSessions {
            sessions.removeLast(sessions.count - Self.maxSessions)
        }
        save()
    }

    public func clear() {
        sessions = []
        save()
    }

    private func save() {
        guard let fileURL else { return }
        do {
            try FileManager.default.createDirectory(
                at: fileURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(sessions).write(to: fileURL, options: .atomic)
        } catch {
            // History is best effort; never break the tunnel UI over it.
        }
    }

    private static func load(from fileURL: URL?) -> [ConnectionSession] {
        guard let fileURL, let data = try? Data(contentsOf: fileURL) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = (try? decoder.decode([ConnectionSession].self, from: data)) ?? []
        return Array(decoded.sorted { $0.startedAt > $1.startedAt }.prefix(maxSessions))
    }
}
