import Foundation

/// Snapshot of the tunnel details a notification or history entry needs.
public struct TunnelSnapshot: Equatable, Sendable {
    public let countryCode: String
    public let countryName: String
    public let provider: String
    public let providerName: String
    public let server: String
    public let ip: String
    /// "City, Region" of the exit (or the relay when the exit is unknown).
    public let location: String

    public init(
        countryCode: String,
        countryName: String = "",
        provider: String = "",
        providerName: String = "",
        server: String = "",
        ip: String = "",
        location: String = ""
    ) {
        self.countryCode = countryCode.uppercased()
        self.countryName = countryName
        self.provider = provider
        self.providerName = providerName
        self.server = server
        self.ip = ip
        self.location = location
    }

    public init(status: VPNStatusResponse) {
        self.init(
            countryCode: status.country,
            countryName: status.countryName,
            provider: status.provider,
            providerName: status.providerName,
            server: status.server,
            ip: status.ip,
            location: status.location
        )
    }

    /// "Seattle, Washington, United States" or the country label alone.
    public var placeLabel: String {
        location.isEmpty ? countryLabel : PlaceFormatter.format([location, countryLabel])
    }

    /// "United States (US)" or just the code when the name is unknown.
    public var countryLabel: String {
        if countryName.isEmpty {
            return countryCode.isEmpty ? "Unknown country" : countryCode
        }
        return countryCode.isEmpty ? countryName : "\(countryName) (\(countryCode))"
    }
}

/// What the app tells the user about, and what the history log records.
public enum ConnectionEvent: Equatable, Sendable {
    /// A new tunnel came up (also after switching country, or a successful reconnect).
    case connected(TunnelSnapshot, reconnected: Bool)
    /// The user stopped the tunnel.
    case disconnected(TunnelSnapshot)
    /// The tunnel went down without the user asking.
    case dropped(TunnelSnapshot)
    /// Rotate moved the tunnel to a new relay.
    case rotated(from: TunnelSnapshot, to: TunnelSnapshot)
    /// Auto-reconnect gave up after its last attempt.
    case reconnectFailed(TunnelSnapshot, attempts: Int)
}

/// Why the app is changing the tunnel; decides how a status change is read.
public enum TransitionIntent: Equatable, Sendable {
    /// Background status poll: nobody asked for a change.
    case poll
    case connect
    case disconnect
    case rotate
}

public enum ConnectionEventClassifier {
    /// Maps a status change to a user-facing event, or nil when nothing worth
    /// reporting happened (for example, a poll that only refreshed counters).
    public static func classify(
        previous: VPNStatusResponse,
        current: VPNStatusResponse,
        intent: TransitionIntent,
        reconnecting: Bool = false
    ) -> ConnectionEvent? {
        let before = TunnelSnapshot(status: previous)
        let after = TunnelSnapshot(status: current)

        switch (previous.running, current.running) {
        case (false, true):
            return .connected(after, reconnected: reconnecting)
        case (true, false):
            switch intent {
            case .disconnect, .connect:
                // A stop, or a failed switch the user started: not a surprise.
                return .disconnected(before)
            case .poll:
                // Someone else stopped it on purpose (a terminal, `vpn watch`,
                // another copy of this app): also not a drop, so no reconnect
                // fights their decision. A crash leaves no stop reason behind.
                return current.isDeliberateStop ? .disconnected(before) : .dropped(before)
            case .rotate:
                return .dropped(before)
            }
        case (true, true):
            let moved = before.countryCode != after.countryCode
                || before.server != after.server
                || previous.pid != current.pid
            switch intent {
            case .rotate:
                return moved || (!after.ip.isEmpty && before.ip != after.ip)
                    ? .rotated(from: before, to: after) : nil
            case .connect:
                return moved ? .connected(after, reconnected: false) : nil
            case .poll:
                // A new OpenVPN process the app did not start: a terminal
                // `vpn start --switch`, or `vpn watch` reconnecting. Only the
                // pid counts here; a poll whose exit lookup failed can come
                // back with an empty country for the very same tunnel.
                if let old = previous.pid, let new = current.pid, old != new {
                    return .connected(after, reconnected: false)
                }
                return nil
            case .disconnect:
                return nil
            }
        case (false, false):
            return nil
        }
    }
}

/// Exponential backoff for auto-reconnect: 2 s, 4 s, 8 s, then give up.
public struct ReconnectPolicy: Equatable, Sendable {
    public let maxAttempts: Int
    public let baseDelay: TimeInterval
    public let multiplier: Double
    public let maxDelay: TimeInterval

    public static let standard = ReconnectPolicy()

    public init(maxAttempts: Int = 3, baseDelay: TimeInterval = 2, multiplier: Double = 2, maxDelay: TimeInterval = 30) {
        self.maxAttempts = max(1, maxAttempts)
        self.baseDelay = max(0, baseDelay)
        self.multiplier = max(1, multiplier)
        self.maxDelay = max(self.baseDelay, maxDelay)
    }

    /// Delay before 1-based `attempt`, or nil once attempts are used up.
    public func delay(beforeAttempt attempt: Int) -> TimeInterval? {
        guard attempt >= 1, attempt <= maxAttempts else { return nil }
        let raw = baseDelay * pow(multiplier, Double(attempt - 1))
        return min(raw, maxDelay)
    }
}

/// Auto-reconnect progress, shown as a banner in the popover.
public enum ReconnectState: Equatable, Sendable {
    case idle
    /// Sleeping before `attempt`.
    case waiting(country: String, attempt: Int, maxAttempts: Int, delay: TimeInterval)
    /// Running `vpn start` for `attempt`.
    case connecting(country: String, attempt: Int, maxAttempts: Int)
    /// Offline: retries resume when the network comes back.
    case waitingForNetwork(country: String)
    case failed(country: String, attempts: Int)

    public var isActive: Bool {
        switch self {
        case .waiting, .connecting, .waitingForNetwork:
            return true
        case .idle, .failed:
            return false
        }
    }

    public var country: String? {
        switch self {
        case .idle:
            return nil
        case .waiting(let country, _, _, _), .connecting(let country, _, _),
             .waitingForNetwork(let country), .failed(let country, _):
            return country
        }
    }

    public var message: String { message(naming: { $0 }) }

    /// Banner copy; `naming` turns the stored country code into a display name.
    /// One line for the status card's subtitle; the banner's longer text is for the failure only.
    public func shortMessage(naming: (String) -> String) -> String {
        switch self {
        case .idle:
            return ""
        case .waiting(let country, let attempt, let maxAttempts, let delay):
            return "Retrying \(naming(country)) in \(Int(delay.rounded())) s (\(attempt) of \(maxAttempts))"
        case .connecting(let country, let attempt, let maxAttempts):
            return "Reconnecting to \(naming(country)) (\(attempt) of \(maxAttempts))"
        case .waitingForNetwork(let country):
            return "Will reconnect to \(naming(country)) when the network is back"
        case .failed(let country, let attempts):
            return "Could not reconnect to \(naming(country)) after \(attempts) attempts"
        }
    }

    public func message(naming: (String) -> String) -> String {
        switch self {
        case .idle:
            return ""
        case .waiting(let country, let attempt, let maxAttempts, let delay):
            return "Connection dropped. Reconnecting to \(naming(country)) in \(Int(delay.rounded())) s (attempt \(attempt) of \(maxAttempts))"
        case .connecting(let country, let attempt, let maxAttempts):
            return "Reconnecting to \(naming(country)) (attempt \(attempt) of \(maxAttempts))…"
        case .waitingForNetwork(let country):
            return "No internet. Will reconnect to \(naming(country)) when the network is back."
        case .failed(let country, let attempts):
            return "Could not reconnect to \(naming(country)) after \(attempts) attempts."
        }
    }
}
