import Foundation

// MARK: - Lenient numbers

/// The CLI is Python: a number can arrive as 25, 25.0, 25.6 or "25" (state
/// files written by an older version, caches). One such value used to fail
/// the whole response with "The data couldn't be read because it isn't in
/// the correct format." These read any of those shapes and give nil for
/// null, a missing key or something that is no number at all.
extension KeyedDecodingContainer {
    func lenientDouble(forKey key: Key) -> Double? {
        if let value = try? decodeIfPresent(Double.self, forKey: key) {
            return value.isFinite ? value : nil
        }
        if let text = try? decodeIfPresent(String.self, forKey: key),
           let value = Double(text.trimmingCharacters(in: .whitespaces)), value.isFinite {
            return value
        }
        return nil
    }

    func lenientInt(forKey key: Key) -> Int? {
        if let value = try? decodeIfPresent(Int.self, forKey: key) {
            return value
        }
        // Int(exactly:) instead of a bounds check: Double(Int.max) rounds up
        // to 2^63, so `value <= Double(Int.max)` let 2^63 through to a trap.
        guard let value = lenientDouble(forKey: key) else { return nil }
        return Int(exactly: value.rounded())
    }

    /// Byte counters: never negative.
    func lenientUInt64(forKey key: Key) -> UInt64? {
        if let value = try? decodeIfPresent(UInt64.self, forKey: key) {
            return value
        }
        guard let value = lenientDouble(forKey: key) else { return nil }
        guard value > 0 else { return 0 }
        // Double(UInt64.max) is 2^64; anything that does not fit is the top.
        return UInt64(exactly: value.rounded()) ?? UInt64.max
    }

    /// A string that may be null or missing.
    func lenientString(forKey key: Key) -> String? {
        guard let value = try? decodeIfPresent(String.self, forKey: key), !value.isEmpty else { return nil }
        return value
    }
}

// MARK: - Providers (`vpn providers --json`)

public struct ProvidersResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let providers: [ProviderInfo]
    public let error: String?

    public init(ok: Bool, providers: [ProviderInfo], error: String? = nil) {
        self.ok = ok
        self.providers = providers
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, providers, error
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        providers = try container.decodeIfPresent([ProviderInfo].self, forKey: .providers) ?? []
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct ProviderInfo: Codable, Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let description: String
    public let requiresAuth: Bool
    public let available: Bool
    public let serverCount: Int
    public let countryCount: Int
    public let error: String?

    public init(
        id: String,
        name: String,
        description: String = "",
        requiresAuth: Bool = false,
        available: Bool = true,
        serverCount: Int = 0,
        countryCount: Int = 0,
        error: String? = nil
    ) {
        self.id = id
        self.name = name
        self.description = description
        self.requiresAuth = requiresAuth
        self.available = available
        self.serverCount = serverCount
        self.countryCount = countryCount
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, description, available, error
        case requiresAuth = "requires_auth"
        case serverCount = "server_count"
        case countryCount = "country_count"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = container.lenientString(forKey: .name) ?? id
        description = try container.decodeIfPresent(String.self, forKey: .description) ?? ""
        requiresAuth = try container.decodeIfPresent(Bool.self, forKey: .requiresAuth) ?? false
        available = try container.decodeIfPresent(Bool.self, forKey: .available) ?? true
        serverCount = container.lenientInt(forKey: .serverCount) ?? 0
        countryCount = container.lenientInt(forKey: .countryCount) ?? 0
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

// MARK: - Countries (`vpn countries --json`)

public struct CountriesResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let countries: [CountryInfo]
    public let providersQueried: [String]
    public let providerErrors: [String: String]
    public let error: String?

    public init(
        ok: Bool,
        countries: [CountryInfo],
        providersQueried: [String] = [],
        providerErrors: [String: String] = [:],
        error: String? = nil
    ) {
        self.ok = ok
        self.countries = countries
        self.providersQueried = providersQueried
        self.providerErrors = providerErrors
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, countries, error
        case providersQueried = "providers_queried"
        case providerErrors = "provider_errors"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        countries = try container.decodeIfPresent([CountryInfo].self, forKey: .countries) ?? []
        providersQueried = try container.decodeIfPresent([String].self, forKey: .providersQueried) ?? []
        providerErrors = try container.decodeIfPresent([String: String].self, forKey: .providerErrors) ?? [:]
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

/// One provider's server count and latency inside a country, fastest first.
public struct CountryProviderInfo: Codable, Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let servers: Int
    public let bestPingMs: Int?
    public let measuredPingMs: Int?
    public let reachable: Bool?
    public let bestSpeedMbps: Double?
    /// Cities this provider's relays sit in, when known.
    public let cities: [String]

    public init(
        id: String,
        name: String,
        servers: Int = 0,
        bestPingMs: Int? = nil,
        measuredPingMs: Int? = nil,
        reachable: Bool? = nil,
        bestSpeedMbps: Double? = nil,
        cities: [String] = []
    ) {
        self.id = id
        self.name = name
        self.servers = servers
        self.bestPingMs = bestPingMs
        self.measuredPingMs = measuredPingMs
        self.reachable = reachable
        self.bestSpeedMbps = bestSpeedMbps
        self.cities = cities
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, servers, reachable, cities
        case bestPingMs = "best_ping_ms"
        case measuredPingMs = "measured_ping_ms"
        case bestSpeedMbps = "best_speed_mbps"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = container.lenientString(forKey: .name) ?? id
        servers = container.lenientInt(forKey: .servers) ?? 0
        bestPingMs = container.lenientInt(forKey: .bestPingMs)
        measuredPingMs = container.lenientInt(forKey: .measuredPingMs)
        reachable = try container.decodeIfPresent(Bool.self, forKey: .reachable)
        bestSpeedMbps = container.lenientDouble(forKey: .bestSpeedMbps)
        cities = try container.decodeIfPresent([String].self, forKey: .cities) ?? []
    }
}

public struct CountryInfo: Codable, Identifiable, Sendable, Equatable, Hashable {
    public var id: String { code.uppercased() }
    public let code: String
    public let name: String
    public let region: String
    public let servers: Int
    public let providers: [String]
    public let bestPingMs: Int?
    public let bestSpeedMbps: Double?
    public let providerDetails: [CountryProviderInfo]
    public let bestProvider: String?
    public let latencyMeasured: Bool
    /// Known relay cities in this country, most relays first.
    public let cities: [String]

    public init(
        code: String,
        name: String,
        region: String,
        servers: Int,
        providers: [String] = [],
        bestPingMs: Int? = nil,
        bestSpeedMbps: Double? = nil,
        providerDetails: [CountryProviderInfo] = [],
        bestProvider: String? = nil,
        latencyMeasured: Bool = false,
        cities: [String] = []
    ) {
        self.code = code
        self.name = name
        self.region = region
        self.servers = servers
        self.providers = providers
        self.bestPingMs = bestPingMs
        self.bestSpeedMbps = bestSpeedMbps
        self.providerDetails = providerDetails
        self.bestProvider = bestProvider
        self.latencyMeasured = latencyMeasured
        self.cities = cities
    }

    private enum CodingKeys: String, CodingKey {
        case code, name, region, servers, providers, cities
        case bestPingMs = "best_ping_ms"
        case bestSpeedMbps = "best_speed_mbps"
        case providerDetails = "provider_details"
        case bestProvider = "best_provider"
        case latencyMeasured = "latency_measured"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        code = try container.decode(String.self, forKey: .code)
        name = container.lenientString(forKey: .name) ?? code.uppercased()
        region = try container.decodeIfPresent(String.self, forKey: .region) ?? "Other"
        servers = container.lenientInt(forKey: .servers) ?? 0
        providers = try container.decodeIfPresent([String].self, forKey: .providers) ?? []
        bestPingMs = container.lenientInt(forKey: .bestPingMs)
        bestSpeedMbps = container.lenientDouble(forKey: .bestSpeedMbps)
        providerDetails = try container.decodeIfPresent([CountryProviderInfo].self, forKey: .providerDetails) ?? []
        bestProvider = try container.decodeIfPresent(String.self, forKey: .bestProvider)
        latencyMeasured = try container.decodeIfPresent(Bool.self, forKey: .latencyMeasured) ?? false
        cities = try container.decodeIfPresent([String].self, forKey: .cities) ?? []
    }

    /// "Tokyo, Osaka +2": the first few known cities, or "" when none are known.
    public func citiesSummary(limit: Int = 3) -> String {
        PlaceFormatter.summary(cities, limit: limit)
    }

    /// A copy carrying freshly probed per-provider latency (fastest first).
    public func withProviderLatency(_ details: [CountryProviderInfo]) -> CountryInfo {
        guard let best = details.first else { return self }
        // Probed providers first (fastest first), then any the probe did not
        // return: a provider whose feed failed during the probe still serves
        // this country, and dropping it hid the row from that provider filter.
        let probed = details.map(\.id)
        let missing = providers.filter { id in !probed.contains { $0.caseInsensitiveCompare(id) == .orderedSame } }
        return CountryInfo(
            code: code,
            name: name,
            region: region,
            servers: servers,
            providers: probed + missing,
            bestPingMs: best.bestPingMs ?? bestPingMs,
            bestSpeedMbps: bestSpeedMbps,
            providerDetails: details,
            bestProvider: best.id,
            latencyMeasured: best.measuredPingMs != nil,
            cities: cities
        )
    }
}

// MARK: - Servers (`vpn list --country <CC> --json`)

public struct ServersResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let country: String
    public let countryName: String
    public let servers: [ServerInfo]
    public let providers: [CountryProviderInfo]
    public let error: String?

    public init(
        ok: Bool,
        country: String,
        countryName: String,
        servers: [ServerInfo],
        providers: [CountryProviderInfo] = [],
        error: String? = nil
    ) {
        self.ok = ok
        self.country = country
        self.countryName = countryName
        self.servers = servers
        self.providers = providers
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, country, servers, providers, error
        case countryName = "country_name"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        country = try container.decodeIfPresent(String.self, forKey: .country) ?? ""
        countryName = try container.decodeIfPresent(String.self, forKey: .countryName) ?? ""
        servers = try container.decodeIfPresent([ServerInfo].self, forKey: .servers) ?? []
        providers = try container.decodeIfPresent([CountryProviderInfo].self, forKey: .providers) ?? []
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

public struct ServerInfo: Codable, Identifiable, Sendable, Equatable, Hashable {
    public let id: String
    public let provider: String
    public let providerName: String
    public let hostname: String
    public let ip: String
    public let port: Int
    public let proto: String
    public let countryCode: String
    public let countryName: String
    public let city: String
    /// State, province or area inside the country.
    public let region: String
    public let score: Int
    public let pingMs: Int?
    public let speedMbps: Double?
    public let sessions: Int
    public let uptime: Int
    public let measuredPingMs: Int?
    public let reachable: Bool?

    /// "Seattle, Washington", or "" when the relay's city is unknown.
    public var location: String {
        PlaceFormatter.format([city, region])
    }

    public init(
        id: String,
        provider: String,
        providerName: String,
        hostname: String,
        ip: String,
        port: Int,
        proto: String,
        countryCode: String,
        countryName: String,
        city: String = "",
        region: String = "",
        score: Int = 0,
        pingMs: Int? = nil,
        speedMbps: Double? = nil,
        sessions: Int = 0,
        uptime: Int = 0,
        measuredPingMs: Int? = nil,
        reachable: Bool? = nil
    ) {
        self.id = id
        self.provider = provider
        self.providerName = providerName
        self.hostname = hostname
        self.ip = ip
        self.port = port
        self.proto = proto
        self.countryCode = countryCode
        self.countryName = countryName
        self.city = city
        self.region = region
        self.score = score
        self.pingMs = pingMs
        self.speedMbps = speedMbps
        self.sessions = sessions
        self.uptime = uptime
        self.measuredPingMs = measuredPingMs
        self.reachable = reachable
    }

    private enum CodingKeys: String, CodingKey {
        case id, provider, hostname, ip, port, proto, city, region, score, sessions, uptime, reachable
        case providerName = "provider_name"
        case countryCode = "country_code"
        case countryName = "country_name"
        case pingMs = "ping_ms"
        case speedMbps = "speed_mbps"
        case measuredPingMs = "measured_ping_ms"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        provider = try container.decodeIfPresent(String.self, forKey: .provider) ?? ""
        providerName = try container.decodeIfPresent(String.self, forKey: .providerName) ?? provider
        hostname = try container.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        ip = try container.decodeIfPresent(String.self, forKey: .ip) ?? ""
        port = container.lenientInt(forKey: .port) ?? 1194
        proto = try container.decodeIfPresent(String.self, forKey: .proto) ?? "udp"
        countryCode = try container.decodeIfPresent(String.self, forKey: .countryCode) ?? ""
        countryName = try container.decodeIfPresent(String.self, forKey: .countryName) ?? ""
        city = try container.decodeIfPresent(String.self, forKey: .city) ?? ""
        region = try container.decodeIfPresent(String.self, forKey: .region) ?? ""
        score = container.lenientInt(forKey: .score) ?? 0
        pingMs = container.lenientInt(forKey: .pingMs)
        speedMbps = container.lenientDouble(forKey: .speedMbps)
        sessions = container.lenientInt(forKey: .sessions) ?? 0
        uptime = container.lenientInt(forKey: .uptime) ?? 0
        measuredPingMs = container.lenientInt(forKey: .measuredPingMs)
        reachable = try container.decodeIfPresent(Bool.self, forKey: .reachable)
    }
}

// MARK: - Status / Start / Rotate (`vpn status|start|rotate --json`)

public struct ActiveServerEndpoint: Codable, Sendable, Equatable, Hashable {
    public let ip: String
    public let port: Int
    public let proto: String
    public let hostname: String

    public init(ip: String, port: Int, proto: String, hostname: String) {
        self.ip = ip
        self.port = port
        self.proto = proto
        self.hostname = hostname
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ip = try container.decodeIfPresent(String.self, forKey: .ip) ?? ""
        port = container.lenientInt(forKey: .port) ?? 0
        proto = try container.decodeIfPresent(String.self, forKey: .proto) ?? ""
        hostname = try container.decodeIfPresent(String.self, forKey: .hostname) ?? ""
    }
}

public struct VPNStatusResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let running: Bool
    public let pid: Int?
    public let country: String
    public let countryName: String
    public let provider: String
    public let providerName: String
    public let server: String
    public let remote: String
    public let hostname: String
    public let ip: String
    /// City of the verified exit (empty until it is known).
    public let city: String
    /// State, province or area of the verified exit.
    public let region: String
    /// City / area of the relay being dialed or in use.
    public let serverCity: String
    public let serverRegion: String
    /// Best known "City, Region": the exit's, else the relay's.
    public let location: String
    /// Where `location` came from: "egress", "server" or "".
    public let locationSource: String
    public let egress: String
    public let firewall: Bool
    public let dns: String
    public let tunnelIf: String
    public let connectedAt: Double?
    public let pingMs: Int?
    public let speedMbps: Double?
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    public let servers: [ActiveServerEndpoint]
    public let started: Bool?
    public let alreadyRunning: Bool?
    public let helperInstalled: Bool?
    /// Provider the user pinned; empty in Auto (lowest-latency) mode.
    public let requestedProvider: String
    /// True when the tunnel picks the fastest provider automatically.
    public let autoProvider: Bool
    /// Why the last tunnel went down, as the CLI recorded it: "stopped",
    /// "switched", "rotated", "rollback"; "" while running or after a crash.
    public let stopReason: String
    public let stoppedAt: Double?
    /// OpenVPN's own state ("CONNECTED", "RECONNECTING", "WAIT", …) from
    /// its management socket; "" from an older CLI or when nothing runs.
    public let tunnelState: String
    public let error: String?

    public init(
        ok: Bool = true,
        running: Bool = false,
        pid: Int? = nil,
        country: String = "",
        countryName: String = "",
        provider: String = "",
        providerName: String = "",
        server: String = "",
        remote: String = "",
        hostname: String = "",
        ip: String = "",
        city: String = "",
        region: String = "",
        serverCity: String = "",
        serverRegion: String = "",
        location: String? = nil,
        locationSource: String? = nil,
        egress: String = "",
        firewall: Bool = false,
        dns: String = "",
        tunnelIf: String = "",
        connectedAt: Double? = nil,
        pingMs: Int? = nil,
        speedMbps: Double? = nil,
        bytesIn: UInt64 = 0,
        bytesOut: UInt64 = 0,
        servers: [ActiveServerEndpoint] = [],
        started: Bool? = nil,
        alreadyRunning: Bool? = nil,
        helperInstalled: Bool? = nil,
        requestedProvider: String = "",
        autoProvider: Bool? = nil,
        stopReason: String = "",
        stoppedAt: Double? = nil,
        tunnelState: String = "",
        error: String? = nil
    ) {
        self.ok = ok
        self.running = running
        self.pid = pid
        self.country = country
        self.countryName = countryName
        self.provider = provider
        self.providerName = providerName
        self.server = server
        self.remote = remote
        self.hostname = hostname
        self.ip = ip
        self.city = city
        self.region = region
        self.serverCity = serverCity
        self.serverRegion = serverRegion
        let resolved = VPNStatusResponse.resolveLocation(
            running: running,
            city: city,
            region: region,
            serverCity: serverCity,
            serverRegion: serverRegion
        )
        self.location = location ?? resolved.text
        self.locationSource = locationSource ?? resolved.source
        self.egress = egress
        self.firewall = firewall
        self.dns = dns
        self.tunnelIf = tunnelIf
        self.connectedAt = connectedAt
        self.pingMs = pingMs
        self.speedMbps = speedMbps
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.servers = servers
        self.started = started
        self.alreadyRunning = alreadyRunning
        self.helperInstalled = helperInstalled
        self.requestedProvider = requestedProvider
        self.autoProvider = autoProvider ?? requestedProvider.isEmpty
        self.stopReason = stopReason
        self.stoppedAt = stoppedAt
        self.tunnelState = tunnelState
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, running, pid, country, provider, server, remote, hostname, ip, city, region, location
        case egress, firewall, dns, servers, started, error
        case serverCity = "server_city"
        case serverRegion = "server_region"
        case locationSource = "location_source"
        case countryName = "country_name"
        case providerName = "provider_name"
        case tunnelIf = "tunnel_if"
        case connectedAt = "connected_at"
        case pingMs = "ping_ms"
        case speedMbps = "speed_mbps"
        case bytesIn = "bytes_in"
        case bytesOut = "bytes_out"
        case alreadyRunning = "already_running"
        case helperInstalled = "helper_installed"
        case requestedProvider = "requested_provider"
        case autoProvider = "auto_provider"
        case stopReason = "stop_reason"
        case stoppedAt = "stopped_at"
        case tunnelState = "tunnel_state"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        running = try container.decodeIfPresent(Bool.self, forKey: .running) ?? false
        pid = container.lenientInt(forKey: .pid)
        country = try container.decodeIfPresent(String.self, forKey: .country) ?? ""
        countryName = try container.decodeIfPresent(String.self, forKey: .countryName) ?? ""
        provider = try container.decodeIfPresent(String.self, forKey: .provider) ?? ""
        providerName = try container.decodeIfPresent(String.self, forKey: .providerName) ?? ""
        server = try container.decodeIfPresent(String.self, forKey: .server) ?? ""
        remote = try container.decodeIfPresent(String.self, forKey: .remote) ?? ""
        hostname = try container.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        ip = try container.decodeIfPresent(String.self, forKey: .ip) ?? ""
        city = try container.decodeIfPresent(String.self, forKey: .city) ?? ""
        region = try container.decodeIfPresent(String.self, forKey: .region) ?? ""
        serverCity = try container.decodeIfPresent(String.self, forKey: .serverCity) ?? ""
        serverRegion = try container.decodeIfPresent(String.self, forKey: .serverRegion) ?? ""
        let resolved = VPNStatusResponse.resolveLocation(
            running: running,
            city: city,
            region: region,
            serverCity: serverCity,
            serverRegion: serverRegion
        )
        location = try container.decodeIfPresent(String.self, forKey: .location) ?? resolved.text
        locationSource = try container.decodeIfPresent(String.self, forKey: .locationSource) ?? resolved.source
        egress = try container.decodeIfPresent(String.self, forKey: .egress) ?? ""
        firewall = try container.decodeIfPresent(Bool.self, forKey: .firewall) ?? false
        dns = try container.decodeIfPresent(String.self, forKey: .dns) ?? ""
        tunnelIf = try container.decodeIfPresent(String.self, forKey: .tunnelIf) ?? ""
        connectedAt = container.lenientDouble(forKey: .connectedAt)
        pingMs = container.lenientInt(forKey: .pingMs)
        speedMbps = container.lenientDouble(forKey: .speedMbps)
        bytesIn = container.lenientUInt64(forKey: .bytesIn) ?? 0
        bytesOut = container.lenientUInt64(forKey: .bytesOut) ?? 0
        servers = try container.decodeIfPresent([ActiveServerEndpoint].self, forKey: .servers) ?? []
        started = try container.decodeIfPresent(Bool.self, forKey: .started)
        alreadyRunning = try container.decodeIfPresent(Bool.self, forKey: .alreadyRunning)
        helperInstalled = try container.decodeIfPresent(Bool.self, forKey: .helperInstalled)
        requestedProvider = try container.decodeIfPresent(String.self, forKey: .requestedProvider) ?? ""
        autoProvider = try container.decodeIfPresent(Bool.self, forKey: .autoProvider) ?? requestedProvider.isEmpty
        stopReason = try container.decodeIfPresent(String.self, forKey: .stopReason) ?? ""
        stoppedAt = container.lenientDouble(forKey: .stoppedAt)
        tunnelState = (try? container.decodeIfPresent(String.self, forKey: .tunnelState)) ?? ""
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }

    public var displayIP: String {
        running && !ip.isEmpty ? ip : ""
    }

    /// "City, Region" of the relay, or "".
    public var serverLocation: String {
        PlaceFormatter.format([serverCity, serverRegion])
    }

    /// The exit's place when known, else the relay's (older CLIs send neither).
    static func resolveLocation(
        running: Bool,
        city: String,
        region: String,
        serverCity: String,
        serverRegion: String
    ) -> (text: String, source: String) {
        let exit = running ? PlaceFormatter.format([city, region]) : ""
        if !exit.isEmpty {
            return (exit, "egress")
        }
        let relay = PlaceFormatter.format([serverCity, serverRegion])
        if !relay.isEmpty {
            return (relay, "server")
        }
        return ("", "")
    }

    public var killSwitchBlocked: Bool {
        !running && firewall
    }

    /// OpenVPN is alive but not connected to its relay (after sleep or a
    /// relay reset it retries inside one process for up to a minute). The
    /// pid alone would call this Protected; no traffic flows meanwhile.
    public var relayReconnecting: Bool {
        running && !tunnelState.isEmpty && tunnelState != "CONNECTED"
    }

    /// Stop reasons a person (or a deliberate switch / rotate) writes. A tunnel
    /// that died on its own leaves no reason behind, and "rollback" means a
    /// start that failed, so both still count as drops.
    public static let deliberateStopReasons: Set<String> = ["stopped", "switched", "rotated", "user", "quit"]

    /// True when the tunnel is down because something asked for it: this app,
    /// `./us-proxy vpn stop` in a terminal, or `vpn watch`. Never a crash.
    public var isDeliberateStop: Bool {
        !running && Self.deliberateStopReasons.contains(stopReason)
    }

    public func preservingDetails(from previous: VPNStatusResponse) -> VPNStatusResponse {
        VPNStatusResponse(
            ok: ok,
            running: running,
            pid: pid,
            country: country.isEmpty ? previous.country : country,
            countryName: countryName.isEmpty ? previous.countryName : countryName,
            provider: provider.isEmpty ? previous.provider : provider,
            providerName: providerName.isEmpty ? previous.providerName : providerName,
            server: server.isEmpty ? previous.server : server,
            remote: remote.isEmpty ? previous.remote : remote,
            hostname: hostname.isEmpty ? previous.hostname : hostname,
            ip: ip.isEmpty ? previous.ip : ip,
            city: city.isEmpty ? previous.city : city,
            region: city.isEmpty ? previous.region : region,
            serverCity: serverCity.isEmpty ? previous.serverCity : serverCity,
            serverRegion: serverCity.isEmpty ? previous.serverRegion : serverRegion,
            egress: egress,
            firewall: firewall,
            dns: dns.isEmpty ? previous.dns : dns,
            tunnelIf: tunnelIf.isEmpty ? previous.tunnelIf : tunnelIf,
            connectedAt: connectedAt ?? previous.connectedAt,
            pingMs: pingMs ?? previous.pingMs,
            speedMbps: speedMbps ?? previous.speedMbps,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            servers: servers.isEmpty ? previous.servers : servers,
            started: started,
            alreadyRunning: alreadyRunning,
            helperInstalled: helperInstalled ?? previous.helperInstalled,
            requestedProvider: requestedProvider,
            autoProvider: autoProvider,
            tunnelState: tunnelState,
            error: error
        )
    }
}

// MARK: - Stop (`vpn stop --json`)

public struct VPNStopResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let stopped: Bool
    public let wasRunning: Bool
    public let firewall: Bool
    public let error: String?
    /// `vpn status --no-egress --json` as the stop left it. Newer CLIs embed
    /// it so the app does not start a second process to read it; nil from an
    /// older CLI, or when it did not decode.
    public let status: VPNStatusResponse?

    public init(
        ok: Bool,
        stopped: Bool,
        wasRunning: Bool,
        firewall: Bool,
        error: String? = nil,
        status: VPNStatusResponse? = nil
    ) {
        self.ok = ok
        self.stopped = stopped
        self.wasRunning = wasRunning
        self.firewall = firewall
        self.error = error
        self.status = status
    }

    private enum CodingKeys: String, CodingKey {
        case ok, stopped, firewall, error, status
        case wasRunning = "was_running"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        stopped = try container.decodeIfPresent(Bool.self, forKey: .stopped) ?? false
        wasRunning = try container.decodeIfPresent(Bool.self, forKey: .wasRunning) ?? false
        firewall = try container.decodeIfPresent(Bool.self, forKey: .firewall) ?? false
        error = try container.decodeIfPresent(String.self, forKey: .error)
        // Optional extra: a status the app cannot read must not turn a
        // successful stop into a decoding failure.
        status = (try? container.decodeIfPresent(VPNStatusResponse.self, forKey: .status)) ?? nil
    }
}

// MARK: - SpeedTest (`vpn speedtest --json`)

public struct SpeedTestResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let downloadMbps: Double
    public let latencyMs: Double
    public let ip: String
    public let countryCode: String
    public let error: String?

    public init(
        ok: Bool,
        downloadMbps: Double,
        latencyMs: Double,
        ip: String,
        countryCode: String,
        error: String? = nil
    ) {
        self.ok = ok
        self.downloadMbps = downloadMbps
        self.latencyMs = latencyMs
        self.ip = ip
        self.countryCode = countryCode
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, ip, error
        case downloadMbps = "download_mbps"
        case latencyMs = "latency_ms"
        case countryCode = "country_code"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        downloadMbps = container.lenientDouble(forKey: .downloadMbps) ?? 0
        latencyMs = container.lenientDouble(forKey: .latencyMs) ?? 0
        ip = try container.decodeIfPresent(String.self, forKey: .ip) ?? ""
        countryCode = try container.decodeIfPresent(String.self, forKey: .countryCode) ?? ""
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

// MARK: - Helper (`vpn helper status|install|uninstall --json`)

public struct HelperStatusResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let installed: Bool
    public let upToDate: Bool
    public let version: String
    public let helperPath: String
    public let sudoersPath: String
    public let error: String?

    public init(
        ok: Bool,
        installed: Bool,
        upToDate: Bool,
        version: String = "",
        helperPath: String = "",
        sudoersPath: String = "",
        error: String? = nil
    ) {
        self.ok = ok
        self.installed = installed
        self.upToDate = upToDate
        self.version = version
        self.helperPath = helperPath
        self.sudoersPath = sudoersPath
        self.error = error
    }

    private enum CodingKeys: String, CodingKey {
        case ok, installed, version, error
        case upToDate = "up_to_date"
        case helperPath = "helper_path"
        case sudoersPath = "sudoers_path"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decode(Bool.self, forKey: .ok)
        installed = try container.decodeIfPresent(Bool.self, forKey: .installed) ?? false
        upToDate = try container.decodeIfPresent(Bool.self, forKey: .upToDate) ?? false
        version = try container.decodeIfPresent(String.self, forKey: .version) ?? ""
        helperPath = try container.decodeIfPresent(String.self, forKey: .helperPath) ?? ""
        sudoersPath = try container.decodeIfPresent(String.self, forKey: .sudoersPath) ?? ""
        error = try container.decodeIfPresent(String.self, forKey: .error)
    }
}

// MARK: - UI & Decode Check Types

/// What the hero's 📍 line is showing.
public enum LocationLineKind: String, Sendable, Equatable {
    /// The verified exit's city / area.
    case exit
    /// The relay being dialed or in use (exit not located yet).
    case relay
    /// Known cities of the selected country, before connecting.
    case cities
}

public enum ConnectionPhase: String, Sendable, Equatable {
    case disconnected
    case connecting
    case connected
    case disconnecting
    case rotating

    public var isTransitioning: Bool {
        switch self {
        case .connecting, .disconnecting, .rotating:
            return true
        case .disconnected, .connected:
            return false
        }
    }

    public var symbolName: String {
        switch self {
        case .connected:
            return "lock.shield.fill"
        case .connecting, .disconnecting, .rotating:
            return "shield.lefthalf.filled"
        case .disconnected:
            return "shield.slash"
        }
    }
}

public enum DecodeCheckKind: String, CaseIterable, Sendable {
    case providers
    case countries
    case list
    case status
    case stop
    case speedtest
    case helper
}

public enum DecodeChecker {
    public static func validate(kind: DecodeCheckKind, data: Data) throws {
        let decoder = JSONDecoder()
        switch kind {
        case .providers:
            _ = try decoder.decode(ProvidersResponse.self, from: data)
        case .countries:
            _ = try decoder.decode(CountriesResponse.self, from: data)
        case .list:
            _ = try decoder.decode(ServersResponse.self, from: data)
        case .status:
            _ = try decoder.decode(VPNStatusResponse.self, from: data)
        case .stop:
            _ = try decoder.decode(VPNStopResponse.self, from: data)
        case .speedtest:
            _ = try decoder.decode(SpeedTestResponse.self, from: data)
        case .helper:
            _ = try decoder.decode(HelperStatusResponse.self, from: data)
        }
    }

    public static func validate(kindName: String, filePath: String) throws {
        guard let kind = DecodeCheckKind(rawValue: kindName) else {
            throw DecodeCheckerError.unknownKind(kindName)
        }
        let url = URL(fileURLWithPath: filePath)
        let data = try Data(contentsOf: url)
        try validate(kind: kind, data: data)
    }
}

public enum DecodeCheckerError: Error, LocalizedError, Equatable {
    case unknownKind(String)

    public var errorDescription: String? {
        switch self {
        case .unknownKind(let kind):
            let valid = DecodeCheckKind.allCases.map(\.rawValue).joined(separator: ", ")
            return "Unknown decode-check kind '\(kind)'. Expected one of: \(valid)"
        }
    }
}
