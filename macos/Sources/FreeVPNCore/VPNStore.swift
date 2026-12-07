import AppKit
import Foundation

@MainActor
public final class VPNStore: ObservableObject {
    @Published public private(set) var status: VPNStatusResponse = VPNStatusResponse()
    @Published public private(set) var providers: [ProviderInfo] = []
    @Published public private(set) var countries: [CountryInfo] = []
    @Published public private(set) var serversByCountry: [String: [ServerInfo]] = [:]
    @Published public private(set) var providerDetailsByCountry: [String: [CountryProviderInfo]] = [:]
    @Published public private(set) var loadingServersFor: Set<String> = []

    @Published public var searchText: String = ""
    @Published public var selectedProviderId: String? = nil
    @Published public var selectedCountryCode: String = "US"
    @Published public var expandedCountryCode: String? = nil
    @Published public var expandedSectionId: String? = nil

    @Published public var killSwitchEnabled: Bool {
        didSet {
            defaults.set(killSwitchEnabled, forKey: Self.killSwitchKey)
        }
    }
    @Published public var barSpeedEnabled: Bool {
        didSet {
            defaults.set(barSpeedEnabled, forKey: Self.barSpeedKey)
        }
    }

    @Published public private(set) var favoriteCodes: Set<String> = []
    @Published public private(set) var phase: ConnectionPhase = .disconnected
    @Published public private(set) var elapsedSeconds: TimeInterval = 0
    @Published public private(set) var speedTestResult: SpeedTestResponse?
    @Published public private(set) var helperStatus: HelperStatusResponse?
    @Published public private(set) var isConfiguringHelper: Bool = false
    @Published public private(set) var isRunningSpeedTest: Bool = false
    @Published public private(set) var isRefreshing: Bool = false
    @Published public private(set) var copiedIP: Bool = false
    @Published public var lastError: String?
    @Published public var showQuitChoice: Bool = false

    public let trafficMeter: TrafficMeter
    public let isPreviewMode: Bool

    private let cli: CLIExecuting
    private let favoritesStore: FavoritesStore
    private let defaults: UserDefaults
    private var tickTask: Task<Void, Never>?
    private var statusPollTask: Task<Void, Never>?
    private var copyResetTask: Task<Void, Never>?
    private var serversCacheProviderKey: [String: String] = [:]

    private static let killSwitchKey = "com.usproxy.freevpn.killSwitchEnabled"
    private static let barSpeedKey = "com.usproxy.freevpn.barSpeedEnabled"
    private static let selectedCountryKey = "com.usproxy.freevpn.selectedCountryCode"

    public init(
        cli: CLIExecuting = ProcessCLIExecutor(),
        trafficMeter: TrafficMeter? = nil,
        defaults: UserDefaults = .standard,
        isPreviewMode: Bool = false
    ) {
        self.cli = cli
        self.trafficMeter = trafficMeter ?? TrafficMeter()
        self.defaults = defaults
        self.favoritesStore = FavoritesStore(defaults: defaults)
        self.isPreviewMode = isPreviewMode

        if defaults.object(forKey: Self.killSwitchKey) != nil {
            self.killSwitchEnabled = defaults.bool(forKey: Self.killSwitchKey)
        } else {
            self.killSwitchEnabled = true
        }
        self.barSpeedEnabled = defaults.bool(forKey: Self.barSpeedKey)
        self.selectedCountryCode = defaults.string(forKey: Self.selectedCountryKey) ?? "US"
        self.favoriteCodes = favoritesStore.load()
    }

    deinit {
        tickTask?.cancel()
        statusPollTask?.cancel()
        copyResetTask?.cancel()
    }

    // MARK: - Computed Properties

    public var filteredCountries: [CountryInfo] {
        CountryFilter.filter(
            countries: countries,
            searchQuery: searchText,
            selectedProviderId: selectedProviderId,
            providers: providers
        )
    }

    public var groupedCountries: [CountrySection] {
        CountryFilter.groupByRegion(
            countries: filteredCountries,
            favoriteCodes: favoriteCodes
        )
    }

    public var activeCountryCode: String {
        if status.running && !status.country.isEmpty {
            return status.country.uppercased()
        }
        return selectedCountryCode.uppercased()
    }

    public var activeCountryDisplayName: String {
        if status.running && !status.countryName.isEmpty {
            return status.countryName
        }
        if let found = countries.first(where: { $0.code.caseInsensitiveCompare(activeCountryCode) == .orderedSame }) {
            return found.name
        }
        return activeCountryCode == "US" ? "United States" : activeCountryCode
    }

    public var activeLocationSubtitle: String {
        if status.running {
            let parts = [status.city, status.hostname].filter { !$0.isEmpty }
            if !parts.isEmpty {
                return parts.joined(separator: " · ")
            }
            if !status.server.isEmpty {
                return status.server
            }
            return "Active OpenVPN tunnel"
        }
        if let found = countries.first(where: { $0.code.caseInsensitiveCompare(activeCountryCode) == .orderedSame }) {
            let countText = found.servers == 1 ? "1 server available" : "\(found.servers) servers available"
            if let ping = found.bestPingMs {
                return "\(countText) · \(ping) ms"
            }
            return countText
        }
        return "Ready to connect"
    }

    /// True when the tunnel (or the next connect) picks the fastest provider itself.
    public var isAutoRouting: Bool {
        status.running ? status.autoProvider : selectedProviderId == nil
    }

    public var activeProviderDisplayName: String {
        if status.running {
            if !status.providerName.isEmpty {
                return status.providerName
            }
            if !status.provider.isEmpty {
                return CountryFilter.providerDisplayName(id: status.provider, providers: providers)
            }
        }
        if let pid = selectedProviderId, !pid.isEmpty {
            return CountryFilter.providerDisplayName(id: pid, providers: providers)
        }
        return "Auto (Fastest)"
    }

    /// Hero badge text: "Auto · CoopVPN" in Auto mode, the provider when pinned.
    public var activeProviderBadgeText: String {
        if status.running {
            return status.autoProvider ? "Auto · \(activeProviderDisplayName)" : activeProviderDisplayName
        }
        return activeProviderDisplayName
    }

    /// Provider the tunnel is pinned to, or nil in Auto mode.
    public var pinnedProviderId: String? {
        guard status.running, !status.autoProvider else { return nil }
        let pinned = status.requestedProvider.isEmpty ? status.provider : status.requestedProvider
        return pinned.isEmpty ? nil : pinned
    }

    /// Per-provider latency for a country, fastest first (live probe, then cached list).
    public func providerDetails(for country: CountryInfo) -> [CountryProviderInfo] {
        let code = country.code.uppercased()
        if let fresh = providerDetailsByCountry[code], !fresh.isEmpty {
            return fresh
        }
        if !country.providerDetails.isEmpty {
            return country.providerDetails
        }
        return country.providers.map {
            CountryProviderInfo(id: $0, name: CountryFilter.providerDisplayName(id: $0, providers: providers))
        }
    }

    public var menuBarLabelText: String? {
        guard status.running else {
            return phase.isTransitioning ? "…" : nil
        }
        let code = activeCountryCode
        if barSpeedEnabled {
            let down = ByteFormatting.formatCompactRate(trafficMeter.downloadBytesPerSec)
            let up = ByteFormatting.formatCompactRate(trafficMeter.uploadBytesPerSec)
            return "\(code) ↓\(down) ↑\(up)"
        }
        return code
    }

    public var isOneClickEnabled: Bool {
        helperStatus.map { $0.installed && $0.upToDate } ?? (status.helperInstalled ?? false)
    }

    public var needsHelperUpdate: Bool {
        helperStatus.map { $0.installed && !$0.upToDate } ?? false
    }

    // MARK: - Lifecycle & Polling

    public func startPolling() {
        guard !isPreviewMode else { return }

        if tickTask == nil {
            tickTask = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    guard !Task.isCancelled, let self else { break }
                    self.tickSecond()
                }
            }
        }

        if statusPollTask == nil {
            statusPollTask = Task { [weak self] in
                await self?.loadInitialData()
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(8))
                    guard !Task.isCancelled, let self else { break }
                    if !self.phase.isTransitioning {
                        await self.refreshStatus(checkEgress: false)
                    }
                }
            }
        }
    }

    public func stopPolling() {
        tickTask?.cancel()
        tickTask = nil
        statusPollTask?.cancel()
        statusPollTask = nil
    }

    public func tickSecond(now: TimeInterval = Date().timeIntervalSince1970) {
        if status.running, let connectedAt = status.connectedAt {
            elapsedSeconds = max(0, now - connectedAt)
        } else {
            elapsedSeconds = 0
        }

        trafficMeter.sample(
            running: status.running,
            tunnelIf: status.tunnelIf,
            connectedAt: status.connectedAt,
            fallbackBytesIn: status.bytesIn,
            fallbackBytesOut: status.bytesOut,
            now: now
        )
    }

    // MARK: - Data Loading

    public func loadInitialData() async {
        isRefreshing = true
        defer { isRefreshing = false }

        async let statusTask: Void = refreshStatus(checkEgress: false)
        async let providersTask: Void = fetchProviders()
        async let countriesTask: Void = fetchCountries(providerId: nil)
        async let helperTask: Void = fetchHelperStatus()
        _ = await (statusTask, providersTask, countriesTask, helperTask)

        if status.running && status.ip.isEmpty {
            await refreshStatus(checkEgress: true)
        }
    }

    public func refreshAll() async {
        isRefreshing = true
        lastError = nil
        defer { isRefreshing = false }

        async let statusTask: Void = refreshStatus(checkEgress: true)
        async let providersTask: Void = fetchProviders()
        async let countriesTask: Void = fetchCountries(providerId: nil)
        async let helperTask: Void = fetchHelperStatus()
        _ = await (statusTask, providersTask, countriesTask, helperTask)
    }

    public func fetchHelperStatus() async {
        do {
            let response = try await cli.runJSON(["vpn", "helper", "status", "--json"], as: HelperStatusResponse.self)
            helperStatus = response
        } catch {
            // Gracefully ignore if older CLI lacks `vpn helper` subcommand.
        }
    }

    public func refreshStatus(checkEgress: Bool) async {
        var args = ["vpn", "status"]
        if !checkEgress {
            args.append("--no-egress")
        }
        args.append("--json")

        do {
            let response = try await cli.runJSON(args, as: VPNStatusResponse.self)
            applyStatus(response)
        } catch {
            if !phase.isTransitioning {
                lastError = error.localizedDescription
            }
        }
    }

    public func fetchProviders() async {
        do {
            let response = try await cli.runJSON(["vpn", "providers", "--json"], as: ProvidersResponse.self)
            if response.ok {
                providers = response.providers
            } else if let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func fetchCountries(providerId: String? = nil) async {
        var args = ["vpn", "countries"]
        if let providerId, !providerId.isEmpty {
            args.append(contentsOf: ["--provider", providerId])
        }
        args.append("--json")

        do {
            let response = try await cli.runJSON(args, as: CountriesResponse.self)
            if response.ok {
                countries = response.countries
            } else if let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func toggleExpandedCountry(_ countryCode: String, sectionId: String? = nil) async {
        let code = countryCode.uppercased()
        if expandedCountryCode == code && (sectionId == nil || expandedSectionId == sectionId) {
            expandedCountryCode = nil
            expandedSectionId = nil
            return
        }
        expandedCountryCode = code
        expandedSectionId = sectionId
        await loadServersIfNeeded(for: code)
    }

    /// Load (and live-probe) one country's servers; `forceProbe` re-measures latency.
    public func loadServersIfNeeded(for countryCode: String, forceProbe: Bool = false) async {
        let code = countryCode.uppercased()
        let filterKey = selectedProviderId ?? ""
        if !forceProbe && serversByCountry[code] != nil && serversCacheProviderKey[code] == filterKey {
            return
        }
        loadingServersFor.insert(code)
        defer { loadingServersFor.remove(code) }

        var args = ["vpn", "list", "--country", code, "--probe"]
        if let pid = selectedProviderId, !pid.isEmpty {
            args.append(contentsOf: ["--provider", pid])
        }
        args.append(contentsOf: ["--limit", "25", "--json"])

        do {
            let response = try await cli.runJSON(args, as: ServersResponse.self)
            if response.ok {
                serversByCountry[code] = response.servers
                serversCacheProviderKey[code] = filterKey
                if !response.providers.isEmpty {
                    if filterKey.isEmpty {
                        providerDetailsByCountry[code] = response.providers
                        // A probe across every provider refreshes the country row too.
                        if let idx = countries.firstIndex(where: { $0.code.caseInsensitiveCompare(code) == .orderedSame }) {
                            countries[idx] = countries[idx].withProviderLatency(response.providers)
                        }
                    } else {
                        let base: [CountryProviderInfo]
                        if let existing = providerDetailsByCountry[code], !existing.isEmpty {
                            base = existing
                        } else if let country = countries.first(where: { $0.code.caseInsensitiveCompare(code) == .orderedSame }) {
                            base = providerDetails(for: country)
                        } else {
                            base = []
                        }
                        var merged = base
                        for updated in response.providers {
                            if let idx = merged.firstIndex(where: { $0.id.caseInsensitiveCompare(updated.id) == .orderedSame }) {
                                merged[idx] = updated
                            } else {
                                merged.append(updated)
                            }
                        }
                        providerDetailsByCountry[code] = merged
                    }
                }
            } else if let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - VPN Control Actions

    public func toggleConnection() async {
        guard !phase.isTransitioning else { return }
        if status.running {
            await disconnect()
        } else {
            await connect(countryCode: activeCountryCode, providerId: selectedProviderId, serverId: nil)
        }
    }

    /// Connect to a country. `providerId` pins one provider; `forceAuto` always
    /// uses Auto (lowest-latency) routing; otherwise the provider filter applies.
    public func connect(
        countryCode: String,
        providerId: String? = nil,
        serverId: String? = nil,
        forceAuto: Bool = false
    ) async {
        let normalizedCode = countryCode.uppercased()
        selectCountry(normalizedCode)
        lastError = nil

        let requested: String? = forceAuto ? nil : (providerId ?? selectedProviderId)
        let pinned: String? = (requested?.isEmpty ?? true) ? nil : requested
        let currentPinned = status.requestedProvider.isEmpty ? status.provider : status.requestedProvider
        let modeChanged: Bool = {
            if let pinned {
                return status.autoProvider || pinned.caseInsensitiveCompare(currentPinned) != .orderedSame
            }
            return !status.autoProvider
        }()
        let shouldSwitch = status.running && (
            status.country.uppercased() != normalizedCode
                || serverId != nil
                || modeChanged
        )

        if status.running && !shouldSwitch {
            return
        }

        phase = .connecting
        var args = ["vpn", "start", "--country", normalizedCode]
        if let pid = pinned {
            args.append(contentsOf: ["--provider", pid])
        }
        if let sid = serverId, !sid.isEmpty {
            args.append(contentsOf: ["--server-id", sid])
        }
        if !killSwitchEnabled {
            args.append("--no-killswitch")
        }
        if shouldSwitch {
            args.append("--switch")
        }
        args.append("--json")

        do {
            let response = try await cli.runJSON(args, as: VPNStatusResponse.self)
            applyStatus(response)
            if !response.ok, let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
            await refreshStatus(checkEgress: false)
        }
    }

    public func disconnect() async {
        guard !phase.isTransitioning else { return }
        lastError = nil
        phase = .disconnecting

        do {
            let response = try await cli.runJSON(["vpn", "stop", "--json"], as: VPNStopResponse.self)
            if !response.ok, let err = response.error {
                lastError = err
            }
            trafficMeter.reset()
            speedTestResult = nil
            await refreshStatus(checkEgress: false)
        } catch {
            lastError = error.localizedDescription
            await refreshStatus(checkEgress: false)
        }
    }

    public func restoreNetwork() async {
        await disconnect()
    }

    public func rotate() async {
        guard status.running, !phase.isTransitioning else { return }
        lastError = nil
        phase = .rotating

        var args = ["vpn", "rotate"]
        if !status.country.isEmpty {
            args.append(contentsOf: ["--country", status.country])
        }
        // Auto mode omits --provider so the CLI rotates across every provider
        // (it defaults to "all" in --json mode); a pinned tunnel stays pinned.
        if let pinned = pinnedProviderId {
            args.append(contentsOf: ["--provider", pinned])
        }
        if !killSwitchEnabled {
            args.append("--no-killswitch")
        }
        args.append("--json")

        do {
            let response = try await cli.runJSON(args, as: VPNStatusResponse.self)
            applyStatus(response)
            if !response.ok, let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
            await refreshStatus(checkEgress: false)
        }
    }

    public func runSpeedTest() async {
        guard !isRunningSpeedTest else { return }
        isRunningSpeedTest = true
        lastError = nil
        defer { isRunningSpeedTest = false }

        do {
            let response = try await cli.runJSON(["vpn", "speedtest", "--json"], as: SpeedTestResponse.self)
            if response.ok {
                speedTestResult = response
            } else if let err = response.error {
                lastError = err
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func enableOneClick() async {
        guard !isConfiguringHelper else { return }
        isConfiguringHelper = true
        lastError = nil
        defer { isConfiguringHelper = false }

        do {
            let response = try await cli.runJSON(["vpn", "helper", "install", "--json"], as: HelperStatusResponse.self)
            helperStatus = response
            if !response.ok || !(response.installed && response.upToDate) {
                lastError = response.error ?? "Failed to enable One-Click helper"
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func disableOneClick() async {
        guard !isConfiguringHelper else { return }
        isConfiguringHelper = true
        lastError = nil
        defer { isConfiguringHelper = false }

        do {
            let response = try await cli.runJSON(["vpn", "helper", "uninstall", "--json"], as: HelperStatusResponse.self)
            helperStatus = response
            if !response.ok {
                lastError = response.error ?? "Failed to disable One-Click helper"
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - Preferences & UI Helpers

    public func selectCountry(_ code: String) {
        let upper = code.uppercased()
        selectedCountryCode = upper
        defaults.set(upper, forKey: Self.selectedCountryKey)
    }

    public func selectProvider(_ providerId: String?) {
        selectedProviderId = providerId
        if let expandedCode = expandedCountryCode {
            Task { await loadServersIfNeeded(for: expandedCode) }
        }
    }

    public func toggleFavorite(_ code: String) {
        let upper = code.uppercased()
        if favoriteCodes.contains(upper) {
            favoriteCodes.remove(upper)
        } else {
            favoriteCodes.insert(upper)
        }
        favoritesStore.save(favoriteCodes)
    }

    public func isFavorite(_ code: String) -> Bool {
        favoriteCodes.contains(code.uppercased())
    }

    public func copyIPToClipboard() {
        let ip = status.displayIP
        guard !ip.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
        copiedIP = true
        copyResetTask?.cancel()
        copyResetTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            self?.copiedIP = false
        }
    }

    public func requestQuit() {
        if status.running {
            showQuitChoice = true
        } else {
            NSApp.terminate(nil)
        }
    }

    public func disconnectAndQuit() async {
        showQuitChoice = false
        await disconnect()
        NSApp.terminate(nil)
    }

    public func keepTunnelAndQuit() {
        showQuitChoice = false
        NSApp.terminate(nil)
    }

    private func applyStatus(_ response: VPNStatusResponse) {
        let merged: VPNStatusResponse
        if response.running && response.ip.isEmpty
            && status.running && status.pid == response.pid && !status.ip.isEmpty {
            merged = response.preservingDetails(from: status)
        } else {
            merged = response
        }

        status = merged
        if let installed = merged.helperInstalled, installed != isOneClickEnabled, !isConfiguringHelper {
            Task { await self.fetchHelperStatus() }
        }
        if merged.running {
            phase = .connected
            if !merged.country.isEmpty {
                selectCountry(merged.country)
            }
            if let connectedAt = merged.connectedAt {
                elapsedSeconds = max(0, Date().timeIntervalSince1970 - connectedAt)
            }
        } else {
            phase = .disconnected
            elapsedSeconds = 0
            trafficMeter.reset()
        }
    }
}

// MARK: - Deterministic Preview Fixtures

private struct PreviewNoopCLI: CLIExecuting {
    func execute(arguments: [String]) async throws -> CLIOutput {
        CLIOutput(exitCode: 0, stdout: Data(), stderr: Data())
    }
}

public extension VPNStore {
    static func previewConnected(expandedCountry: String? = nil) -> VPNStore {
        let suite = UserDefaults(suiteName: "com.usproxy.freevpn.preview") ?? .standard
        let store = VPNStore(cli: PreviewNoopCLI(), defaults: suite, isPreviewMode: true)
        let now = Date().timeIntervalSince1970
        store.providers = Self.sampleProviders
        store.countries = Self.sampleCountries
        store.favoriteCodes = ["US", "JP", "CH"]
        store.killSwitchEnabled = true
        store.barSpeedEnabled = true
        store.elapsedSeconds = 5024 // 01:23:44
        store.status = VPNStatusResponse(
            ok: true,
            running: true,
            pid: 48219,
            country: "US",
            countryName: "United States",
            provider: "vpngate",
            providerName: "VPNGate",
            server: "198.51.100.42:1194",
            remote: "198.51.100.42",
            hostname: "vpn-us-east-04.opengw.net",
            ip: "198.51.100.42",
            city: "Ashburn, VA",
            egress: "US",
            firewall: true,
            dns: "1.1.1.1",
            tunnelIf: "utun4",
            connectedAt: now - 5024,
            pingMs: 28,
            speedMbps: 94.2,
            bytesIn: 254_120_000,
            bytesOut: 41_890_000,
            requestedProvider: "",
            autoProvider: true
        )
        store.phase = .connected
        store.helperStatus = HelperStatusResponse(
            ok: true,
            installed: true,
            upToDate: true,
            version: "2.3.0",
            helperPath: "/usr/local/libexec/us-proxy-helper",
            sudoersPath: "/etc/sudoers.d/us-proxy"
        )
        store.speedTestResult = SpeedTestResponse(
            ok: true,
            downloadMbps: 94.2,
            latencyMs: 28.4,
            ip: "198.51.100.42",
            countryCode: "US"
        )
        let curve: [(Double, Double)] = (0..<60).map { idx in
            let wave1 = sin(Double(idx) * 0.25) * 950_000 + 2_250_000
            let wave2 = cos(Double(idx) * 0.18) * 240_000 + 520_000
            return (max(180_000, wave1), max(60_000, wave2))
        }
        let samples = curve.enumerated().map { idx, pair in
            TrafficSample(id: idx + 1, downloadBytesPerSec: pair.0, uploadBytesPerSec: pair.1)
        }
        store.trafficMeter.seedPreviewSamples(samples, totalIn: 254_120_000, totalOut: 41_890_000)

        if let expandedCountry {
            let code = expandedCountry.uppercased()
            store.expandedCountryCode = code
            store.serversByCountry[code] = Self.sampleServers(for: code)
            store.providerDetailsByCountry[code] = Self.sampleCountries
                .first(where: { $0.code == code })?.providerDetails ?? []
        }
        return store
    }

    static func previewDisconnected() -> VPNStore {
        let suite = UserDefaults(suiteName: "com.usproxy.freevpn.preview.disconnected") ?? .standard
        let store = VPNStore(cli: PreviewNoopCLI(), defaults: suite, isPreviewMode: true)
        store.providers = Self.sampleProviders
        store.countries = Self.sampleCountries
        store.favoriteCodes = ["US", "SG"]
        store.selectedCountryCode = "US"
        store.killSwitchEnabled = true
        store.barSpeedEnabled = false
        store.status = VPNStatusResponse(
            ok: true,
            running: false,
            country: "US",
            countryName: "United States",
            firewall: false,
            dns: "",
            autoProvider: true
        )
        store.phase = .disconnected
        store.helperStatus = HelperStatusResponse(
            ok: true,
            installed: false,
            upToDate: false,
            version: "2.3.0",
            helperPath: "",
            sudoersPath: ""
        )
        return store
    }

    static func previewRegions() -> VPNStore {
        let store = previewConnected(expandedCountry: "US")
        store.favoriteCodes = ["US"]
        store.selectedCountryCode = "US"
        store.expandedSectionId = RegionGroup.favorites.rawValue
        return store
    }

    private static var sampleProviders: [ProviderInfo] {
        [
            ProviderInfo(id: "vpngate", name: "VPNGate", description: "Academic relay network", serverCount: 86, countryCount: 24),
            ProviderInfo(id: "vpngate-mirror", name: "VPNGate Mirror", description: "Mirrored relay feed", serverCount: 42, countryCount: 16),
            ProviderInfo(id: "riseup", name: "RiseupVPN", description: "Non-profit encrypted gateways", serverCount: 12, countryCount: 5),
            ProviderInfo(id: "coopvpn", name: "CoopVPN", description: "Community OpenVPN nodes", serverCount: 18, countryCount: 9),
        ]
    }

    private static func sampleDetails(_ rows: [(String, String, Int, Int?)]) -> [CountryProviderInfo] {
        rows.map { id, name, count, ping in
            CountryProviderInfo(id: id, name: name, servers: count, bestPingMs: ping, measuredPingMs: ping, reachable: ping != nil)
        }
    }

    private static var sampleCountries: [CountryInfo] {
        [
            CountryInfo(code: "US", name: "United States", region: "Americas", servers: 42, providers: ["vpngate", "riseup", "coopvpn"], bestPingMs: 28, bestSpeedMbps: 118.4,
                        providerDetails: sampleDetails([("vpngate", "VPNGate", 31, 28), ("riseup", "RiseupVPN", 6, 34), ("coopvpn", "CoopVPN", 5, 49)]),
                        bestProvider: "vpngate", latencyMeasured: true),
            CountryInfo(code: "CA", name: "Canada", region: "Americas", servers: 14, providers: ["riseup", "vpngate"], bestPingMs: 36, bestSpeedMbps: 92.0,
                        providerDetails: sampleDetails([("riseup", "RiseupVPN", 4, 36), ("vpngate", "VPNGate", 10, 51)]),
                        bestProvider: "riseup", latencyMeasured: true),
            CountryInfo(code: "JP", name: "Japan", region: "Asia-Pacific", servers: 38, providers: ["vpngate", "vpngate-mirror"], bestPingMs: 112, bestSpeedMbps: 145.2,
                        providerDetails: sampleDetails([("vpngate", "VPNGate", 30, 112), ("vpngate-mirror", "VPNGate Mirror", 8, 126)]),
                        bestProvider: "vpngate", latencyMeasured: true),
            CountryInfo(code: "SG", name: "Singapore", region: "Asia-Pacific", servers: 11, providers: ["coopvpn", "vpngate"], bestPingMs: 88, bestSpeedMbps: 86.5,
                        providerDetails: sampleDetails([("coopvpn", "CoopVPN", 3, 88), ("vpngate", "VPNGate", 8, 97)]),
                        bestProvider: "coopvpn", latencyMeasured: true),
            CountryInfo(code: "CH", name: "Switzerland", region: "Europe", servers: 9, providers: ["coopvpn", "vpngate"], bestPingMs: 74, bestSpeedMbps: 102.0,
                        providerDetails: sampleDetails([("coopvpn", "CoopVPN", 4, 74), ("vpngate", "VPNGate", 5, 81)]),
                        bestProvider: "coopvpn", latencyMeasured: true),
            CountryInfo(code: "NL", name: "Netherlands", region: "Europe", servers: 16, providers: ["riseup", "coopvpn", "vpngate"], bestPingMs: 68, bestSpeedMbps: 110.5,
                        providerDetails: sampleDetails([("riseup", "RiseupVPN", 5, 68), ("coopvpn", "CoopVPN", 3, 72), ("vpngate", "VPNGate", 8, 90)]),
                        bestProvider: "riseup", latencyMeasured: true),
            CountryInfo(code: "DE", name: "Germany", region: "Europe", servers: 19, providers: ["vpngate", "vpngate-mirror"], bestPingMs: 71, bestSpeedMbps: 95.8),
            CountryInfo(code: "AE", name: "United Arab Emirates", region: "Middle East & Africa", servers: 4, providers: ["vpngate"], bestPingMs: 142, bestSpeedMbps: 54.0),
        ]
    }

    private static func sampleServers(for code: String) -> [ServerInfo] {
        [
            ServerInfo(
                id: "vpngate-us-1",
                provider: "vpngate",
                providerName: "VPNGate",
                hostname: "vpn-us-east-04.opengw.net",
                ip: "198.51.100.42",
                port: 1194,
                proto: "udp",
                countryCode: code,
                countryName: "United States",
                city: "Ashburn, VA",
                score: 980_000,
                pingMs: 28,
                speedMbps: 118.4,
                sessions: 14,
                uptime: 86400,
                measuredPingMs: 28,
                reachable: true
            ),
            ServerInfo(
                id: "riseup-us-ny",
                provider: "riseup",
                providerName: "RiseupVPN",
                hostname: "nyc-gw01.riseup.net",
                ip: "203.0.113.19",
                port: 443,
                proto: "tcp",
                countryCode: code,
                countryName: "United States",
                city: "New York, NY",
                score: 840_000,
                pingMs: 34,
                speedMbps: 96.0,
                sessions: 21,
                uptime: 245_000,
                measuredPingMs: 34,
                reachable: true
            ),
            ServerInfo(
                id: "coopvpn-us-sf",
                provider: "coopvpn",
                providerName: "CoopVPN",
                hostname: "sfo-edge02.coopvpn.org",
                ip: "192.0.2.88",
                port: 1194,
                proto: "udp",
                countryCode: code,
                countryName: "United States",
                city: "San Francisco, CA",
                score: 790_000,
                pingMs: 49,
                speedMbps: 84.5,
                sessions: 9,
                uptime: 172_800,
                measuredPingMs: 49,
                reachable: true
            ),
        ]
    }
}
