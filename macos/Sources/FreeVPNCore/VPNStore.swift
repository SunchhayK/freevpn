import AppKit
import Combine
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
    /// True once the first load has finished, so an empty location list can
    /// be told apart from one still loading.
    @Published public private(set) var hasLoadedOnce: Bool = false
    @Published public private(set) var copiedIP: Bool = false
    @Published public var lastError: String?
    /// The technical text behind `lastError` when a command failed, for the
    /// error banner's tooltip. Nil once the message changes.
    public var lastErrorDetail: String? {
        guard let lastFailure, lastFailure.message == lastError else { return nil }
        return lastFailure.detail
    }
    private var lastFailure: (message: String, detail: String)?
    /// The last One-Click Connect install or removal failure, for the rows that offer it.
    @Published public private(set) var helperError: String?
    @Published public var showQuitChoice: Bool = false
    @Published public private(set) var reconnectState: ReconnectState = .idle
    @Published public private(set) var networkOnline: Bool = true
    /// Hides the "skip the password prompt" notice until the next launch.
    @Published public var oneClickPromptDismissed: Bool = false {
        didSet { defaults.set(oneClickPromptDismissed, forKey: Self.oneClickPromptDismissedKey) }
    }
    /// Set by Cancel while connecting. The start command is never killed
    /// mid-flight (that could leave the tunnel half-up); a `vpn stop` sent at
    /// once asks it to give up at its next check, and whatever it leaves is
    /// undone the moment it returns.
    @Published public private(set) var cancelRequested: Bool = false {
        didSet {
            if !cancelRequested {
                cancelRequestedAt = nil
            } else if cancelRequestedAt == nil {
                cancelRequestedAt = clock()
            }
        }
    }
    /// When the pending cancel was asked for, so a cancel that drags on can
    /// offer Force Stop instead of reading "Cancelling…" forever.
    @Published public private(set) var cancelRequestedAt: Date? = nil
    /// Force Stop's `vpn stop` is out. The card reads "Stopping…" and the
    /// button stays disabled until it answers.
    @Published public private(set) var forceStopInFlight: Bool = false
    /// When the current connect / switch / rotate began. Nil when settled.
    @Published public private(set) var transitionStartedAt: Date? = nil
    /// City / area of the server the user picked, while its connect is running.
    @Published public private(set) var connectingTargetLocation: String = ""
    /// Country whose tunnel dropped while auto-reconnect was on but the
    /// One-Click helper was not: reconnecting would mean a password dialog
    /// with nobody there to answer it, so the app says so instead.
    @Published public private(set) var droppedWithoutHelper: String? = nil
    /// The `us-proxy` launcher could not be found on the last call. Connect
    /// is pointless until that is fixed, so the card disables it.
    @Published public private(set) var cliUnavailable: Bool = false

    public let trafficMeter: TrafficMeter
    public let isPreviewMode: Bool
    public let settings: AppSettings
    public let history: ConnectionHistoryStore
    public let reconnectPolicy: ReconnectPolicy
    /// Set by the app to open the Settings window on a given tab.
    public var openSettingsHandler: ((SettingsTab) -> Void)?

    public typealias Sleeper = @Sendable (TimeInterval) async throws -> Void

    private let cli: CLIExecuting
    private let favoritesStore: FavoritesStore
    private let defaults: UserDefaults
    private let notifier: ConnectionNotifying
    private let sleeper: Sleeper
    private let clock: () -> Date
    private var tickTask: Task<Void, Never>?
    private var statusPollTask: Task<Void, Never>?
    private var copyResetTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    /// The `vpn stop` Cancel sent while the start was still running.
    private var cancelStopTask: Task<VPNStopResponse?, Never>?
    /// Force Stop's run while its stop is out. A second press, or Quit,
    /// waits on this one instead of sending another stop: a duplicate left
    /// waiting on the backend lock could stop a tunnel started after it.
    private var forceStopTask: Task<Void, Never>?
    /// A `vpn start` is still out, possibly after Force Stop gave up waiting
    /// on it. A second start beside it would erase its pending cancel.
    private var connectInFlight = false
    /// The store's own limit on a tunnel command, past the executor's budget
    /// and kill grace, so a call that never comes back still settles the card.
    var commandDeadline: @Sendable ([String]) -> TimeInterval = { CLITimeouts.seconds(for: $0) + 30 }
    /// How long "Cancelling…" waits before Force Stop is offered.
    public static let cancelEscapeAfter: TimeInterval = 10
    private var serversCacheProviderKey: [String: String] = [:]
    /// The newest server probe per country. Changing the provider filter
    /// starts another; only the newest one's answer is applied.
    private var serverLoadTokens: [String: UUID] = [:]
    private var settingsObserver: AnyCancellable?
    private var networkMonitor: NetworkMonitor?
    private var transitionIntent: TransitionIntent = .poll
    private var hasReceivedStatus = false
    private var didPerformLaunchActions = false
    private var isAutoReconnecting = false
    private var reconnectTarget: ReconnectTarget?
    /// Bumped when a transition starts. A status answer requested before the
    /// bump describes a tunnel that is being replaced, and is dropped.
    private var transitionEpoch = 0
    private var lastHealthCheckAt: Date?
    /// The background status read in flight. Each new one waits for it, so
    /// a slow read (a health check looking up the exit) can never land after
    /// a newer one and undo what it saw.
    private var statusReadChain: Task<Void, Never>?
    /// The last auto-reconnect that brought the tunnel back. A drop soon
    /// after it continues that attempt count instead of starting a fresh one.
    private var lastReconnectSuccess: (attempt: Int, at: Date)?
    /// Auto-connect at launch found no network; it runs when the network comes up.
    private var launchConnectPending = false
    public private(set) var activeSession: ActiveSession?

    private struct ReconnectTarget: Equatable {
        let id = UUID()
        let snapshot: TunnelSnapshot
        let providerId: String?
    }

    private static let killSwitchKey = "com.usproxy.freevpn.killSwitchEnabled"
    private static let barSpeedKey = "com.usproxy.freevpn.barSpeedEnabled"
    private static let selectedCountryKey = "com.usproxy.freevpn.selectedCountryCode"
    private static let oneClickPromptDismissedKey = "com.usproxy.freevpn.oneClickPromptDismissed"

    public init(
        cli: CLIExecuting = ProcessCLIExecutor(),
        trafficMeter: TrafficMeter? = nil,
        defaults: UserDefaults = .standard,
        isPreviewMode: Bool = false,
        settings: AppSettings? = nil,
        history: ConnectionHistoryStore? = nil,
        notifier: ConnectionNotifying? = nil,
        reconnectPolicy: ReconnectPolicy = .standard,
        sleeper: Sleeper? = nil,
        clock: @escaping () -> Date = Date.init
    ) {
        self.cli = cli
        self.trafficMeter = trafficMeter ?? TrafficMeter()
        self.defaults = defaults
        self.favoritesStore = FavoritesStore(defaults: defaults)
        self.isPreviewMode = isPreviewMode
        self.settings = settings ?? AppSettings(defaults: defaults)
        self.history = history ?? ConnectionHistoryStore(
            fileURL: isPreviewMode ? nil : ConnectionHistoryStore.defaultFileURL
        )
        self.notifier = notifier ?? (isPreviewMode ? NoopConnectionNotifier() : UserNotificationNotifier())
        self.reconnectPolicy = reconnectPolicy
        self.sleeper = sleeper ?? { seconds in try await Task.sleep(for: .seconds(seconds)) }
        self.clock = clock

        if defaults.object(forKey: Self.killSwitchKey) != nil {
            self.killSwitchEnabled = defaults.bool(forKey: Self.killSwitchKey)
        } else {
            self.killSwitchEnabled = true
        }
        self.barSpeedEnabled = defaults.bool(forKey: Self.barSpeedKey)
        self.selectedCountryCode = defaults.string(forKey: Self.selectedCountryKey) ?? "US"
        self.oneClickPromptDismissed = defaults.bool(forKey: Self.oneClickPromptDismissedKey)
        self.favoriteCodes = favoritesStore.load()
        // The menu bar label reads settings, so republish their changes.
        self.settingsObserver = self.settings.objectWillChange.sink { [weak self] _ in
            self?.objectWillChange.send()
        }
    }

    deinit {
        tickTask?.cancel()
        statusPollTask?.cancel()
        copyResetTask?.cancel()
        reconnectTask?.cancel()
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

    /// Display name for a country code, falling back to the code itself.
    public func countryName(for code: String) -> String {
        if status.running && status.country.caseInsensitiveCompare(code) == .orderedSame && !status.countryName.isEmpty {
            return status.countryName
        }
        return countries.first(where: { $0.code.caseInsensitiveCompare(code) == .orderedSame })?.name
            ?? Self.fallbackCountryName(code)
    }

    /// English name for a code the location list has not supplied (it has
    /// not loaded, or the CLI is unreachable), so the popover and VoiceOver
    /// say "Japan" rather than "JP". English matches the CLI's own names.
    static func fallbackCountryName(_ code: String) -> String {
        let upper = code.uppercased()
        guard upper.count == 2 else { return upper }
        return Locale(identifier: "en_US").localizedString(forRegionCode: upper) ?? upper
    }

    public func dismissSpeedTestResult() {
        speedTestResult = nil
    }

    public var activeCountryDisplayName: String {
        if status.running && !status.countryName.isEmpty {
            return status.countryName
        }
        if let found = countries.first(where: { $0.code.caseInsensitiveCompare(activeCountryCode) == .orderedSame }) {
            return found.name
        }
        return Self.fallbackCountryName(activeCountryCode)
    }

    /// The 📍 line under the country name: the verified exit once connected,
    /// the relay while connecting, and the country's known cities before.
    public var activeLocationLine: (text: String, kind: LocationLineKind)? {
        if phase == .disconnecting {
            return nil
        }
        if status.running {
            if !status.location.isEmpty {
                return (status.location, status.locationSource == "egress" ? .exit : .relay)
            }
            return nil
        }
        if phase.isTransitioning {
            if !connectingTargetLocation.isEmpty {
                return (connectingTargetLocation, .relay)
            }
            return nil
        }
        if let found = countries.first(where: { $0.code.caseInsensitiveCompare(activeCountryCode) == .orderedSame }) {
            let cities = found.citiesSummary(limit: 3)
            return cities.isEmpty ? nil : (cities, .cities)
        }
        return nil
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
        return "Any provider"
    }

    /// Hero detail suffix: the provider in use (the hero adds a pin glyph when pinned).
    public var activeProviderBadgeText: String {
        activeProviderDisplayName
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
            if phase.isTransitioning || reconnectState.isActive {
                return "…"
            }
            return networkOnline ? nil : "Offline"
        }
        let base = settings.menuBarDisplayMode.label(countryCode: activeCountryCode, pingMs: status.pingMs)
        if barSpeedEnabled {
            let down = ByteFormatting.formatCompactRate(trafficMeter.downloadBytesPerSec)
            let up = ByteFormatting.formatCompactRate(trafficMeter.uploadBytesPerSec)
            let speed = "↓\(down) ↑\(up)"
            return base.map { "\($0) \(speed)" } ?? speed
        }
        return base
    }

    /// What VoiceOver reads for the menu bar item, in every phase.
    public var menuBarAccessibilityLabel: String {
        "FreeVPN, \(menuBarStateTitle)"
    }

    private var menuBarStateTitle: String {
        switch phase {
        case .connected:
            if status.relayReconnecting {
                return "Reconnecting to \(countryName(for: activeCountryCode))"
            }
            return "Connected to \(countryName(for: activeCountryCode))"
        case .connecting:
            // The pick, not the tunnel being replaced: during a switch
            // `activeCountryCode` still names the old country.
            let target = countryName(for: selectedCountryCode)
            if case .connecting = reconnectState {
                return "Reconnecting to \(target)"
            }
            return status.running ? "Switching to \(target)" : "Connecting to \(target)"
        case .disconnecting:
            return "Disconnecting"
        case .rotating:
            return "Changing server"
        case .disconnected:
            if status.killSwitchBlocked {
                return "Internet blocked by the kill switch"
            }
            switch reconnectState {
            case .waiting(let country, _, _, _), .connecting(let country, _, _):
                return "Reconnecting to \(countryName(for: country))"
            case .waitingForNetwork(let country):
                return "Offline, will reconnect to \(countryName(for: country)) when the network is back"
            case .failed(let country, _):
                return "Could not reconnect to \(countryName(for: country))"
            case .idle:
                return networkOnline ? "Disconnected" : "Offline"
            }
        }
    }

    /// Menu bar glyph. The kill switch blocking with no tunnel is an alert,
    /// not a plain "off": nothing loads until the user acts.
    public var menuBarSymbolName: String {
        status.killSwitchBlocked ? "exclamationmark.shield.fill" : phase.symbolName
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

        if networkMonitor == nil {
            let monitor = NetworkMonitor()
            monitor.start(
                onChange: { [weak self] online in
                    self?.handleNetworkChange(online: online)
                },
                onPathChange: { [weak self] in
                    self?.handleNetworkPathChange()
                }
            )
            networkMonitor = monitor
        }

        if statusPollTask == nil {
            statusPollTask = Task { [weak self] in
                await self?.loadInitialData()
                await self?.performLaunchActions()
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(8))
                    guard !Task.isCancelled, let self else { break }
                    if !self.phase.isTransitioning {
                        await self.pollStatus()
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
        networkMonitor?.stop()
        networkMonitor = nil
    }

    /// The 8 s background poll.
    public func pollStatus() async {
        await readStatusInOrder(checkEgress: false, surfaceErrors: false)
    }

    /// `refreshStatus` for the readers that run on their own schedule (the
    /// poll, wake and network checks, the refresh button). They used to
    /// overlap: a health check formed "running" before the tunnel died, the
    /// poll saw the drop, then the health check's answer landed last and
    /// brought the dead tunnel back with a second Connected notification.
    /// Now each read starts after the previous one has been applied.
    /// A read still queued when a connect, switch or stop begins is dropped:
    /// it would describe the tunnel being replaced.
    func readStatusInOrder(checkEgress: Bool, surfaceErrors: Bool) async {
        let previous = statusReadChain
        let epoch = transitionEpoch
        let read = Task { [weak self] in
            await previous?.value
            guard let self, self.transitionEpoch == epoch, !self.phase.isTransitioning else { return }
            await self.refreshStatus(checkEgress: checkEgress, surfaceErrors: surfaceErrors)
        }
        statusReadChain = read
        await read.value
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
        if status.running, var session = activeSession {
            session.bytesIn = max(session.bytesIn, trafficMeter.sessionBytesIn)
            session.bytesOut = max(session.bytesOut, trafficMeter.sessionBytesOut)
            activeSession = session
        }
    }

    // MARK: - Data Loading

    public func loadInitialData() async {
        isRefreshing = true
        defer {
            isRefreshing = false
            hasLoadedOnce = true
        }

        async let statusTask: Void = readStatusInOrder(checkEgress: false, surfaceErrors: true)
        async let providersTask: Void = fetchProviders()
        async let countriesTask: Void = fetchCountries(providerId: nil)
        async let helperTask: Void = fetchHelperStatus()
        _ = await (statusTask, providersTask, countriesTask, helperTask)

        if status.running && status.ip.isEmpty {
            await readStatusInOrder(checkEgress: true, surfaceErrors: true)
        }
    }

    public func refreshAll() async {
        isRefreshing = true
        lastError = nil
        defer { isRefreshing = false }

        async let statusTask: Void = readStatusInOrder(checkEgress: true, surfaceErrors: true)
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

    /// `surfaceErrors` is false for the background poll: one failed status
    /// call must not paint a red alert over a tunnel that is fine, nor bring
    /// back an error the user already dismissed.
    public func refreshStatus(checkEgress: Bool, surfaceErrors: Bool = true) async {
        var args = ["vpn", "status"]
        if !checkEgress {
            args.append("--no-egress")
        }
        args.append("--json")

        let epoch = transitionEpoch
        do {
            let response = try await runCommand(args, as: VPNStatusResponse.self)
            // A connect, switch or stop began while this ran: the answer is
            // about the tunnel being replaced, and applying it would flip the
            // phase back and bring the power button out mid-transition.
            guard transitionEpoch == epoch else { return }
            // {"ok": false, "running": false, "error": …} means the CLI could
            // not read the state, not that the tunnel is down. Applying it
            // would record a drop and start an auto-reconnect over a live tunnel.
            guard response.ok else {
                throw CLIError.backendError(response.error ?? "")
            }
            applyStatus(response)
        } catch {
            guard transitionEpoch == epoch, surfaceErrors, !phase.isTransitioning else { return }
            fail(error)
        }
    }

    private func fail(_ error: Error) {
        let message = UserFacingError.describe(error)
        lastError = message
        lastFailure = (message, UserFacingError.technicalDetail(error))
        if case CLIError.executableNotFound = error {
            cliUnavailable = true
        }
    }

    public func fetchProviders() async {
        do {
            let response = try await cli.runJSON(["vpn", "providers", "--json"], as: ProvidersResponse.self)
            if response.ok {
                providers = response.providers
            } else if let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
        } catch {
            fail(error)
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
                lastError = UserFacingError.describe(message: err)
            }
        } catch {
            fail(error)
        }
    }

    /// `sectionId` only records where the row was; a country is listed once, so
    /// expansion follows the code and survives a move into Favorites.
    public func toggleExpandedCountry(_ countryCode: String, sectionId: String? = nil) async {
        let code = countryCode.uppercased()
        if expandedCountryCode == code {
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
            // Back to a filter whose list is cached: a probe still out for
            // the abandoned filter no longer applies.
            serverLoadTokens[code] = nil
            loadingServersFor.remove(code)
            return
        }
        let token = UUID()
        serverLoadTokens[code] = token
        loadingServersFor.insert(code)
        defer {
            // An older probe finishing first must not stop the spinner of the
            // newer one still running.
            if serverLoadTokens[code] == token {
                serverLoadTokens[code] = nil
                loadingServersFor.remove(code)
            }
        }

        var args = ["vpn", "list", "--country", code, "--probe"]
        if let pid = selectedProviderId, !pid.isEmpty {
            args.append(contentsOf: ["--provider", pid])
        }
        args.append(contentsOf: ["--limit", "25", "--json"])

        do {
            let response = try await cli.runJSON(args, as: ServersResponse.self)
            // A newer probe (another provider filter) owns this country now.
            guard serverLoadTokens[code] == token else { return }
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
                lastError = UserFacingError.describe(message: err)
            }
        } catch {
            guard serverLoadTokens[code] == token else { return }
            fail(error)
        }
    }

    // MARK: - VPN Control Actions

    public func toggleConnection() async {
        guard !phase.isTransitioning else { return }
        if status.running {
            await disconnect()
        } else if reconnectState.isActive {
            // Pressing power while auto-reconnect waits means "stop trying".
            cancelAutoReconnect()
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
        // One connect at a time. A second start would queue behind the first
        // inside the CLI, erase a pending Cancel, and come back refused with
        // "a tunnel is already running" while the first tunnel stays up.
        guard !phase.isTransitioning else { return }
        cancelAutoReconnect()
        await performConnect(countryCode: countryCode, providerId: providerId, serverId: serverId, forceAuto: forceAuto)
    }

    /// Undo an in-flight connect once the start command returns, and stop any
    /// auto-reconnect loop so the next attempt does not run.
    public func cancelConnect() {
        guard phase == .connecting else { return }
        cancelRequested = true
        cancelAutoReconnect()
        // The stop leaves a request the running start checks between relay
        // probes, pid and egress waits, so the user is not left waiting out
        // the whole connect. It cannot overtake the start: it waits for the
        // start's lock before it stops anything.
        guard cancelStopTask == nil else { return }
        let args = ["vpn", "stop", "--json"]
        let deadline = commandDeadline(args)
        cancelStopTask = Task { [cli] in
            try? await CLIDeadline.run(seconds: deadline, command: "vpn stop") {
                try await cli.runJSON(args, as: VPNStopResponse.self)
            }
        }
    }

    /// "Cancelling…" has waited long enough: the card offers Force Stop.
    public func cancelIsStuck(at date: Date) -> Bool {
        guard phase == .connecting, cancelRequested, let asked = cancelRequestedAt else { return false }
        return date.timeIntervalSince(asked) >= Self.cancelEscapeAfter
    }

    /// A tunnel command under the store's own deadline.
    private func runCommand<T: Decodable & Sendable>(_ args: [String], as type: T.Type) async throws -> T {
        let cli = self.cli
        return try await CLIDeadline.run(seconds: commandDeadline(args), command: args.prefix(2).joined(separator: " ")) {
            try await cli.runJSON(args, as: T.self)
        }
    }

    /// After a tunnel command failed: read the real state, and if even that
    /// fails, fall back to the last one known. Only a successful status used
    /// to move the phase, so a failed start plus a failed status left the card
    /// on "Connecting…" for days.
    private func resettle() async {
        await refreshStatus(checkEgress: false)
        settleIfStillTransitioning()
    }

    private func settleIfStillTransitioning() {
        guard phase.isTransitioning else { return }
        phase = status.running ? .connected : .disconnected
        transitionStartedAt = nil
        if !status.running {
            elapsedSeconds = 0
            trafficMeter.reset()
        }
    }

    private func performConnect(
        countryCode: String,
        providerId: String?,
        serverId: String?,
        forceAuto: Bool
    ) async {
        guard !phase.isTransitioning else { return }
        guard !connectInFlight else {
            // Force Stop gave up on a start that is still running in the CLI.
            lastError = "FreeVPN is still stopping the last connection attempt. Try again in a moment."
            return
        }
        let normalizedCode = countryCode.uppercased()
        selectCountry(normalizedCode)
        lastError = nil
        cancelRequested = false
        droppedWithoutHelper = nil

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
        transitionEpoch += 1
        transitionStartedAt = clock()
        transitionIntent = .connect
        connectingTargetLocation = serverId.flatMap { sid in
            serversByCountry[normalizedCode]?.first(where: { $0.id == sid })?.location
        } ?? ""
        connectInFlight = true
        defer {
            connectInFlight = false
            transitionIntent = .poll
            connectingTargetLocation = ""
        }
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
        // Always --switch. It is a no-op when nothing runs, and when the app's
        // picture is stale (a tunnel started from a terminal between polls) it
        // replaces that tunnel instead of being refused with it left up.
        args.append("--switch")
        args.append("--json")

        var response: VPNStatusResponse?
        var failure: Error?
        do {
            response = try await runCommand(args, as: VPNStatusResponse.self)
        } catch {
            failure = error
        }

        if cancelRequested {
            // The user already said no: tear the tunnel down without ever
            // announcing or recording the connection it briefly made.
            cancelRequested = false
            // The stop that follows is the user's doing (also when it ends a
            // switch's old tunnel), never a drop that should auto-reconnect.
            transitionIntent = .disconnect
            connectingTargetLocation = ""
            lastError = nil
            // The stop Cancel already sent has to finish first, or the status
            // read below could still show the tunnel it is taking down.
            _ = await cancelStopTask?.value
            cancelStopTask = nil
            // Unknown (the CLI crashed after launching OpenVPN) counts as up.
            // A start that came back up raced the early stop (it had not
            // reached its lock yet), so it is stopped once more.
            if response?.running != false {
                phase = .disconnecting
                let stopResponse = try? await runCommand(["vpn", "stop", "--json"], as: VPNStopResponse.self)
                trafficMeter.reset()
                await applyStopStatus(stopResponse)
            } else {
                await resettle()
            }
            // Force Stop may have settled the card already; either way it ends here.
            settleIfStillTransitioning()
            transitionIntent = .poll
            return
        }

        if let response {
            applyStatus(response)
            if !response.ok, let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
        } else if let failure {
            fail(failure)
            await resettle()
        }
    }

    public func disconnect() async {
        guard !phase.isTransitioning else { return }
        cancelAutoReconnect()
        lastError = nil
        phase = .disconnecting
        transitionEpoch += 1
        transitionIntent = .disconnect
        defer { transitionIntent = .poll }

        do {
            let response = try await runCommand(["vpn", "stop", "--json"], as: VPNStopResponse.self)
            if !response.ok, let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
            trafficMeter.reset()
            speedTestResult = nil
            await applyStopStatus(response)
        } catch {
            fail(error)
            await resettle()
        }
    }

    /// The status a stop embedded, or one more `vpn status` call for an
    /// older CLI that does not embed it.
    private func applyStopStatus(_ response: VPNStopResponse?) async {
        if let embedded = response?.status {
            applyStatus(embedded)
        } else {
            await resettle()
        }
    }

    public func restoreNetwork() async {
        await disconnect()
    }

    public func rotate() async {
        guard status.running, !phase.isTransitioning else { return }
        lastError = nil
        phase = .rotating
        transitionEpoch += 1
        transitionStartedAt = clock()
        transitionIntent = .rotate
        defer { transitionIntent = .poll }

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
            let response = try await runCommand(args, as: VPNStatusResponse.self)
            applyStatus(response)
            if !response.ok, let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
        } catch {
            fail(error)
            await resettle()
        }
    }

    /// Identity of the current tunnel, for results that must not outlive it.
    /// The OpenVPN process, relay and start time; not the exit IP, which the
    /// first exit lookup fills in on the same tunnel.
    private var tunnelKey: String {
        "\(status.running)|\(status.pid.map(String.init) ?? "-")|\(status.server)|\(status.connectedAt ?? 0)"
    }

    public func runSpeedTest() async {
        guard !isRunningSpeedTest, !phase.isTransitioning else { return }
        isRunningSpeedTest = true
        lastError = nil
        defer { isRunningSpeedTest = false }
        // Remember which tunnel we measured. If it changed while the test
        // ran, both the result and any error belong to a tunnel that is gone.
        let measured = tunnelKey

        let outcome: Result<SpeedTestResponse, Error>
        do {
            outcome = .success(try await cli.runJSON(["vpn", "speedtest", "--json"], as: SpeedTestResponse.self))
        } catch {
            outcome = .failure(error)
        }
        guard tunnelKey == measured, !phase.isTransitioning else { return }

        switch outcome {
        case .success(let response):
            if response.ok {
                speedTestResult = response
            } else if let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
        case .failure(let error):
            fail(error)
        }
    }

    public func enableOneClick() async {
        guard !isConfiguringHelper else { return }
        isConfiguringHelper = true
        lastError = nil
        helperError = nil
        defer { isConfiguringHelper = false }

        do {
            let response = try await cli.runJSON(["vpn", "helper", "install", "--json"], as: HelperStatusResponse.self)
            helperStatus = response
            if !response.ok || !(response.installed && response.upToDate) {
                lastError = response.error ?? "Failed to enable One-Click helper"
                helperError = lastError
            }
        } catch {
            fail(error)
            helperError = lastError
        }
    }

    public func disableOneClick() async {
        guard !isConfiguringHelper else { return }
        isConfiguringHelper = true
        lastError = nil
        helperError = nil
        defer { isConfiguringHelper = false }

        do {
            let response = try await cli.runJSON(["vpn", "helper", "uninstall", "--json"], as: HelperStatusResponse.self)
            helperStatus = response
            if !response.ok {
                lastError = response.error ?? "Failed to disable One-Click helper"
                helperError = lastError
            }
        } catch {
            fail(error)
            helperError = lastError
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
        // Mid-connect counts too: quitting now would leave the start to finish
        // a tunnel (and arm a kill switch) that nothing watches.
        if status.running || phase.isTransitioning {
            showQuitChoice = true
        } else {
            NSApp.terminate(nil)
        }
    }

    /// Quits only once the tunnel is really down. If the stop fails the app
    /// stays open with the error on screen instead of vanishing over a live tunnel.
    public func disconnectAndQuit() async {
        showQuitChoice = false
        if phase.isTransitioning {
            await forceDisconnect()
        } else {
            await disconnect()
        }
        guard !status.running, lastError == nil else { return }
        NSApp.terminate(nil)
    }

    public func keepTunnelAndQuit() {
        showQuitChoice = false
        NSApp.terminate(nil)
    }

    private func applyStatus(_ response: VPNStatusResponse) {
        cliUnavailable = false
        let previous = status
        let merged: VPNStatusResponse
        if response.running && response.ip.isEmpty
            && status.running && status.pid == response.pid && !status.ip.isEmpty {
            merged = response.preservingDetails(from: status)
        } else {
            merged = response
        }

        status = merged
        trackConnectionChange(from: previous, to: merged)
        if let installed = merged.helperInstalled, installed != isOneClickEnabled, !isConfiguringHelper {
            Task { await self.fetchHelperStatus() }
        }
        if merged.running {
            phase = .connected
            droppedWithoutHelper = nil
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
        transitionStartedAt = nil
    }

    /// Escape hatch for a switch or rotation that hangs: stop the tunnel now,
    /// and undo the pending start if it ever returns. Counts as the user's
    /// own disconnect, never as a drop.
    public func forceDisconnect() async {
        if let running = forceStopTask {
            await running.value
            return
        }
        guard phase == .connecting || phase == .rotating else { return }
        let task = Task { await self.performForceStop() }
        forceStopTask = task
        forceStopInFlight = true
        await task.value
        forceStopTask = nil
        forceStopInFlight = false
    }

    private func performForceStop() async {
        cancelRequested = true
        cancelAutoReconnect()
        transitionIntent = .disconnect
        lastError = nil
        var stopResponse: VPNStopResponse?
        do {
            // The stop asks the hung start to give up and then takes the
            // tunnel down, instead of queueing behind the whole start.
            let response = try await runCommand(["vpn", "stop", "--json"], as: VPNStopResponse.self)
            stopResponse = response
            if !response.ok, let err = response.error {
                lastError = UserFacingError.describe(message: err)
            }
        } catch {
            // A stop that waits on the hung start's lock says "busy": worth
            // showing, not swallowing, so the user knows to wait or retry.
            fail(error)
        }
        trafficMeter.reset()
        await applyStopStatus(stopResponse)
        // With no start left to undo, nothing else would clear the request.
        if !connectInFlight {
            cancelRequested = false
        }
        transitionIntent = .poll
    }

    /// After sleep or a network change the OpenVPN process can be alive while
    /// the tunnel underneath is dead; it keeps retrying inside one process for
    /// up to a minute, and a bare "is the pid alive" poll calls that Protected.
    /// Ask for the exit country; a definite wrong answer means traffic is not
    /// going through, so move to another server.
    public func checkTunnelHealth() async {
        guard !isPreviewMode, !phase.isTransitioning else { return }
        if let last = lastHealthCheckAt, clock().timeIntervalSince(last) < 10 { return }
        lastHealthCheckAt = clock()
        await readStatusInOrder(checkEgress: true, surfaceErrors: false)
        guard status.running, !phase.isTransitioning, status.egress == "NOT_US" else { return }
        await rotate()
    }

    public func handleWake() {
        Task { await checkTunnelHealth() }
    }

    /// The default route moved (new Wi-Fi, cable in or out) while still online.
    public func handleNetworkPathChange() {
        guard networkOnline else { return }
        Task { await checkTunnelHealth() }
    }
}

// MARK: - Events, History, Auto-Reconnect & Launch Behaviour

extension VPNStore {
    public func openSettings(_ tab: SettingsTab = .general) {
        openSettingsHandler?(tab)
    }

    /// Applies the default country/provider and, if enabled, connects. Runs once
    /// per launch after the first status load.
    public func performLaunchActions() async {
        guard !didPerformLaunchActions else { return }
        didPerformLaunchActions = true
        guard !status.running else { return }
        if let code = settings.defaultCountryCode {
            selectCountry(code)
        }
        if let pid = settings.defaultProviderId {
            selectedProviderId = pid
        }
        // Without the helper an unattended connect is a password dialog at
        // login; the hero's One-Click notice explains how to turn it on.
        guard settings.autoConnectOnLaunch && !phase.isTransitioning && isOneClickEnabled else { return }
        // At login Wi-Fi often joins after the app starts. A connect now can
        // only fail, once, with nobody watching; wait for the network instead.
        guard networkOnline else {
            launchConnectPending = true
            return
        }
        await connect(countryCode: activeCountryCode, providerId: selectedProviderId, serverId: nil)
    }

    /// Feed from `NWPathMonitor`. Coming back online refreshes status and, when
    /// allowed, resumes a reconnect that was parked while offline.
    public func handleNetworkChange(online: Bool) {
        guard online != networkOnline else { return }
        networkOnline = online
        guard online else { return }

        if launchConnectPending {
            launchConnectPending = false
            if !status.running && !phase.isTransitioning && !reconnectState.isActive
                && settings.autoConnectOnLaunch && isOneClickEnabled && !isPreviewMode {
                Task { await self.connect(countryCode: self.activeCountryCode, providerId: self.selectedProviderId, serverId: nil) }
                return
            }
        }

        if case .waitingForNetwork = reconnectState {
            if settings.reconnectWhenNetworkReturns, reconnectTarget != nil {
                startReconnectLoop()
            } else {
                reconnectState = .idle
                reconnectTarget = nil
            }
            return
        }
        if !phase.isTransitioning && !isPreviewMode {
            Task { await self.checkTunnelHealth() }
        }
    }

    /// Stops a pending auto-reconnect (user action or the banner's Cancel).
    public func cancelAutoReconnect() {
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectTarget = nil
        // The user took over: a later drop starts a fresh attempt count, and
        // a launch connect still waiting for the network is not wanted now.
        lastReconnectSuccess = nil
        launchConnectPending = false
        if reconnectState != .idle {
            reconnectState = .idle
        }
        // An attempt already running cannot be aborted mid-handshake; undo it
        // as soon as it returns instead of letting the tunnel come up.
        if isAutoReconnecting && phase == .connecting {
            cancelRequested = true
        }
    }

    fileprivate func trackConnectionChange(from previous: VPNStatusResponse, to current: VPNStatusResponse) {
        let intent = transitionIntent
        defer { hasReceivedStatus = true }

        // The first poll adopts a tunnel that was already up when the app launched.
        if !hasReceivedStatus && intent == .poll {
            if current.running {
                let started = current.connectedAt.map { Date(timeIntervalSince1970: $0) } ?? clock()
                activeSession = ActiveSession(snapshot: TunnelSnapshot(status: current), startedAt: started)
            }
            return
        }

        if current.running, let session = activeSession,
           (session.snapshot.ip.isEmpty && !current.ip.isEmpty)
            || (session.snapshot.location.isEmpty && !current.location.isEmpty) {
            activeSession?.snapshot = TunnelSnapshot(status: current)
        }

        guard let event = ConnectionEventClassifier.classify(
            previous: previous,
            current: current,
            intent: intent,
            reconnecting: isAutoReconnecting
        ) else { return }

        let now = clock()
        // A stop the poll noticed late happened when the CLI recorded it.
        let endedAt: Date = {
            guard intent == .poll, let stoppedAt = current.stoppedAt, !current.running else { return now }
            let recorded = Date(timeIntervalSince1970: stoppedAt)
            guard let started = activeSession?.startedAt, recorded >= started, recorded <= now else { return now }
            return recorded
        }()
        if case .reconnectFailed = event {} else {
            // The tunnel changed identity; a speed test measured the old one.
            speedTestResult = nil
        }
        // Before the reconnect is scheduled: a reconnect that gives up at once
        // posts its own notice, which must land after (and replace) this one.
        notify(event)
        switch event {
        case .connected(let snap, _):
            finishActiveSession(at: now, reason: .switched)
            activeSession = ActiveSession(snapshot: snap, startedAt: now)
        case .disconnected:
            finishActiveSession(at: endedAt, reason: .user)
        case .dropped(let snap):
            finishActiveSession(at: endedAt, reason: .dropped)
            let pinned: String? = previous.autoProvider
                ? nil
                : (previous.requestedProvider.isEmpty ? previous.provider : previous.requestedProvider)
            scheduleAutoReconnect(snapshot: snap, providerId: (pinned?.isEmpty ?? true) ? nil : pinned)
        case .rotated(_, let to):
            finishActiveSession(at: now, reason: .rotated)
            activeSession = ActiveSession(snapshot: to, startedAt: now)
        case .reconnectFailed:
            break
        }
    }

    private func finishActiveSession(at date: Date, reason: ConnectionSession.EndReason) {
        guard let session = activeSession else { return }
        activeSession = nil
        history.record(session.finished(at: date, reason: reason))
    }

    private func notify(_ event: ConnectionEvent) {
        guard settings.notificationsEnabled else { return }
        notifier.post(event)
    }

    private func scheduleAutoReconnect(snapshot: TunnelSnapshot, providerId: String?) {
        reconnectTask?.cancel()
        reconnectTask = nil
        guard !snapshot.countryCode.isEmpty else { return }
        // Every attempt without the helper is a password dialog, which is
        // exactly what nobody wants to find after stepping away.
        guard isOneClickEnabled else {
            if settings.autoReconnectEnabled || settings.reconnectWhenNetworkReturns {
                droppedWithoutHelper = snapshot.countryCode
            }
            return
        }

        // A relay that takes the reconnect and dies again within a minute is
        // the same failure, not a new one: carry on counting, so a flapping
        // relay ends in "Could not reconnect" instead of looping forever.
        var firstAttempt = 1
        if let last = lastReconnectSuccess, clock().timeIntervalSince(last.at) < Self.quickDropWindow {
            firstAttempt = last.attempt + 1
        }
        lastReconnectSuccess = nil

        if !networkOnline {
            // Only park when the network's return will really reconnect;
            // the banner says so.
            guard settings.reconnectWhenNetworkReturns else { return }
            reconnectTarget = ReconnectTarget(snapshot: snapshot, providerId: providerId)
            reconnectState = .waitingForNetwork(country: snapshot.countryCode)
            return
        }
        guard settings.autoReconnectEnabled else { return }
        let target = ReconnectTarget(snapshot: snapshot, providerId: providerId)
        reconnectTarget = target
        guard firstAttempt <= reconnectPolicy.maxAttempts else {
            giveUpReconnecting(target: target, attempts: reconnectPolicy.maxAttempts)
            return
        }
        startReconnectLoop(firstAttempt: firstAttempt)
    }

    /// How soon after a successful auto-reconnect a drop counts as the same failure.
    static let quickDropWindow: TimeInterval = 60

    private func startReconnectLoop(firstAttempt: Int = 1) {
        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            await self?.runReconnectLoop(firstAttempt: firstAttempt)
        }
    }

    private func giveUpReconnecting(target: ReconnectTarget, attempts: Int) {
        reconnectState = .failed(country: target.snapshot.countryCode, attempts: attempts)
        reconnectTarget = nil
        reconnectTask = nil
        notify(.reconnectFailed(target.snapshot, attempts: attempts))
    }

    /// Retries the dropped country with exponential backoff, then gives up.
    func runReconnectLoop(firstAttempt: Int = 1) async {
        guard let target = reconnectTarget else { return }
        let country = target.snapshot.countryCode
        let maxAttempts = reconnectPolicy.maxAttempts
        guard firstAttempt <= maxAttempts else {
            giveUpReconnecting(target: target, attempts: maxAttempts)
            return
        }

        for attempt in firstAttempt...maxAttempts {
            guard let delay = reconnectPolicy.delay(beforeAttempt: attempt) else { break }
            reconnectState = .waiting(country: country, attempt: attempt, maxAttempts: maxAttempts, delay: delay)
            do {
                try await sleeper(delay)
            } catch {
                return
            }
            guard !Task.isCancelled, reconnectTarget == target else { return }

            if status.running {
                // Came back on its own (or the user reconnected elsewhere).
                reconnectState = .idle
                reconnectTarget = nil
                return
            }
            if !networkOnline {
                if settings.reconnectWhenNetworkReturns {
                    reconnectState = .waitingForNetwork(country: country)
                } else {
                    // A start cannot work offline, and the setting says not
                    // to wait for the network: end quietly, as a drop first
                    // seen offline does, instead of failing every attempt.
                    reconnectState = .idle
                    reconnectTarget = nil
                    reconnectTask = nil
                }
                return
            }

            reconnectState = .connecting(country: country, attempt: attempt, maxAttempts: maxAttempts)
            isAutoReconnecting = true
            await performConnect(
                countryCode: country,
                providerId: target.providerId,
                serverId: nil,
                forceAuto: target.providerId == nil
            )
            isAutoReconnecting = false
            guard !Task.isCancelled, reconnectTarget == target else { return }

            if status.running {
                reconnectState = .idle
                reconnectTarget = nil
                lastReconnectSuccess = (attempt, clock())
                return
            }
        }

        giveUpReconnecting(target: target, attempts: maxAttempts)
    }

    /// Clears the "Could not reconnect" banner.
    public func dismissReconnectFailure() {
        if case .failed = reconnectState {
            reconnectState = .idle
        }
    }

    public func dismissDroppedWithoutHelper() {
        droppedWithoutHelper = nil
    }
}

// MARK: - Deterministic Preview Fixtures

private struct PreviewNoopCLI: CLIExecuting {
    func execute(arguments: [String]) async throws -> CLIOutput {
        CLIOutput(exitCode: 0, stdout: Data(), stderr: Data())
    }
}

public extension VPNStore {
    static func previewConnected(expandedCountry: String? = nil, helperUpToDate: Bool = true) -> VPNStore {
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
            city: "Ashburn",
            region: "Virginia",
            serverCity: "Ashburn",
            serverRegion: "Virginia",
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
            upToDate: helperUpToDate,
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

    static func previewConnecting() -> VPNStore {
        let store = previewDisconnected()
        store.helperStatus = HelperStatusResponse(
            ok: true,
            installed: true,
            upToDate: true,
            version: "5",
            helperPath: "",
            sudoersPath: ""
        )
        store.phase = .connecting
        store.connectingTargetLocation = "Ashburn, Virginia"
        return store
    }

    /// Connected to the US, mid-switch to Japan.
    static func previewSwitching(killSwitch: Bool = true, stuckForSeconds: TimeInterval = 0) -> VPNStore {
        let store = previewConnected()
        store.killSwitchEnabled = killSwitch
        store.phase = .connecting
        store.selectedCountryCode = "JP"
        store.connectingTargetLocation = "Tokyo"
        store.transitionStartedAt = Date().addingTimeInterval(-stuckForSeconds)
        return store
    }

    /// Fresh connect that has been running far longer than it should.
    static func previewConnectingStuck(forSeconds seconds: TimeInterval = 52) -> VPNStore {
        let store = previewConnecting()
        store.transitionStartedAt = Date().addingTimeInterval(-seconds)
        return store
    }

    /// Cancel was pressed long ago and the start still has not answered
    /// (the 3.4-day hang from the bug report): Force Stop is on offer.
    static func previewCancelStuck(connectingFor seconds: TimeInterval = 291_036, cancelledFor cancelled: TimeInterval = 40) -> VPNStore {
        let store = previewConnectingStuck(forSeconds: seconds)
        store.cancelRequested = true
        store.cancelRequestedAt = Date().addingTimeInterval(-cancelled)
        return store
    }

    /// Force Stop was pressed and its stop is still out: the button reads
    /// Stopping… and cannot be pressed again.
    static func previewForceStopping() -> VPNStore {
        let store = previewCancelStuck()
        store.forceStopInFlight = true
        return store
    }

    /// A switch that hung, after Disconnect was pressed on it.
    static func previewSwitchStopping() -> VPNStore {
        let store = previewSwitching(stuckForSeconds: 42)
        store.cancelRequested = true
        store.forceStopInFlight = true
        return store
    }

    /// The tunnel dropped, auto-reconnect is on, but the helper is not installed.
    static func previewDroppedWithoutHelper() -> VPNStore {
        let store = previewDisconnected()
        store.oneClickPromptDismissed = true
        store.droppedWithoutHelper = "US"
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
                        bestProvider: "vpngate", latencyMeasured: true, cities: ["Ashburn", "New York", "Seattle", "Miami"]),
            CountryInfo(code: "CA", name: "Canada", region: "Americas", servers: 14, providers: ["riseup", "vpngate"], bestPingMs: 36, bestSpeedMbps: 92.0,
                        providerDetails: sampleDetails([("riseup", "RiseupVPN", 4, 36), ("vpngate", "VPNGate", 10, 51)]),
                        bestProvider: "riseup", latencyMeasured: true, cities: ["Montreal", "Toronto"]),
            CountryInfo(code: "JP", name: "Japan", region: "Asia-Pacific", servers: 38, providers: ["vpngate", "vpngate-mirror"], bestPingMs: 112, bestSpeedMbps: 145.2,
                        providerDetails: sampleDetails([("vpngate", "VPNGate", 30, 112), ("vpngate-mirror", "VPNGate Mirror", 8, 126)]),
                        bestProvider: "vpngate", latencyMeasured: true, cities: ["Tokyo", "Osaka"]),
            CountryInfo(code: "SG", name: "Singapore", region: "Asia-Pacific", servers: 11, providers: ["coopvpn", "vpngate"], bestPingMs: 88, bestSpeedMbps: 86.5,
                        providerDetails: sampleDetails([("coopvpn", "CoopVPN", 3, 88), ("vpngate", "VPNGate", 8, 97)]),
                        bestProvider: "coopvpn", latencyMeasured: true, cities: ["Singapore"]),
            CountryInfo(code: "CH", name: "Switzerland", region: "Europe", servers: 9, providers: ["coopvpn", "vpngate"], bestPingMs: 74, bestSpeedMbps: 102.0,
                        providerDetails: sampleDetails([("coopvpn", "CoopVPN", 4, 74), ("vpngate", "VPNGate", 5, 81)]),
                        bestProvider: "coopvpn", latencyMeasured: true, cities: ["Zurich"]),
            CountryInfo(code: "NL", name: "Netherlands", region: "Europe", servers: 16, providers: ["riseup", "coopvpn", "vpngate"], bestPingMs: 68, bestSpeedMbps: 110.5,
                        providerDetails: sampleDetails([("riseup", "RiseupVPN", 5, 68), ("coopvpn", "CoopVPN", 3, 72), ("vpngate", "VPNGate", 8, 90)]),
                        bestProvider: "riseup", latencyMeasured: true, cities: ["Amsterdam"]),
            CountryInfo(code: "DE", name: "Germany", region: "Europe", servers: 19, providers: ["vpngate", "vpngate-mirror"], bestPingMs: 71, bestSpeedMbps: 95.8, cities: ["Frankfurt", "Berlin"]),
            CountryInfo(code: "AE", name: "United Arab Emirates", region: "Middle East & Africa", servers: 4, providers: ["vpngate"], bestPingMs: 142, bestSpeedMbps: 54.0, cities: ["Dubai"]),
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
                city: "Ashburn",
                region: "Virginia",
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
                city: "New York",
                region: "New York",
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
