import SwiftUI

public struct RegionPickerView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            // With no tool there is nothing to search or filter; the hero holds the fix.
            if !(store.cliUnavailable && store.countries.isEmpty) {
                HStack(spacing: 6) {
                    searchBar
                    providerMenu
                }
            }
            countryList
        }
        .padding(12)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    private var searchBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 11.5))
                .foregroundColor(palette.textMuted)

            ZStack(alignment: .leading) {
                if store.searchText.isEmpty {
                    Text("Search locations")
                        .font(.system(size: 12))
                        .foregroundColor(palette.textMuted)
                        .allowsHitTesting(false)
                }
                TextField("", text: $store.searchText, prompt: Text(""))
                    .textFieldStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundColor(palette.textPrimary)
                    .accessibilityLabel("Search locations")
            }

            if !store.searchText.isEmpty {
                Button {
                    store.searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 11.5))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear search")
                .help("Clear search")
            }
        }
        .padding(.horizontal, 9)
        .frame(height: 30)
        .background(palette.cardElevated)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(palette.hairline, lineWidth: 1)
        )
        // Reads as locked together with the rows below it.
        .disabled(listLocked)
        .opacity(listLocked ? 0.45 : 1)
    }

    /// Nothing in the list can be clicked: a start or stop is running, or
    /// there is no list to filter yet.
    private var listLocked: Bool {
        store.phase.isTransitioning || !store.networkOnline || (store.countries.isEmpty && store.hasLoadedOnce)
    }

    private var selectedProviderTitle: String {
        guard let pid = store.selectedProviderId, !pid.isEmpty else { return "Provider: Any" }
        return "Provider: \(CountryFilter.providerDisplayName(id: pid, providers: store.providers))"
    }

    /// Any provider (auto-pick the fastest) or one provider only. The choice
    /// both narrows the list below and pins routing when you connect.
    @ViewBuilder
    private var providerMenu: some View {
        let label = HStack(spacing: 4) {
            if store.selectedProviderId == nil {
                // "Any" is the unfiltered default; green here read as an active filter.
                Image(systemName: "bolt.fill")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundColor(palette.textSecondary)
            } else {
                Circle()
                    .fill(palette.providerTint(store.selectedProviderId ?? ""))
                    .frame(width: 6, height: 6)
            }
            Text(selectedProviderTitle)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(palette.textSecondary)
                .lineLimit(1)
                .fixedSize()
            Image(systemName: "chevron.down")
                .font(.system(size: 8, weight: .bold))
                .foregroundColor(palette.textMuted)
        }
        .padding(.horizontal, 9)
        .frame(height: 30)
        .background(palette.cardElevated)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(palette.hairline, lineWidth: 1))
        .contentShape(RoundedRectangle(cornerRadius: 8))

        Menu {
                Button {
                    store.selectProvider(nil)
                } label: {
                    if store.selectedProviderId == nil {
                        Label("Any (fastest)", systemImage: "checkmark")
                    } else {
                        Text("Any (fastest)")
                    }
                }
                Divider()
                ForEach(store.providers) { provider in
                    Button {
                        store.selectProvider(provider.id)
                    } label: {
                        let title = provider.serverCount > 0 ? "\(provider.name) (\(provider.serverCount))" : provider.name
                        if store.selectedProviderId == provider.id {
                            Label(title, systemImage: "checkmark")
                        } else {
                            Text(title)
                        }
                    }
                }
            } label: {
                label
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize()
            .disabled(listLocked)
            .opacity(listLocked ? 0.6 : 1)
            .accessibilityLabel(selectedProviderTitle)
            .help("Show and connect through one provider, or let FreeVPN pick the fastest")
    }

    @ViewBuilder
    private var countryList: some View {
        let sections = store.groupedCountries
        let content = LazyVStack(alignment: .leading, spacing: 2) {
            if sections.isEmpty {
                if store.cliUnavailable && store.countries.isEmpty {
                    // The hero's alert says how to fix it and carries Check Again.
                    Text("Locations appear once the us-proxy tool is found.")
                        .font(.system(size: 11))
                        .foregroundColor(palette.textMuted)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 88)
                        .padding(.bottom, 24)
                } else if store.countries.isEmpty && store.hasLoadedOnce && !store.isRefreshing {
                    // The load finished with nothing: the CLI failed or returned nothing.
                    // The hero shows the error; this offers the retry.
                    VStack(spacing: 8) {
                        Text("Couldn't load locations")
                            .font(.system(size: 11))
                            .foregroundColor(palette.textMuted)
                        Button("Try Again") {
                            Task { await store.refreshAll() }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(palette.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 24)
                        .background(palette.cardElevated)
                        .clipShape(Capsule())
                        .buttonStyle(.plain)
                    }
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 20)
                } else {
                    Text(store.countries.isEmpty ? "Loading locations…" : "No matching locations")
                        .font(.system(size: 11))
                        .foregroundColor(palette.textMuted)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, 24)
                }
            } else {
                ForEach(sections) { section in
                    VStack(alignment: .leading, spacing: 2) {
                        SectionHeader(title: section.group.rawValue, palette: palette)
                            .opacity(listLocked ? 0.6 : 1)

                        ForEach(section.countries) { country in
                            CountryRowView(
                                country: country,
                                sectionId: section.id,
                                store: store,
                                palette: palette
                            )
                            .id("\(section.id)/\(country.code.uppercased())")
                        }
                    }
                }
            }
        }

        ScrollViewReader { proxy in
            ScrollView(.vertical, showsIndicators: true) {
                content
            }
            .frame(maxHeight: .infinity)
            .onChange(of: store.expandedCountryCode) { code in
                guard let code, let section = store.expandedSectionId ?? sections.first(where: { $0.countries.contains { $0.code.caseInsensitiveCompare(code) == .orderedSame } })?.id else { return }
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo("\(section)/\(code.uppercased())", anchor: .top)
                }
            }
        }
    }
}

private struct CountryRowView: View {
    let country: CountryInfo
    let sectionId: String
    @ObservedObject var store: VPNStore
    let palette: FreeVPNPalette

    private var isConnectedCountry: Bool {
        store.status.running && store.status.country.caseInsensitiveCompare(country.code) == .orderedSame
    }

    private var isExpanded: Bool {
        store.expandedCountryCode?.caseInsensitiveCompare(country.code) == .orderedSame
    }

    @State private var isHovering = false

    private var isConnectingTarget: Bool {
        store.phase == .connecting && store.selectedCountryCode.caseInsensitiveCompare(country.code) == .orderedSame
    }

    /// Connected here, but mid-switch to somewhere else.
    private var isLeaving: Bool { isConnectedCountry && store.phase == .connecting && !isConnectingTarget }
    /// Connected here and switching provider or server within this country.
    private var isSwitchingHere: Bool { isConnectedCountry && store.phase == .connecting && isConnectingTarget }
    private var isConnectedOffline: Bool { isConnectedCountry && !store.networkOnline }
    private var rowsLocked: Bool { store.phase.isTransitioning || !store.networkOnline }
    /// Auto-reconnect is counting down towards this country.
    private var isReconnectTarget: Bool {
        store.reconnectState.isActive && !isConnectedCountry
            && store.selectedCountryCode.caseInsensitiveCompare(country.code) == .orderedSame
    }
    /// The destination of a connect, switch or reconnect: styled like the live row so the eye lands on it.
    private var isIncoming: Bool { (isConnectingTarget && !isConnectedCountry) || isReconnectTarget }
    /// Row carries state (live tunnel here, or on its way here).
    private var isHighlighted: Bool { isConnectedCountry || isIncoming }
    /// Disconnected, and this is where the Connect button will go: a quiet fill
    /// ties the row to the button so clicking another row reads as "pick that one".
    private var isSelectedTarget: Bool {
        store.phase == .disconnected && !store.status.running && !store.reconnectState.isActive
            && store.selectedCountryCode.caseInsensitiveCompare(country.code) == .orderedSame
    }
    /// Row accent: emerald when the tunnel here is healthy, amber when not.
    private var accent: Color {
        isLeaving || isSwitchingHere || isConnectedOffline || isIncoming ? palette.amber : palette.emerald
    }
    private var statusSymbol: String {
        if isIncoming { return "arrow.triangle.2.circlepath" }
        if isLeaving { return "arrow.right.circle.fill" }
        if isSwitchingHere { return "arrow.triangle.2.circlepath" }
        if isConnectedOffline { return "wifi.slash" }
        return "checkmark.circle.fill"
    }

    private var cityLine: String {
        if isReconnectTarget {
            return "Reconnecting…"
        }
        if isConnectingTarget && !isConnectedCountry {
            if store.forceStopInFlight { return "Stopping…" }
            return store.cancelRequested ? "Cancelling…" : "Connecting…"
        }
        if isLeaving {
            return "Leaving…"
        }
        if isSwitchingHere {
            return "Switching…"
        }
        if isConnectedCountry {
            return store.networkOnline ? "Connected" : "Waiting for network"
        }
        let cities = country.citiesSummary(limit: country.cities.count > 2 ? 1 : 2)
        if !cities.isEmpty {
            return cities
        }
        return country.servers == 1 ? "1 server" : "\(country.servers) servers"
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Button {
                    // Highlighted rows stay enabled so they keep their colour; a tap
                    // on one while the list is locked does nothing.
                    guard !rowsLocked else { return }
                    Task {
                        await store.connect(
                            countryCode: country.code,
                            providerId: store.selectedProviderId,
                            serverId: nil
                        )
                    }
                } label: {
                    HStack(spacing: 10) {
                        Text(FlagHelper.flag(for: country.code))
                            .font(.system(size: 18))
                            .frame(width: 24)

                        VStack(alignment: .leading, spacing: 1) {
                            Text(country.name)
                                .font(.system(size: 13, weight: isHighlighted ? .semibold : .medium))
                                .foregroundColor(isHighlighted && !isLeaving ? accent : palette.textPrimary)
                                .lineLimit(1)
                            HStack(spacing: 3) {
                                if isHighlighted {
                                    Image(systemName: statusSymbol)
                                        .font(.system(size: 9.5))
                                        .foregroundColor(isLeaving ? palette.textMuted : accent)
                                }
                                Text(cityLine)
                                    .font(.system(size: 11))
                                    .foregroundColor(isHighlighted && !isLeaving ? accent : palette.textMuted)
                                    .lineLimit(1)
                            }
                            .help(country.cities.isEmpty ? "" : "Cities: \(country.cities.joined(separator: ", "))")
                        }

                        Spacer(minLength: 4)

                        // Hover says what a click does; the chevron is for details.
                        if isHovering && !isConnectedCountry && !store.phase.isTransitioning {
                            Text("Connect")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(palette.emerald)
                        } else if let ping = country.bestPingMs, store.networkOnline {
                            Text("\(ping) ms")
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundColor(ping > 200 ? palette.amber : (isConnectedCountry ? palette.textSecondary : palette.textMuted))
                                .help("Latency of the fastest server")
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Connect to \(country.name)")

                let fav = store.isFavorite(country.code)
                // Always laid out so the ping and chevron never shift on hover.
                Button {
                    store.toggleFavorite(country.code)
                } label: {
                    Image(systemName: fav ? "star.fill" : "star")
                        .font(.system(size: 11))
                        .foregroundColor(fav ? palette.favorite : palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(rowsLocked)
                .opacity(rowsLocked ? 0.5 : 1)
                .accessibilityLabel(fav ? "Remove \(country.name) from favorites" : "Add \(country.name) to favorites")
                .help(fav ? "Remove from favorites" : "Add to favorites")

                Button {
                    Task { await store.toggleExpandedCountry(country.code, sectionId: sectionId) }
                } label: {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(palette.textMuted)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(rowsLocked)
                .opacity(rowsLocked ? 0.5 : 1)
                .accessibilityLabel(isExpanded ? "Hide servers in \(country.name)" : "Show servers in \(country.name)")
                .help("Choose a provider or server in \(country.name)")
            }
            .padding(.leading, 8)
            .padding(.trailing, 4)
            .padding(.vertical, 5)
            // One connect at a time: rows go quiet while a start or stop runs,
            // and while there is no network for a connect to use.
            .disabled(rowsLocked && !isHighlighted)
            .opacity(rowsLocked && !isHighlighted ? 0.75 : 1)
            .background(
                // The row being left keeps its amber text but gives up the fill, so
                // the destination is the one block of colour in the list.
                isHighlighted && !isLeaving
                    ? accent.opacity(0.10)
                    : (isHovering || isExpanded || isSelectedTarget ? palette.cardElevated : Color.clear)
            )
            .clipShape(RoundedRectangle(cornerRadius: 8))
            // A hairline keeps the chosen row apart from a hovered or expanded one.
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isSelectedTarget ? palette.textMuted.opacity(0.35) : Color.clear, lineWidth: 1)
            )
            .accessibilityAddTraits(isSelectedTarget ? .isSelected : [])
            .onHover { isHovering = $0 }
            .contextMenu {
                Button(store.isFavorite(country.code) ? "Remove from Favorites" : "Add to Favorites") {
                    store.toggleFavorite(country.code)
                }
                Button(isExpanded ? "Hide Servers" : "Show Providers and Servers") {
                    Task { await store.toggleExpandedCountry(country.code, sectionId: sectionId) }
                }
            }

            if isExpanded {
                expandedServerList
                    .disabled(rowsLocked)
            }
        }
    }

    /// Lowest latency first; measured-unreachable relays last, ties keep CLI order.
    private func sortedByLatency(_ servers: [ServerInfo]) -> [ServerInfo] {
        servers.enumerated().sorted { lhs, rhs in
            func key(_ item: (offset: Int, element: ServerInfo)) -> (Int, Int, Int) {
                let server = item.element
                let down = server.reachable == false ? 1 : 0
                let ping = server.measuredPingMs ?? ((server.pingMs ?? 0) > 0 ? server.pingMs! : Int.max)
                return (down, ping, item.offset)
            }
            return key(lhs) < key(rhs)
        }.map(\.element)
    }

    @ViewBuilder
    private var providerRoutingSection: some View {
        let code = country.code.uppercased()
        let details = store.providerDetails(for: country)
        let autoActive = isConnectedCountry && store.status.autoProvider
        let pinned = isConnectedCountry ? store.pinnedProviderId : nil
        let fastest = details.first

        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Text("PROVIDER")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.6)
                    .foregroundColor(palette.textMuted)
                Spacer(minLength: 4)
                Button {
                    Task { await store.loadServersIfNeeded(for: code, forceProbe: true) }
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text("Refresh")
                            .font(.system(size: 10, weight: .semibold))
                    }
                    .foregroundColor(palette.textMuted)
                    .frame(height: 24)
                    .padding(.horizontal, 4)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(store.loadingServersFor.contains(code))
                .accessibilityLabel("Measure latency again")
                .help("Measure latency to each provider again")
            }
            .padding(.horizontal, 8)

            DetailRow(
                title: "Any provider",
                subtitle: {
                    guard let fastest else { return "Picks the lowest latency" }
                    return "Fastest now: \(fastest.name)"
                }(),
                pingMs: fastest?.bestPingMs,
                icon: "bolt.fill",
                tint: palette.emerald,
                isActive: autoActive,
                isDown: false,
                palette: palette
            ) {
                Task { await store.connect(countryCode: country.code, providerId: nil, serverId: nil, forceAuto: true) }
            }
            .help("Connect to \(country.name) through the fastest provider")

            ForEach(details) { info in
                DetailRow(
                    title: info.name,
                    subtitle: info.servers == 1 ? "1 server" : "\(info.servers) servers",
                    pingMs: info.bestPingMs,
                    icon: nil,
                    tint: palette.providerTint(info.id),
                    isActive: pinned?.caseInsensitiveCompare(info.id) == .orderedSame,
                    isDown: info.reachable == false,
                    palette: palette
                ) {
                    Task { await store.connect(countryCode: country.code, providerId: info.id, serverId: nil) }
                }
                .help("Connect to \(country.name) through \(info.name) only")
            }
        }
    }

    @ViewBuilder
    private var expandedServerList: some View {
        let code = country.code.uppercased()
        let rawServers = store.serversByCountry[code] ?? []
        let servers: [ServerInfo] = {
            if let pid = store.selectedProviderId, !pid.isEmpty {
                return sortedByLatency(rawServers.filter { $0.provider.caseInsensitiveCompare(pid) == .orderedSame })
            }
            return sortedByLatency(rawServers)
        }()
        VStack(alignment: .leading, spacing: 2) {
            providerRoutingSection

            if store.loadingServersFor.contains(code) {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text("Measuring latency…")
                        .font(.system(size: 11))
                        .foregroundColor(palette.textMuted)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 8)
            } else if !servers.isEmpty {
                Text("SERVERS")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.6)
                    .foregroundColor(palette.textMuted)
                    .padding(.horizontal, 8)
                    .padding(.top, 8)
                    .padding(.bottom, 2)

                ForEach(servers.prefix(8)) { server in
                    let isCurrent = isConnectedCountry
                        && !store.status.hostname.isEmpty
                        && store.status.hostname.caseInsensitiveCompare(server.hostname) == .orderedSame
                    DetailRow(
                        title: server.location.isEmpty ? server.hostname : server.location,
                        subtitle: [server.providerName, server.location.isEmpty ? "" : server.hostname]
                            .filter { !$0.isEmpty }
                            .joined(separator: " · "),
                        pingMs: server.measuredPingMs ?? ((server.pingMs ?? 0) > 0 ? server.pingMs : nil),
                        icon: nil,
                        tint: palette.providerTint(server.provider),
                        isActive: isCurrent,
                        isDown: server.reachable == false,
                        palette: palette
                    ) {
                        Task {
                            await store.connect(
                                countryCode: country.code,
                                providerId: server.provider,
                                serverId: server.id
                            )
                        }
                    }
                    .help("Connect to \(server.hostname)")
                }
            } else {
                Text("No individual servers listed")
                    .font(.system(size: 11))
                    .foregroundColor(palette.textMuted)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 8)
            }
        }
        .padding(.leading, 22)
        .padding(.trailing, 2)
        .padding(.top, 2)
        .padding(.bottom, 6)
    }

}

/// A provider or server inside an expanded country: dot or icon, title,
/// muted subtitle, latency on the right, a check when it is the live route.
private struct DetailRow: View {
    let title: String
    let subtitle: String?
    let pingMs: Int?
    let icon: String?
    let tint: Color
    let isActive: Bool
    let isDown: Bool
    let palette: FreeVPNPalette
    let action: () -> Void

    @State private var isHovering = false

    /// Quiet by default; only slow servers draw attention. The active row is
    /// tinted, so it steps up to secondary to keep 4.5:1.
    private var pingColor: Color {
        guard let pingMs else { return quietColor }
        return pingMs > 200 ? palette.amber : quietColor
    }

    private var quietColor: Color { isActive ? palette.textSecondary : palette.textMuted }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Group {
                    if let icon {
                        Image(systemName: icon)
                            .font(.system(size: 10, weight: .bold))
                            .foregroundColor(tint)
                    } else {
                        Circle()
                            .fill(tint)
                            .frame(width: 7, height: 7)
                    }
                }
                .frame(width: 14)

                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 12, weight: isActive ? .semibold : .medium))
                        .foregroundColor(isActive ? palette.emerald : palette.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.system(size: 10.5))
                            .foregroundColor(quietColor)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                Spacer(minLength: 6)

                if isDown {
                    Text("Down")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(palette.danger)
                } else if let pingMs {
                    Text("\(pingMs) ms")
                        .font(.system(size: 11, weight: .medium).monospacedDigit())
                        .foregroundColor(pingColor)
                }

                Image(systemName: "checkmark")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(palette.emerald)
                    .frame(width: 12)
                    .opacity(isActive ? 1 : 0)
                    .accessibilityHidden(!isActive)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(isActive ? palette.emerald.opacity(0.08) : (isHovering ? palette.cardElevated : Color.clear))
            .clipShape(RoundedRectangle(cornerRadius: 7))
            .contentShape(RoundedRectangle(cornerRadius: 7))
            .opacity(isDown ? 0.6 : 1)
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
    }
}

private struct SectionHeader: View {
    let title: String
    let palette: FreeVPNPalette

    var body: some View {
        Text(title.uppercased())
            .font(.system(size: 10, weight: .semibold))
            .tracking(0.6)
            .foregroundColor(palette.textMuted)
            .padding(.horizontal, 8)
            .padding(.top, 6)
            .padding(.bottom, 2)
    }
}
