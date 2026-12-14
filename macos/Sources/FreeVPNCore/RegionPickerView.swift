import SwiftUI

public struct RegionPickerView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    public var body: some View {
        VStack(spacing: 6) {
            HStack(spacing: 6) {
                searchBar
                providerFilterMenu
            }
            .padding(.horizontal, 8)
            .padding(.top, 8)

            countryList
        }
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
                .font(.system(size: 11))
                .foregroundColor(palette.textMuted)

            if store.isPreviewMode {
                Text(store.searchText.isEmpty ? "Search countries" : store.searchText)
                    .font(.system(size: 12))
                    .foregroundColor(store.searchText.isEmpty ? palette.textMuted : palette.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                TextField("Search countries", text: $store.searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12))
                    .foregroundColor(palette.textPrimary)
            }

            if !store.searchText.isEmpty {
                Button {
                    store.searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 11))
                        .foregroundColor(palette.textMuted)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8)
        .frame(height: 28)
        .background(palette.cardElevated)
        .clipShape(RoundedRectangle(cornerRadius: 7))
        .help("Search by country, code, city, or provider")
    }

    private var selectedProviderTitle: String {
        guard let pid = store.selectedProviderId, !pid.isEmpty else { return "Auto" }
        return CountryFilter.providerDisplayName(id: pid, providers: store.providers)
    }

    private func menuItemTitle(_ name: String, count: Int) -> String {
        count > 0 ? "\(name)  ·  \(count) servers" : name
    }

    /// The provider filter. The live popover uses a native menu; preview
    /// renders draw the same label because ImageRenderer cannot draw menus.
    @ViewBuilder
    private var providerFilterMenu: some View {
        let label = HStack(spacing: 4) {
            if store.selectedProviderId == nil {
                Image(systemName: "bolt.fill")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundColor(palette.emerald)
            } else {
                Circle()
                    .fill(palette.providerTint(store.selectedProviderId ?? ""))
                    .frame(width: 6, height: 6)
            }
            Text(selectedProviderTitle)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundColor(palette.textPrimary)
                .lineLimit(1)
                .fixedSize()
            Image(systemName: "chevron.down")
                .font(.system(size: 8, weight: .semibold))
                .foregroundColor(palette.textMuted)
        }

        if store.isPreviewMode {
            label
                .padding(.horizontal, 9)
                .frame(height: 28)
                .background(palette.cardElevated)
                .clipShape(RoundedRectangle(cornerRadius: 7))
        } else {
            let totalServers = store.providers.reduce(0) { $0 + $1.serverCount }
            Menu {
                Button {
                    store.selectProvider(nil)
                } label: {
                    if store.selectedProviderId == nil {
                        Label(menuItemTitle("Auto (Fastest)", count: totalServers), systemImage: "checkmark")
                    } else {
                        Text(menuItemTitle("Auto (Fastest)", count: totalServers))
                    }
                }
                Divider()
                ForEach(store.providers) { provider in
                    Button {
                        store.selectProvider(provider.id)
                    } label: {
                        if store.selectedProviderId == provider.id {
                            Label(menuItemTitle(provider.name, count: provider.serverCount), systemImage: "checkmark")
                        } else {
                            Text(menuItemTitle(provider.name, count: provider.serverCount))
                        }
                    }
                }
            } label: {
                Text(selectedProviderTitle)
                    .font(.system(size: 11.5, weight: .medium))
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.visible)
            .fixedSize()
            .padding(.horizontal, 8)
            .frame(height: 28)
            .background(palette.cardElevated)
            .clipShape(RoundedRectangle(cornerRadius: 7))
            .help("Filter by provider. Auto connects to the fastest one in each country")
        }
    }

    @ViewBuilder
    private var sectionsStack: some View {
        let sections = store.groupedCountries
        if sections.isEmpty {
            Text(store.countries.isEmpty ? "Loading locations..." : "No matching locations")
                .font(.system(size: 11.5))
                .foregroundColor(palette.textMuted)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 28)
        } else {
            ForEach(sections) { section in
                VStack(alignment: .leading, spacing: 0) {
                    Text(section.group.rawValue.uppercased())
                        .font(.system(size: 9.5, weight: .semibold))
                        .tracking(0.4)
                        .foregroundColor(palette.textMuted)
                        .padding(.horizontal, 10)
                        .padding(.top, 8)
                        .padding(.bottom, 2)

                    ForEach(Array(section.countries.enumerated()), id: \.element.id) { index, country in
                        if index > 0 {
                            Rectangle()
                                .fill(palette.hairline)
                                .frame(height: 1)
                                .padding(.leading, 38)
                                .padding(.trailing, 8)
                        }
                        CountryRowView(
                            country: country,
                            sectionId: section.id,
                            store: store,
                            palette: palette
                        )
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var countryList: some View {
        if store.isPreviewMode {
            Color.clear
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .overlay(alignment: .topLeading) {
                    VStack(alignment: .leading, spacing: 0) {
                        sectionsStack
                    }
                    .padding(.horizontal, 4)
                }
                .clipped()
        } else {
            ScrollView(.vertical, showsIndicators: true) {
                LazyVStack(alignment: .leading, spacing: 0) {
                    sectionsStack
                }
                .padding(.horizontal, 4)
                .padding(.bottom, 6)
            }
            .frame(maxHeight: .infinity)
        }
    }
}

private struct CountryRowView: View {
    let country: CountryInfo
    let sectionId: String
    @ObservedObject var store: VPNStore
    let palette: FreeVPNPalette
    @State private var isHovering = false

    private var isConnectedCountry: Bool {
        store.status.running && store.status.country.caseInsensitiveCompare(country.code) == .orderedSame
    }

    private var isExpanded: Bool {
        guard store.expandedCountryCode?.caseInsensitiveCompare(country.code) == .orderedSame else {
            return false
        }
        if let expandedSection = store.expandedSectionId {
            return expandedSection == sectionId
        }
        return true
    }

    /// "3 providers", or the provider's name when there is only one.
    private var providerSummary: String {
        switch country.providers.count {
        case 0: return ""
        case 1: return CountryFilter.providerDisplayName(id: country.providers[0], providers: store.providers)
        default: return "\(country.providers.count) providers"
        }
    }

    private var rowHelp: String {
        var parts = ["\(country.servers) server\(country.servers == 1 ? "" : "s")"]
        if !country.providers.isEmpty {
            parts.append(country.providers
                .map { CountryFilter.providerDisplayName(id: $0, providers: store.providers) }
                .joined(separator: ", "))
        }
        if !country.cities.isEmpty {
            parts.append(country.cities.joined(separator: ", "))
        }
        return "Connect to \(country.name)\n" + parts.joined(separator: "\n")
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 4) {
                Button {
                    Task {
                        await store.connect(
                            countryCode: country.code,
                            providerId: store.selectedProviderId,
                            serverId: nil
                        )
                    }
                } label: {
                    HStack(spacing: 8) {
                        Text(FlagHelper.flag(for: country.code))
                            .font(.system(size: 17))
                            .fixedSize()
                            .frame(width: 22)

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 5) {
                                Text(country.name)
                                    .font(.system(size: 12.5, weight: isConnectedCountry ? .semibold : .medium))
                                    .foregroundColor(isConnectedCountry ? palette.emerald : palette.textPrimary)
                                    .lineLimit(1)
                                if isConnectedCountry {
                                    Circle()
                                        .fill(palette.emerald)
                                        .frame(width: 5, height: 5)
                                        .help("Connected")
                                }
                            }

                            // Cities give way before the provider summary does.
                            let cities = country.citiesSummary(limit: 2)
                            if !cities.isEmpty || !providerSummary.isEmpty {
                                HStack(spacing: 0) {
                                    Text(cities)
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                    if !cities.isEmpty && !providerSummary.isEmpty {
                                        Text(" · ")
                                            .fixedSize()
                                    }
                                    Text(providerSummary)
                                        .lineLimit(1)
                                        .fixedSize()
                                }
                                .font(.system(size: 10.5))
                                .foregroundColor(palette.textMuted)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .layoutPriority(1)

                        if let ping = country.bestPingMs {
                            Text("\(ping) ms")
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundColor(palette.latencyTint(ping).opacity(0.9))
                                .lineLimit(1)
                                .fixedSize()
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(rowHelp)

                let fav = store.isFavorite(country.code)
                Button {
                    store.toggleFavorite(country.code)
                } label: {
                    Image(systemName: fav ? "star.fill" : "star")
                        .font(.system(size: 10.5))
                        .foregroundColor(fav ? palette.amber : palette.textMuted)
                        .frame(width: 18, height: 24)
                        .contentShape(Rectangle())
                        .opacity(fav || isHovering ? 1 : 0)
                }
                .buttonStyle(.plain)
                .help(fav ? "Remove from favorites" : "Add to favorites")

                Button {
                    Task { await store.toggleExpandedCountry(country.code, sectionId: sectionId) }
                } label: {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundColor(isExpanded ? palette.textPrimary : palette.textMuted)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .frame(width: 18, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Choose a provider or server in \(country.name)")
            }
            .padding(.leading, 8)
            .padding(.trailing, 4)
            .padding(.vertical, 7)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(isHovering || isExpanded ? palette.cardElevated.opacity(0.7) : Color.clear)
            )
            .onHover { isHovering = $0 }

            if isExpanded {
                expandedServerList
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

    private func sectionLabel(_ title: String) -> some View {
        Text(title.uppercased())
            .font(.system(size: 9, weight: .semibold))
            .tracking(0.4)
            .foregroundColor(palette.textMuted)
    }

    @ViewBuilder
    private var providerRoutingSection: some View {
        let code = country.code.uppercased()
        let details = store.providerDetails(for: country)
        let autoActive = isConnectedCountry && store.status.autoProvider
        let pinned = isConnectedCountry ? store.pinnedProviderId : nil
        let fastest = details.first
        let items: [RouteChoice] = [RouteChoice.auto(fastest)] + details.map { RouteChoice.provider($0) }
        let rows: [[RouteChoice]] = stride(from: 0, to: items.count, by: 2).map {
            Array(items[$0..<min($0 + 2, items.count)])
        }

        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                sectionLabel("Route")
                Spacer(minLength: 4)
                Button {
                    Task { await store.loadServersIfNeeded(for: code, forceProbe: true) }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 16, height: 14)
                }
                .buttonStyle(.plain)
                .disabled(store.loadingServersFor.contains(code))
                .help("Re-measure provider latency in \(country.name)")
            }

            ForEach(rows.indices, id: \.self) { rowIdx in
                HStack(spacing: 4) {
                    ForEach(rows[rowIdx]) { choice in
                        routeButton(choice, autoActive: autoActive, pinned: pinned)
                    }
                    if rows[rowIdx].count == 1 {
                        Color.clear.frame(maxWidth: .infinity, maxHeight: 1)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func routeButton(_ choice: RouteChoice, autoActive: Bool, pinned: String?) -> some View {
        switch choice {
        case .auto(let fastest):
            RoutePill(
                title: "Auto",
                subtitle: fastest.map { "via \($0.name)" } ?? "Lowest latency",
                pingMs: fastest?.bestPingMs,
                icon: "bolt.fill",
                tint: palette.emerald,
                isActive: autoActive,
                isDown: false,
                palette: palette
            ) {
                Task { await store.connect(countryCode: country.code, providerId: nil, serverId: nil, forceAuto: true) }
            }
            .help("Connect to \(country.name) using the fastest provider")
        case .provider(let info):
            RoutePill(
                title: info.name,
                subtitle: info.servers > 0 ? "\(info.servers) server\(info.servers == 1 ? "" : "s")" : nil,
                pingMs: info.bestPingMs,
                icon: nil,
                tint: palette.providerTint(info.id),
                isActive: pinned?.caseInsensitiveCompare(info.id) == .orderedSame,
                isDown: info.reachable == false,
                palette: palette
            ) {
                Task { await store.connect(countryCode: country.code, providerId: info.id, serverId: nil) }
            }
            .help("Connect to \(country.name) using \(info.name) only")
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
        VStack(alignment: .leading, spacing: 8) {
            providerRoutingSection

            VStack(alignment: .leading, spacing: 2) {
                sectionLabel("Servers")

                if store.loadingServersFor.contains(code) {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.mini)
                        Text("Measuring latency...")
                            .font(.system(size: 10.5))
                            .foregroundColor(palette.textMuted)
                    }
                    .padding(.vertical, 6)
                } else if !servers.isEmpty {
                    ForEach(servers.prefix(8)) { server in
                        ServerRow(server: server, palette: palette) {
                            Task {
                                await store.connect(
                                    countryCode: country.code,
                                    providerId: server.provider,
                                    serverId: server.id
                                )
                            }
                        }
                    }
                } else {
                    Text("No individual servers returned")
                        .font(.system(size: 10.5))
                        .foregroundColor(palette.textMuted)
                        .padding(.vertical, 5)
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.top, 6)
        .padding(.bottom, 8)
        .padding(.leading, 28)
    }
}

private struct ServerRow: View {
    let server: ServerInfo
    let palette: FreeVPNPalette
    let action: () -> Void
    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Circle()
                    .fill(palette.providerTint(server.provider))
                    .frame(width: 6, height: 6)

                VStack(alignment: .leading, spacing: 1) {
                    Text(server.location.isEmpty ? server.hostname : server.location)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(palette.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text("\(server.providerName) · \(server.proto.uppercased()) \(String(server.port))")
                        .font(.system(size: 9.5))
                        .foregroundColor(palette.textMuted)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                if server.reachable == false {
                    Text("down")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(palette.danger)
                } else if let ping = server.measuredPingMs ?? server.pingMs, ping > 0 {
                    Text("\(ping) ms")
                        .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                        .foregroundColor(server.measuredPingMs != nil ? palette.latencyTint(ping) : palette.textSecondary)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(isHovering ? palette.cardElevated : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
        .help(serverHelp)
    }

    private var serverHelp: String {
        var lines = [server.hostname]
        if let speed = server.speedMbps, speed > 0 {
            lines.append(String(format: "%.0f Mbps", speed))
        }
        return "Connect to this server\n" + lines.filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

/// One option in the per-country provider routing row.
private enum RouteChoice: Identifiable {
    case auto(CountryProviderInfo?)
    case provider(CountryProviderInfo)

    var id: String {
        switch self {
        case .auto: return "__auto__"
        case .provider(let info): return info.id
        }
    }
}

private struct RoutePill: View {
    let title: String
    let subtitle: String?
    let pingMs: Int?
    let icon: String?
    let tint: Color
    let isActive: Bool
    let isDown: Bool
    let palette: FreeVPNPalette
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundColor(tint)
                        .frame(width: 8)
                } else {
                    Circle()
                        .fill(tint)
                        .frame(width: 6, height: 6)
                        .frame(width: 8)
                }
                VStack(alignment: .leading, spacing: 0) {
                    Text(title)
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundColor(palette.textPrimary)
                        .lineLimit(1)
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 9))
                            .foregroundColor(palette.textMuted)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 2)
                if isDown {
                    Text("down")
                        .font(.system(size: 9.5, weight: .medium))
                        .foregroundColor(palette.danger)
                } else if let pingMs {
                    Text("\(pingMs) ms")
                        .font(.system(size: 10, weight: .medium).monospacedDigit())
                        .foregroundColor(palette.latencyTint(pingMs))
                        .fixedSize()
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 5)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 7)
                    .fill(isActive ? palette.emerald.opacity(0.12) : palette.cardElevated.opacity(0.7))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7)
                    .stroke(isActive ? palette.emerald.opacity(0.6) : Color.clear, lineWidth: 1)
            )
            .opacity(isDown ? 0.6 : 1)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
