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
            HStack(spacing: 6) {
                Text("Locations")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(palette.textPrimary)
                Spacer(minLength: 6)
                providerMenu
            }
            searchBar
            countryList
        }
        .padding(12)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    private var searchBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 11.5))
                .foregroundColor(palette.textMuted)

            if store.isPreviewMode {
                Text(store.searchText.isEmpty ? "Search countries or cities" : store.searchText)
                    .font(.system(size: 12.5))
                    .foregroundColor(store.searchText.isEmpty ? palette.textMuted : palette.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                TextField("Search countries or cities", text: $store.searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5))
                    .foregroundColor(palette.textPrimary)
            }

            if !store.searchText.isEmpty {
                Button {
                    store.searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 11.5))
                        .foregroundColor(palette.textMuted)
                }
                .buttonStyle(.plain)
                .help("Clear search")
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 7)
        .background(palette.cardElevated)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    private var selectedProviderTitle: String {
        guard let pid = store.selectedProviderId, !pid.isEmpty else { return "Fastest" }
        return CountryFilter.providerDisplayName(id: pid, providers: store.providers)
    }

    /// One menu replaces the row of provider pills: Fastest (auto) or a pinned provider.
    @ViewBuilder
    private var providerMenu: some View {
        let label = HStack(spacing: 4) {
            if store.selectedProviderId == nil {
                Image(systemName: "bolt.fill")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundColor(palette.emerald)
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
        .padding(.vertical, 5)
        .background(palette.cardElevated)
        .clipShape(Capsule())
        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
        .contentShape(Capsule())

        if store.isPreviewMode {
            label
        } else {
            Menu {
                Button {
                    store.selectProvider(nil)
                } label: {
                    Label("Fastest (Auto)", systemImage: store.selectedProviderId == nil ? "checkmark" : "bolt.fill")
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
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Choose which provider to connect through")
        }
    }

    @ViewBuilder
    private var countryList: some View {
        let sections = store.groupedCountries
        let content = LazyVStack(alignment: .leading, spacing: 2) {
            if sections.isEmpty {
                Text(store.countries.isEmpty ? "Loading locations..." : "No matching locations")
                    .font(.system(size: 11))
                    .foregroundColor(palette.textMuted)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 24)
            } else {
                ForEach(sections) { section in
                    VStack(alignment: .leading, spacing: 2) {
                        SectionHeader(title: section.group.rawValue, palette: palette)

                        ForEach(section.countries) { country in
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

        if store.isPreviewMode {
            Color.clear
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .overlay(alignment: .topLeading) {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(sections) { section in
                            VStack(alignment: .leading, spacing: 2) {
                                SectionHeader(title: section.group.rawValue, palette: palette)

                                ForEach(section.countries) { country in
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
                .clipped()
        } else {
            ScrollView(.vertical, showsIndicators: true) {
                content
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

    @State private var isHovering = false

    private var cityLine: String {
        if isConnectedCountry {
            return "Connected"
        }
        let cities = country.citiesSummary(limit: 3)
        if !cities.isEmpty {
            return cities
        }
        return country.servers == 1 ? "1 server" : "\(country.servers) servers"
    }

    private func pingColor(_ ping: Int) -> Color {
        if ping <= 60 { return palette.emerald }
        if ping <= 140 { return palette.amber }
        return palette.danger
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Button {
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
                                .font(.system(size: 13, weight: isConnectedCountry ? .semibold : .medium))
                                .foregroundColor(isConnectedCountry ? palette.emerald : palette.textPrimary)
                                .lineLimit(1)
                            HStack(spacing: 3) {
                                if isConnectedCountry {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 9.5))
                                        .foregroundColor(palette.emerald)
                                }
                                Text(cityLine)
                                    .font(.system(size: 11))
                                    .foregroundColor(isConnectedCountry ? palette.emerald : palette.textMuted)
                                    .lineLimit(1)
                            }
                            .help(country.cities.isEmpty ? "" : "Cities: \(country.cities.joined(separator: ", "))")
                        }

                        Spacer(minLength: 4)

                        if let ping = country.bestPingMs {
                            Text("\(ping) ms")
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundColor(pingColor(ping))
                                .help("Fastest server latency")
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Connect to \(country.name)")

                let fav = store.isFavorite(country.code)
                if fav || isHovering {
                    Button {
                        store.toggleFavorite(country.code)
                    } label: {
                        Image(systemName: fav ? "star.fill" : "star")
                            .font(.system(size: 11))
                            .foregroundColor(fav ? palette.amber : palette.textMuted)
                            .frame(width: 20, height: 24)
                    }
                    .buttonStyle(.plain)
                    .help(fav ? "Remove from favorites" : "Add to favorites")
                }

                Button {
                    Task { await store.toggleExpandedCountry(country.code, sectionId: sectionId) }
                } label: {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 20, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Choose a provider or server in \(country.name)")
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                isConnectedCountry
                    ? palette.emerald.opacity(0.10)
                    : (isHovering || isExpanded ? palette.cardElevated : Color.clear)
            )
            .clipShape(RoundedRectangle(cornerRadius: 8))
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

        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                Text("CONNECT THROUGH")
                    .font(.system(size: 8.5, weight: .bold))
                    .foregroundColor(palette.textMuted)
                Spacer(minLength: 4)
                Button {
                    Task { await store.loadServersIfNeeded(for: code, forceProbe: true) }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundColor(palette.textSecondary)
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
        .padding(.bottom, 2)
    }

    @ViewBuilder
    private func routeButton(_ choice: RouteChoice, autoActive: Bool, pinned: String?) -> some View {
        switch choice {
        case .auto(let fastest):
            let subtitle: String = {
                guard let fastest else { return "Lowest latency" }
                if let ping = fastest.bestPingMs {
                    return "\(fastest.name) \(ping)ms"
                }
                return fastest.name
            }()
            RoutePill(
                title: "Auto (Fastest)",
                subtitle: subtitle,
                pingMs: nil,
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
                subtitle: info.servers > 0 ? "\(info.servers) servers" : nil,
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
        VStack(spacing: 3) {
            providerRoutingSection

            if store.loadingServersFor.contains(code) {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text("Measuring latency...")
                        .font(.system(size: 10))
                        .foregroundColor(palette.textMuted)
                }
                .padding(.vertical, 6)
            } else if !servers.isEmpty {
                ForEach(servers.prefix(8)) { server in
                    Button {
                        Task {
                            await store.connect(
                                countryCode: country.code,
                                providerId: server.provider,
                                serverId: server.id
                            )
                        }
                    } label: {
                        HStack(spacing: 6) {
                            let tint = palette.providerTint(server.provider)
                            Circle()
                                .fill(tint)
                                .frame(width: 5, height: 5)

                            VStack(alignment: .leading, spacing: 1) {
                                Text(server.location.isEmpty ? server.hostname : server.location)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundColor(palette.textPrimary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)

                                Text(
                                    [
                                        server.location.isEmpty ? "" : server.hostname,
                                        server.providerName,
                                        "\(server.proto.uppercased()):\(String(server.port))",
                                    ]
                                    .filter { !$0.isEmpty }
                                    .joined(separator: " · ")
                                )
                                    .font(.system(size: 9))
                                    .foregroundColor(palette.textMuted)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }

                            Spacer(minLength: 4)

                            if server.reachable == false {
                                Text("down")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundColor(palette.danger)
                            } else if let ping = server.measuredPingMs ?? server.pingMs, ping > 0 {
                                Text("\(ping)ms")
                                    .font(.system(size: 9.5).monospacedDigit())
                                    .foregroundColor(server.measuredPingMs != nil ? latencyColor(ping) : palette.textSecondary)
                            }
                            if let speed = server.speedMbps, speed > 0 {
                                Text(String(format: "%.0fM", speed))
                                    .font(.system(size: 9.5, weight: .semibold).monospacedDigit())
                                    .foregroundColor(palette.emerald)
                            }
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(palette.cardElevated.opacity(0.6))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                    .buttonStyle(.plain)
                }
            } else {
                Text("No individual servers returned")
                    .font(.system(size: 10))
                    .foregroundColor(palette.textMuted)
                    .padding(.vertical, 5)
            }
        }
        .padding(.leading, 18)
        .padding(.trailing, 4)
        .padding(.top, 3)
        .padding(.bottom, 4)
    }

    private func latencyColor(_ ping: Int) -> Color {
        if ping <= 60 { return palette.emerald }
        if ping <= 140 { return palette.amber }
        return palette.danger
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

    private var pingColor: Color {
        guard let pingMs else { return palette.textMuted }
        if pingMs <= 60 { return palette.emerald }
        if pingMs <= 140 { return palette.amber }
        return palette.danger
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(tint)
                }
                VStack(alignment: .leading, spacing: 0) {
                    Text(title)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(isActive ? tint : palette.textPrimary)
                        .lineLimit(1)
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 8.5))
                            .foregroundColor(palette.textMuted)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 2)
                if isDown {
                    Text("down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundColor(palette.danger)
                } else if let pingMs {
                    Text("\(pingMs)ms")
                        .font(.system(size: 9.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(pingColor)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(isActive ? tint.opacity(0.14) : palette.cardElevated.opacity(0.6))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .stroke(isActive ? tint.opacity(0.8) : palette.hairline, lineWidth: 1)
            )
            .opacity(isDown ? 0.65 : 1)
        }
        .buttonStyle(.plain)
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
