import SwiftUI

public struct RegionPickerView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    public var body: some View {
        VStack(spacing: 7) {
            searchBar
            providerFilterPills
            countryList
        }
        .padding(10)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 11))
        .overlay(
            RoundedRectangle(cornerRadius: 11)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    private var searchBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 11))
                .foregroundColor(palette.textMuted)

            if store.isPreviewMode {
                Text(store.searchText.isEmpty ? "Search country, code, or provider..." : store.searchText)
                    .font(.system(size: 11.5))
                    .foregroundColor(store.searchText.isEmpty ? palette.textMuted : palette.textPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                TextField("Search country, code, or provider...", text: $store.searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11.5))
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
        .padding(.vertical, 5.5)
        .background(palette.cardElevated)
        .clipShape(RoundedRectangle(cornerRadius: 7))
        .overlay(
            RoundedRectangle(cornerRadius: 7)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    @ViewBuilder
    private var providerFilterPills: some View {
        let pillsRow = HStack(spacing: 5) {
            let totalServers = store.providers.reduce(0) { $0 + $1.serverCount }
            ProviderPillButton(
                title: totalServers > 0 ? "Auto \(totalServers)" : "Auto",
                isSelected: store.selectedProviderId == nil,
                tint: palette.emerald,
                palette: palette,
                icon: "bolt.fill"
            ) {
                store.selectProvider(nil)
            }
            .help("Auto: connect to the lowest-latency provider in each country")

            ForEach(store.providers) { provider in
                ProviderPillButton(
                    title: provider.serverCount > 0 ? "\(provider.name) \(provider.serverCount)" : provider.name,
                    isSelected: store.selectedProviderId == provider.id,
                    tint: palette.providerTint(provider.id),
                    palette: palette
                ) {
                    if store.selectedProviderId == provider.id {
                        store.selectProvider(nil)
                    } else {
                        store.selectProvider(provider.id)
                    }
                }
            }
        }

        if store.isPreviewMode {
            Color.clear
                .frame(height: 22)
                .frame(maxWidth: .infinity)
                .overlay(alignment: .leading) {
                    pillsRow
                }
                .clipped()
        } else {
            ScrollView(.horizontal, showsIndicators: false) {
                pillsRow
            }
        }
    }

    @ViewBuilder
    private var countryList: some View {
        let sections = store.groupedCountries
        let content = LazyVStack(alignment: .leading, spacing: 5) {
            if sections.isEmpty {
                Text(store.countries.isEmpty ? "Loading locations..." : "No matching locations")
                    .font(.system(size: 11))
                    .foregroundColor(palette.textMuted)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 24)
            } else {
                ForEach(sections) { section in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(section.group.rawValue.uppercased())
                            .font(.system(size: 9, weight: .bold))
                            .foregroundColor(palette.textMuted)
                            .padding(.horizontal, 4)
                            .padding(.top, 2)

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
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(sections) { section in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(section.group.rawValue.uppercased())
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundColor(palette.textMuted)
                                    .padding(.horizontal, 4)
                                    .padding(.top, 1)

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

private struct ProviderPillButton: View {
    let title: String
    let isSelected: Bool
    let tint: Color
    let palette: FreeVPNPalette
    var icon: String? = nil
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 3) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: 8.5, weight: .bold))
                }
                Text(title)
                    .font(.system(size: 10, weight: .semibold))
                    .lineLimit(1)
                    .fixedSize()
            }
                .foregroundColor(isSelected ? .white : palette.textSecondary)
                .padding(.horizontal, 7)
                .padding(.vertical, 3.5)
                .background(isSelected ? tint : palette.cardElevated)
                .clipShape(Capsule())
                .overlay(
                    Capsule().stroke(isSelected ? tint : palette.hairline, lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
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

    private var isSelectedCountry: Bool {
        store.activeCountryCode.caseInsensitiveCompare(country.code) == .orderedSame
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

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 7) {
                Button {
                    Task {
                        await store.connect(
                            countryCode: country.code,
                            providerId: store.selectedProviderId,
                            serverId: nil
                        )
                    }
                } label: {
                    HStack(spacing: 7) {
                        Text(FlagHelper.flag(for: country.code))
                            .font(.system(size: 15))

                        VStack(alignment: .leading, spacing: 1) {
                            HStack(spacing: 5) {
                                Text(country.name)
                                    .font(.system(size: 11.5, weight: isConnectedCountry ? .bold : .medium))
                                    .foregroundColor(isConnectedCountry ? palette.emerald : palette.textPrimary)
                                    .lineLimit(1)

                                Text("\(country.servers)")
                                    .font(.system(size: 9.5, weight: .semibold).monospacedDigit())
                                    .foregroundColor(palette.textMuted)
                            }

                            let cities = country.citiesSummary(limit: 3)
                            if !cities.isEmpty {
                                Label(cities, systemImage: "mappin.and.ellipse")
                                    .labelStyle(.titleAndIcon)
                                    .font(.system(size: 9.5))
                                    .foregroundColor(palette.textSecondary)
                                    .lineLimit(1)
                                    .help("Cities: \(country.cities.joined(separator: ", "))")
                            }

                            HStack(spacing: 4) {
                                // Ordered fastest first; the fastest provider gets an outline.
                                ForEach(country.providers.prefix(3), id: \.self) { pid in
                                    let tint = palette.providerTint(pid)
                                    let isFastest = country.bestProvider == pid
                                    Text(CountryFilter.providerDisplayName(id: pid, providers: store.providers))
                                        .font(.system(size: 8.5, weight: .semibold))
                                        .foregroundColor(tint)
                                        .padding(.horizontal, 4)
                                        .padding(.vertical, 1)
                                        .background(tint.opacity(0.12))
                                        .clipShape(RoundedRectangle(cornerRadius: 3))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 3)
                                                .stroke(isFastest ? tint.opacity(0.7) : Color.clear, lineWidth: 0.75)
                                        )
                                }
                            }
                        }

                        Spacer(minLength: 4)

                        if let ping = country.bestPingMs {
                            HStack(spacing: 3) {
                                SignalBarsView(pingMs: ping, palette: palette)
                                Text("\(ping)ms")
                                    .font(.system(size: 9.5).monospacedDigit())
                                    .foregroundColor(palette.textMuted)
                            }
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Button {
                    store.toggleFavorite(country.code)
                } label: {
                    let fav = store.isFavorite(country.code)
                    Image(systemName: fav ? "star.fill" : "star")
                        .font(.system(size: 10.5))
                        .foregroundColor(fav ? palette.amber : palette.textMuted)
                        .frame(width: 20, height: 20)
                }
                .buttonStyle(.plain)
                .help("Toggle favorite")

                Button {
                    Task { await store.toggleExpandedCountry(country.code, sectionId: sectionId) }
                } label: {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(palette.textSecondary)
                        .frame(width: 18, height: 20)
                }
                .buttonStyle(.plain)
                .help("Choose a provider or server in \(country.name)")
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 5)
            .background(
                isConnectedCountry
                    ? palette.emerald.opacity(0.10)
                    : (isSelectedCountry ? palette.cardElevated.opacity(0.75) : Color.clear)
            )
            .clipShape(RoundedRectangle(cornerRadius: 7))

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
                Text("PROVIDER ROUTING")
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

private struct SignalBarsView: View {
    let pingMs: Int
    let palette: FreeVPNPalette

    private var activeBars: Int {
        if pingMs <= 60 { return 3 }
        if pingMs <= 140 { return 2 }
        return 1
    }

    private var barColor: Color {
        if pingMs <= 60 { return palette.emerald }
        if pingMs <= 140 { return palette.amber }
        return palette.danger
    }

    var body: some View {
        HStack(alignment: .bottom, spacing: 1.5) {
            ForEach(1...3, id: \.self) { level in
                RoundedRectangle(cornerRadius: 1)
                    .fill(level <= activeBars ? barColor : palette.hairline)
                    .frame(width: 2.5, height: CGFloat(level * 3 + 2))
            }
        }
    }
}
