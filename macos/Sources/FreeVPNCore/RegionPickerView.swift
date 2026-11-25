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
                title: totalServers > 0 ? "All \(totalServers)" : "All",
                isSelected: store.selectedProviderId == nil,
                tint: palette.emerald,
                palette: palette
            ) {
                store.selectProvider(nil)
            }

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
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 10, weight: .semibold))
                .lineLimit(1)
                .fixedSize()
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

                            HStack(spacing: 4) {
                                ForEach(country.providers.prefix(3), id: \.self) { pid in
                                    let tint = palette.providerTint(pid)
                                    Text(CountryFilter.providerDisplayName(id: pid, providers: store.providers))
                                        .font(.system(size: 8.5, weight: .semibold))
                                        .foregroundColor(tint)
                                        .padding(.horizontal, 4)
                                        .padding(.vertical, 1)
                                        .background(tint.opacity(0.12))
                                        .clipShape(RoundedRectangle(cornerRadius: 3))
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
                .help("Show servers in \(country.name)")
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

    @ViewBuilder
    private var expandedServerList: some View {
        let code = country.code.uppercased()
        let rawServers = store.serversByCountry[code] ?? []
        let servers: [ServerInfo] = {
            if let pid = store.selectedProviderId, !pid.isEmpty {
                return rawServers.filter { $0.provider.caseInsensitiveCompare(pid) == .orderedSame }
            }
            return rawServers
        }()
        VStack(spacing: 3) {
            if store.loadingServersFor.contains(code) {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.mini)
                    Text("Loading servers...")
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
                                Text(server.city.isEmpty ? server.hostname : "\(server.city) · \(server.hostname)")
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundColor(palette.textPrimary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)

                                Text("\(server.providerName) · \(server.proto.uppercased()):\(String(server.port))")
                                    .font(.system(size: 9))
                                    .foregroundColor(palette.textMuted)
                            }

                            Spacer(minLength: 4)

                            if let ping = server.pingMs, ping > 0 {
                                Text("\(ping)ms")
                                    .font(.system(size: 9.5).monospacedDigit())
                                    .foregroundColor(palette.textSecondary)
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
