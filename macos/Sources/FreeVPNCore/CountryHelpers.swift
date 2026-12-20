import Foundation

public enum FlagHelper {
    /// Converts a 2-letter ISO 3166-1 alpha-2 country code into a regional indicator flag emoji.
    public static func flag(for countryCode: String) -> String {
        let trimmed = countryCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let scalars = Array(trimmed.unicodeScalars)
        guard scalars.count == 2 else { return "🌐" }

        let base: UInt32 = 0x1F1E6
        var result = String.UnicodeScalarView()
        for scalar in scalars {
            guard scalar.value >= 65 && scalar.value <= 90 else {
                return "🌐"
            }
            guard let regional = UnicodeScalar(base + (scalar.value - 65)) else {
                return "🌐"
            }
            result.append(regional)
        }
        return String(result)
    }
}

public enum RegionGroup: String, CaseIterable, Identifiable, Sendable {
    case favorites = "Favorites"
    case americas = "Americas"
    case europe = "Europe"
    case asiaPacific = "Asia-Pacific"
    case middleEastAfrica = "Middle East & Africa"
    case other = "Other"

    public var id: String { rawValue }

    public static func normalize(_ rawRegion: String) -> RegionGroup {
        let lowered = rawRegion.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch lowered {
        case "americas", "north america", "south america", "latin america", "central america":
            return .americas
        case "europe", "eu", "uk & europe":
            return .europe
        case "asia-pacific", "asia pacific", "asia", "oceania", "apac":
            return .asiaPacific
        case "middle east & africa", "middle east and africa", "middle east", "africa", "mea":
            return .middleEastAfrica
        default:
            return .other
        }
    }
}

public struct CountrySection: Identifiable, Equatable, Sendable {
    public var id: String { group.rawValue }
    public let group: RegionGroup
    public let countries: [CountryInfo]

    public init(group: RegionGroup, countries: [CountryInfo]) {
        self.group = group
        self.countries = countries
    }
}

public enum CountryFilter {
    public static func providerDisplayName(
        id: String,
        providers: [ProviderInfo]
    ) -> String {
        if let match = providers.first(where: { $0.id.caseInsensitiveCompare(id) == .orderedSame }) {
            return match.name
        }
        switch id.lowercased() {
        case "vpngate":
            return "VPNGate"
        case "vpngate_mirror", "vpngate-mirror":
            return "VPNGate Mirror"
        case "riseup", "riseupvpn":
            return "RiseupVPN"
        case "coop", "coopvpn":
            return "CoopVPN"
        case "vpnbook":
            return "VPNBook"
        case "home", "home_server", "home-server":
            return "Home Server"
        default:
            return id
        }
    }

    public static func filter(
        countries: [CountryInfo],
        searchQuery: String,
        selectedProviderId: String?,
        providers: [ProviderInfo] = []
    ) -> [CountryInfo] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let activeProvider = selectedProviderId?.trimmingCharacters(in: .whitespacesAndNewlines)

        return countries.filter { country in
            if let activeProvider, !activeProvider.isEmpty {
                let hasProvider = country.providers.contains {
                    $0.caseInsensitiveCompare(activeProvider) == .orderedSame
                }
                if !hasProvider {
                    return false
                }
            }

            if query.isEmpty {
                return true
            }

            if country.name.lowercased().contains(query) || country.code.lowercased().contains(query) {
                return true
            }
            if country.region.lowercased().contains(query) {
                return true
            }
            if country.cities.contains(where: { $0.lowercased().contains(query) }) {
                return true
            }
            return country.providers.contains { pid in
                pid.lowercased().contains(query)
                    || providerDisplayName(id: pid, providers: providers).lowercased().contains(query)
            }
        }
    }

    public static func groupByRegion(
        countries: [CountryInfo],
        favoriteCodes: Set<String>
    ) -> [CountrySection] {
        let normalizedFavorites = Set(favoriteCodes.map { $0.uppercased() })
        var buckets: [RegionGroup: [CountryInfo]] = [:]

        let favoritesList = countries.filter { normalizedFavorites.contains($0.code.uppercased()) }
        if !favoritesList.isEmpty {
            buckets[.favorites] = favoritesList.sorted { $0.name < $1.name }
        }

        // A favorite lives in Favorites only, so the list never shows it twice.
        for country in countries where !normalizedFavorites.contains(country.code.uppercased()) {
            let group = RegionGroup.normalize(country.region)
            buckets[group, default: []].append(country)
        }

        return RegionGroup.allCases.compactMap { group in
            guard let items = buckets[group], !items.isEmpty else { return nil }
            let sorted = items.sorted { lhs, rhs in
                if lhs.servers != rhs.servers {
                    return lhs.servers > rhs.servers
                }
                return lhs.name < rhs.name
            }
            return CountrySection(group: group, countries: sorted)
        }
    }
}

@MainActor
public final class FavoritesStore {
    private let defaults: UserDefaults
    private let key: String

    public init(
        defaults: UserDefaults = .standard,
        key: String = "com.usproxy.freevpn.favoriteCountries"
    ) {
        self.defaults = defaults
        self.key = key
    }

    public func load() -> Set<String> {
        let saved = defaults.stringArray(forKey: key) ?? []
        return Set(saved.map { $0.uppercased() })
    }

    public func save(_ codes: Set<String>) {
        defaults.set(Array(codes).sorted(), forKey: key)
    }
}

public enum ByteFormatting {
    public static func formatRate(_ bytesPerSecond: Double) -> String {
        let clamped = max(0, bytesPerSecond)
        if clamped < 1_024 {
            return String(format: "%.0f B/s", clamped)
        } else if clamped < 1_048_576 {
            return String(format: "%.1f KB/s", clamped / 1_024.0)
        } else {
            return String(format: "%.2f MB/s", clamped / 1_048_576.0)
        }
    }

    public static func formatCompactRate(_ bytesPerSecond: Double) -> String {
        let clamped = max(0, bytesPerSecond)
        if clamped < 1_024 {
            return String(format: "%.0fB", clamped)
        } else if clamped < 1_048_576 {
            return String(format: "%.0fK", clamped / 1_024.0)
        } else {
            return String(format: "%.1fM", clamped / 1_048_576.0)
        }
    }

    public static func formatTotalBytes(_ bytes: UInt64) -> String {
        let val = Double(bytes)
        if val < 1_024 {
            return "\(bytes) B"
        } else if val < 1_048_576 {
            return String(format: "%.1f KB", val / 1_024.0)
        } else if val < 1_073_741_824 {
            return String(format: "%.1f MB", val / 1_048_576.0)
        } else {
            return String(format: "%.2f GB", val / 1_073_741_824.0)
        }
    }

    public static func formatDuration(seconds: TimeInterval) -> String {
        let total = wholeSeconds(seconds)
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let secs = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, secs)
    }
}

/// Turns place names into "Seattle, Washington" text.
public enum PlaceFormatter {
    /// Joins non-empty parts, dropping repeats ("Singapore, Singapore" reads "Singapore").
    public static func format(_ parts: [String]) -> String {
        var seen: Set<String> = []
        var out: [String] = []
        for raw in parts {
            let text = raw.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
            guard !text.isEmpty else { continue }
            let key = text.lowercased()
            guard !seen.contains(key) else { continue }
            seen.insert(key)
            out.append(text)
        }
        return out.joined(separator: ", ")
    }

    /// "Tokyo, Osaka +2": the first `limit` names and how many more there are.
    public static func summary(_ names: [String], limit: Int = 3) -> String {
        let cleaned = names.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !cleaned.isEmpty else { return "" }
        let head = cleaned.prefix(max(1, limit)).joined(separator: ", ")
        let extra = cleaned.count - max(1, limit)
        return extra > 0 ? "\(head) +\(extra)" : head
    }
}

/// Whole seconds for a duration text, never negative. A corrupt
/// `connected_at` can make the interval absurd (or not a number), and
/// Int(_:) traps on any Double it cannot hold.
func wholeSeconds(_ interval: TimeInterval) -> Int {
    guard interval.isFinite, interval > 0 else { return 0 }
    // About 31,000 years: past any real session, far inside Int.
    return Int(min(interval, 1e12).rounded(.down))
}
