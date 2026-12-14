import XCTest
@testable import FreeVPNCore

final class CountryHelpersTests: XCTestCase {
    func testFlagConversion() {
        XCTAssertEqual(FlagHelper.flag(for: "US"), "🇺🇸")
        XCTAssertEqual(FlagHelper.flag(for: "jp"), "🇯🇵")
        XCTAssertEqual(FlagHelper.flag(for: " gb "), "🇬🇧")
        XCTAssertEqual(FlagHelper.flag(for: ""), "🌐")
        XCTAssertEqual(FlagHelper.flag(for: "USA"), "🌐")
        XCTAssertEqual(FlagHelper.flag(for: "12"), "🌐")
    }

    func testRegionNormalization() {
        XCTAssertEqual(RegionGroup.normalize("Americas"), .americas)
        XCTAssertEqual(RegionGroup.normalize("North America"), .americas)
        XCTAssertEqual(RegionGroup.normalize("Europe"), .europe)
        XCTAssertEqual(RegionGroup.normalize("Asia-Pacific"), .asiaPacific)
        XCTAssertEqual(RegionGroup.normalize("Middle East & Africa"), .middleEastAfrica)
        XCTAssertEqual(RegionGroup.normalize("Antarctica"), .other)
    }

    func testHomeServerProviderName() {
        XCTAssertEqual(CountryFilter.providerDisplayName(id: "home", providers: []), "Home Server")
        XCTAssertEqual(CountryFilter.providerDisplayName(id: "HOME", providers: []), "Home Server")
        XCTAssertEqual(FlagHelper.flag(for: "KH"), "🇰🇭")
        XCTAssertEqual(RegionGroup.normalize("Asia-Pacific"), .asiaPacific)
    }

    func testFilteringAndGrouping() {
        let providers = [
            ProviderInfo(id: "vpngate", name: "VPNGate"),
            ProviderInfo(id: "riseup", name: "RiseupVPN"),
            ProviderInfo(id: "coop", name: "CoopVPN"),
        ]
        let countries = [
            CountryInfo(code: "US", name: "United States", region: "Americas", servers: 40, providers: ["vpngate", "riseup"]),
            CountryInfo(code: "JP", name: "Japan", region: "Asia-Pacific", servers: 35, providers: ["vpngate"]),
            CountryInfo(code: "NL", name: "Netherlands", region: "Europe", servers: 12, providers: ["coop", "riseup"]),
        ]

        // Filter by provider
        let riseupOnly = CountryFilter.filter(countries: countries, searchQuery: "", selectedProviderId: "riseup", providers: providers)
        XCTAssertEqual(riseupOnly.map(\.code), ["US", "NL"])

        // Search by code
        let byCode = CountryFilter.filter(countries: countries, searchQuery: "jp", selectedProviderId: nil, providers: providers)
        XCTAssertEqual(byCode.map(\.code), ["JP"])

        // Search by provider display name
        let byProviderName = CountryFilter.filter(countries: countries, searchQuery: "coopvpn", selectedProviderId: nil, providers: providers)
        XCTAssertEqual(byProviderName.map(\.code), ["NL"])

        // Group with favorites
        let grouped = CountryFilter.groupByRegion(countries: countries, favoriteCodes: ["NL"])
        // NL moves into Favorites and leaves Europe, so it is listed once.
        XCTAssertEqual(grouped.map(\.group), [.favorites, .americas, .asiaPacific])
        XCTAssertEqual(grouped.first?.countries.map(\.code), ["NL"])
        XCTAssertEqual(grouped.flatMap { $0.countries.map(\.code) }.filter { $0 == "NL" }.count, 1)
    }

    func testFormattingHelpers() {
        XCTAssertEqual(ByteFormatting.formatRate(512), "512 B/s")
        XCTAssertEqual(ByteFormatting.formatRate(2_048), "2.0 KB/s")
        XCTAssertEqual(ByteFormatting.formatRate(2_621_440), "2.50 MB/s")
        XCTAssertEqual(ByteFormatting.formatCompactRate(1_572_864), "1.5M")
        XCTAssertEqual(ByteFormatting.formatTotalBytes(1_073_741_824), "1.00 GB")
        XCTAssertEqual(ByteFormatting.formatDuration(seconds: 3661), "01:01:01")
    }
}
