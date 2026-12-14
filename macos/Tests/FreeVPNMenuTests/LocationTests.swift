import Foundation
import XCTest
@testable import FreeVPNCore

/// Answers `vpn countries|status|start|list` with city / area data.
private final class LocationCLI: CLIExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var running = false

    func execute(arguments: [String]) async throws -> CLIOutput {
        CLIOutput(exitCode: 0, stdout: Data(respond(arguments).utf8), stderr: Data())
    }

    private func respond(_ args: [String]) -> String {
        lock.lock()
        defer { lock.unlock() }
        guard args.count >= 2 else { return #"{"ok":false}"# }
        switch args[1] {
        case "providers":
            return #"{"ok":true,"providers":[]}"#
        case "countries":
            return """
            {"ok": true, "countries": [
              {"code": "JP", "name": "Japan", "region": "Asia-Pacific", "servers": 9,
               "providers": ["vpngate"], "cities": ["Tokyo", "Osaka", "Sapporo", "Fukuoka"]},
              {"code": "US", "name": "United States", "region": "Americas", "servers": 4,
               "providers": ["riseup"], "cities": []}
            ]}
            """
        case "list":
            return """
            {"ok": true, "country": "JP", "country_name": "Japan", "servers": [
              {"id": "vg-1", "provider": "vpngate", "provider_name": "VPNGate", "hostname": "public-vpn-1",
               "ip": "203.0.113.9", "port": 1194, "proto": "udp", "country_code": "JP",
               "country_name": "Japan", "city": "Osaka", "region": "Osaka"}
            ]}
            """
        case "start", "status":
            if args[1] == "start" { running = true }
            guard running else { return #"{"ok": true, "running": false}"# }
            return """
            {"ok": true, "running": true, "pid": 42, "country": "JP", "country_name": "Japan",
             "provider": "vpngate", "provider_name": "VPNGate", "server": "203.0.113.9",
             "ip": "198.51.100.7", "city": "Tokyo", "region": "Tokyo",
             "server_city": "Osaka", "server_region": "Osaka", "egress": "US"}
            """
        default:
            return #"{"ok": true}"#
        }
    }
}

final class LocationModelTests: XCTestCase {
    func testPlaceFormatterJoinsAndDropsRepeats() {
        XCTAssertEqual(PlaceFormatter.format(["Seattle", "Washington"]), "Seattle, Washington")
        XCTAssertEqual(PlaceFormatter.format(["Singapore", "singapore", ""]), "Singapore")
        XCTAssertEqual(PlaceFormatter.format(["", "  "]), "")
        XCTAssertEqual(PlaceFormatter.summary(["Tokyo", "Osaka", "Sapporo", "Fukuoka"], limit: 2), "Tokyo, Osaka +2")
        XCTAssertEqual(PlaceFormatter.summary([]), "")
    }

    func testServerAndCountryDecodeCityAndArea() throws {
        let server = try JSONDecoder().decode(ServerInfo.self, from: Data("""
        {"id": "riseup:a", "city": "Seattle", "region": "Washington", "country_code": "US"}
        """.utf8))
        XCTAssertEqual(server.region, "Washington")
        XCTAssertEqual(server.location, "Seattle, Washington")

        let legacy = try JSONDecoder().decode(ServerInfo.self, from: Data(#"{"id": "vg"}"#.utf8))
        XCTAssertEqual(legacy.location, "")

        let countries = try JSONDecoder().decode(CountriesResponse.self, from: Data("""
        {"ok": true, "countries": [{"code": "US", "name": "United States", "servers": 3,
          "cities": ["Seattle", "Miami"],
          "provider_details": [{"id": "riseup", "name": "RiseupVPN", "cities": ["Seattle"]}]}]}
        """.utf8))
        let us = countries.countries[0]
        XCTAssertEqual(us.cities, ["Seattle", "Miami"])
        XCTAssertEqual(us.citiesSummary(), "Seattle, Miami")
        XCTAssertEqual(us.providerDetails[0].cities, ["Seattle"])
        // Fresh latency keeps the known cities.
        XCTAssertEqual(us.withProviderLatency([CountryProviderInfo(id: "riseup", name: "RiseupVPN")]).cities, us.cities)
    }

    func testStatusPrefersExitThenRelayLocation() throws {
        let exit = try JSONDecoder().decode(VPNStatusResponse.self, from: Data("""
        {"ok": true, "running": true, "city": "Seattle", "region": "Washington",
         "server_city": "Portland", "server_region": "Oregon"}
        """.utf8))
        XCTAssertEqual(exit.location, "Seattle, Washington")
        XCTAssertEqual(exit.locationSource, "egress")
        XCTAssertEqual(exit.serverLocation, "Portland, Oregon")

        let relayOnly = try JSONDecoder().decode(VPNStatusResponse.self, from: Data("""
        {"ok": true, "running": true, "server_city": "Amsterdam", "server_region": "North Holland"}
        """.utf8))
        XCTAssertEqual(relayOnly.location, "Amsterdam, North Holland")
        XCTAssertEqual(relayOnly.locationSource, "server")

        let sent = try JSONDecoder().decode(VPNStatusResponse.self, from: Data("""
        {"ok": true, "running": true, "location": "Phnom Penh", "location_source": "egress"}
        """.utf8))
        XCTAssertEqual(sent.location, "Phnom Penh")

        let stopped = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "running": false, "city": "Old"}"#.utf8))
        XCTAssertEqual(stopped.location, "")
        try DecodeChecker.validate(kind: .status, data: Data(#"{"ok": true, "region": "Tokyo"}"#.utf8))
    }

    func testFastPollKeepsKnownLocation() {
        let previous = VPNStatusResponse(running: true, pid: 7, ip: "198.51.100.1", city: "Tokyo", region: "Tokyo")
        let merged = VPNStatusResponse(running: true, pid: 7).preservingDetails(from: previous)
        XCTAssertEqual(merged.city, "Tokyo")
        XCTAssertEqual(merged.region, "Tokyo")
        XCTAssertEqual(merged.location, "Tokyo")
        XCTAssertEqual(merged.locationSource, "egress")
    }

    func testSessionsRecordLocationAndOldEntriesStillDecode() throws {
        let snap = TunnelSnapshot(countryCode: "us", countryName: "United States", location: "Seattle, Washington")
        XCTAssertEqual(snap.placeLabel, "Seattle, Washington, United States (US)")
        let session = ActiveSession(snapshot: snap, startedAt: Date(timeIntervalSince1970: 0))
            .finished(at: Date(timeIntervalSince1970: 60), reason: .user)
        XCTAssertEqual(session.location, "Seattle, Washington")

        let encoded = try JSONEncoder().encode(session)
        XCTAssertEqual(try JSONDecoder().decode(ConnectionSession.self, from: encoded).location, "Seattle, Washington")

        var legacy = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        legacy.removeValue(forKey: "location")
        let old = try JSONDecoder().decode(ConnectionSession.self, from: JSONSerialization.data(withJSONObject: legacy))
        XCTAssertNil(old.location)
    }

    func testSearchMatchesCities() {
        let countries = [
            CountryInfo(code: "JP", name: "Japan", region: "Asia-Pacific", servers: 3, cities: ["Tokyo"]),
            CountryInfo(code: "US", name: "United States", region: "Americas", servers: 3, cities: ["Seattle"]),
        ]
        let found = CountryFilter.filter(countries: countries, searchQuery: "seat", selectedProviderId: nil)
        XCTAssertEqual(found.map(\.code), ["US"])
    }
}

@MainActor
final class LocationStoreTests: XCTestCase {
    private func makeStore(_ cli: LocationCLI) -> VPNStore {
        let suite = "com.usproxy.freevpn.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        return VPNStore(cli: cli, defaults: defaults, isPreviewMode: true)
    }

    func testHeroLineShowsCitiesThenExit() async {
        let cli = LocationCLI()
        let store = makeStore(cli)
        await store.loadInitialData()
        store.selectCountry("JP")

        let before = store.activeLocationLine
        XCTAssertEqual(before?.text, "Tokyo, Osaka, Sapporo +1")
        XCTAssertEqual(before?.kind, .cities)

        await store.connect(countryCode: "JP")
        XCTAssertTrue(store.status.running)
        XCTAssertEqual(store.activeLocationLine?.text, "Tokyo")
        XCTAssertEqual(store.activeLocationLine?.kind, .exit)
        XCTAssertEqual(store.status.serverLocation, "Osaka")
        XCTAssertFalse(store.activeLocationSubtitle.contains("Tokyo"))
    }
}
