import XCTest
@testable import FreeVPNCore

final class ModelsDecodingTests: XCTestCase {
    func testDecodeProvidersResponse() throws {
        let json = """
        {
          "ok": true,
          "providers": [
            {
              "id": "vpngate",
              "name": "VPNGate",
              "description": "University academic relays",
              "requires_auth": false,
              "available": true,
              "server_count": 72,
              "country_count": 19,
              "error": null
            },
            {
              "id": "riseup",
              "name": "RiseupVPN",
              "description": "EIP gateways",
              "requires_auth": false,
              "available": false,
              "server_count": 0,
              "country_count": 0,
              "error": "timeout"
            }
          ]
        }
        """
        let data = Data(json.utf8)
        let decoded = try JSONDecoder().decode(ProvidersResponse.self, from: data)
        XCTAssertTrue(decoded.ok)
        XCTAssertEqual(decoded.providers.count, 2)
        XCTAssertEqual(decoded.providers[0].id, "vpngate")
        XCTAssertEqual(decoded.providers[0].serverCount, 72)
        XCTAssertEqual(decoded.providers[1].error, "timeout")
        XCTAssertFalse(decoded.providers[1].available)
        try DecodeChecker.validate(kind: .providers, data: data)
    }

    func testDecodeCountriesResponse() throws {
        let json = """
        {
          "ok": true,
          "countries": [
            {
              "code": "US",
              "name": "United States",
              "region": "Americas",
              "servers": 45,
              "providers": ["vpngate", "riseup"],
              "best_ping_ms": 24,
              "best_speed_mbps": 128.6
            }
          ],
          "providers_queried": ["vpngate", "riseup"],
          "provider_errors": {"coop": "rate limited"}
        }
        """
        let data = Data(json.utf8)
        let decoded = try JSONDecoder().decode(CountriesResponse.self, from: data)
        XCTAssertTrue(decoded.ok)
        XCTAssertEqual(decoded.countries.count, 1)
        XCTAssertEqual(decoded.countries[0].code, "US")
        XCTAssertEqual(decoded.countries[0].bestPingMs, 24)
        XCTAssertEqual(decoded.countries[0].bestSpeedMbps, 128.6)
        XCTAssertEqual(decoded.providerErrors["coop"], "rate limited")
        try DecodeChecker.validate(kind: .countries, data: data)
    }

    func testDecodeServersListResponse() throws {
        let json = """
        {
          "ok": true,
          "country": "JP",
          "country_name": "Japan",
          "servers": [
            {
              "id": "vg-jp-1",
              "provider": "vpngate",
              "provider_name": "VPNGate",
              "hostname": "public-vpn-100.opengw.net",
              "ip": "203.0.113.55",
              "port": 1194,
              "proto": "udp",
              "country_code": "JP",
              "country_name": "Japan",
              "city": "Tokyo",
              "score": 910000,
              "ping_ms": 14,
              "speed_mbps": 210.4,
              "sessions": 32,
              "uptime": 120000
            }
          ]
        }
        """
        let data = Data(json.utf8)
        let decoded = try JSONDecoder().decode(ServersResponse.self, from: data)
        XCTAssertEqual(decoded.country, "JP")
        XCTAssertEqual(decoded.servers.first?.city, "Tokyo")
        XCTAssertEqual(decoded.servers.first?.speedMbps, 210.4)
        try DecodeChecker.validate(kind: .list, data: data)
    }

    func testDecodeStatusConnectedAndDisconnected() throws {
        let connectedJSON = """
        {
          "ok": true,
          "running": true,
          "pid": 12345,
          "country": "US",
          "country_name": "United States",
          "provider": "vpngate",
          "provider_name": "VPNGate",
          "server": "198.51.100.10:1194",
          "remote": "198.51.100.10",
          "hostname": "vpn10.opengw.net",
          "ip": "198.51.100.10",
          "city": "Ashburn",
          "egress": "US",
          "firewall": true,
          "dns": "1.1.1.1",
          "tunnel_if": "utun5",
          "connected_at": 1700000000.0,
          "ping_ms": 31,
          "speed_mbps": 88.5,
          "bytes_in": 102400,
          "bytes_out": 20480,
          "servers": [
            {"ip": "198.51.100.10", "port": 1194, "proto": "udp", "hostname": "vpn10.opengw.net"}
          ],
          "started": true,
          "already_running": false,
          "helper_installed": true,
          "error": null
        }
        """
        let data = Data(connectedJSON.utf8)
        let status = try JSONDecoder().decode(VPNStatusResponse.self, from: data)
        XCTAssertTrue(status.running)
        XCTAssertEqual(status.pid, 12345)
        XCTAssertEqual(status.tunnelIf, "utun5")
        XCTAssertEqual(status.displayIP, "198.51.100.10")
        XCTAssertFalse(status.killSwitchBlocked)
        XCTAssertEqual(status.started, true)
        XCTAssertEqual(status.helperInstalled, true)
        try DecodeChecker.validate(kind: .status, data: data)

        let blockedJSON = """
        {
          "ok": true,
          "running": false,
          "pid": null,
          "egress": "DOWN",
          "ip": "198.51.100.10",
          "firewall": true,
          "bytes_in": 0,
          "bytes_out": 0,
          "servers": [],
          "error": null
        }
        """
        let blocked = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(blockedJSON.utf8))
        XCTAssertTrue(blocked.killSwitchBlocked)
        XCTAssertEqual(blocked.displayIP, "")
    }

    func testDecodeStopAndSpeedTestResponses() throws {
        let stopJSON = Data("""
        {"ok": true, "stopped": true, "was_running": true, "firewall": false, "error": null}
        """.utf8)
        let stop = try JSONDecoder().decode(VPNStopResponse.self, from: stopJSON)
        XCTAssertTrue(stop.stopped)
        XCTAssertTrue(stop.wasRunning)
        XCTAssertFalse(stop.firewall)
        try DecodeChecker.validate(kind: .stop, data: stopJSON)

        let speedJSON = Data("""
        {"ok": true, "download_mbps": 74.2, "latency_ms": 29.8, "ip": "198.51.100.42", "country_code": "US", "error": null}
        """.utf8)
        let speed = try JSONDecoder().decode(SpeedTestResponse.self, from: speedJSON)
        XCTAssertEqual(speed.downloadMbps, 74.2)
        XCTAssertEqual(speed.latencyMs, 29.8)
        XCTAssertEqual(speed.countryCode, "US")
        try DecodeChecker.validate(kind: .speedtest, data: speedJSON)
    }

    func testDecodeCheckerUnknownKindAndFileValidation() throws {
        XCTAssertThrowsError(try DecodeChecker.validate(kindName: "invalid_kind", filePath: "/tmp/nope.json"))

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("freevpn-decode-\(UUID().uuidString).json")
        try Data("{\"ok\":true,\"providers\":[]}".utf8).write(to: tempURL)
        defer { try? FileManager.default.removeItem(at: tempURL) }

        try DecodeChecker.validate(kindName: "providers", filePath: tempURL.path)
    }

    func testDecodeHelperStatusAndDecodeCheck() throws {
        let helperJSON = Data("""
        {
          "ok": true,
          "installed": true,
          "up_to_date": true,
          "version": "2.3.0",
          "helper_path": "/usr/local/libexec/us-proxy-helper",
          "sudoers_path": "/etc/sudoers.d/us-proxy",
          "error": null
        }
        """.utf8)
        let decoded = try JSONDecoder().decode(HelperStatusResponse.self, from: helperJSON)
        XCTAssertTrue(decoded.ok)
        XCTAssertTrue(decoded.installed)
        XCTAssertTrue(decoded.upToDate)
        XCTAssertEqual(decoded.version, "2.3.0")
        XCTAssertEqual(decoded.helperPath, "/usr/local/libexec/us-proxy-helper")
        XCTAssertEqual(decoded.sudoersPath, "/etc/sudoers.d/us-proxy")
        XCTAssertNil(decoded.error)
        try DecodeChecker.validate(kind: .helper, data: helperJSON)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("freevpn-helper-\(UUID().uuidString).json")
        try helperJSON.write(to: tempURL)
        defer { try? FileManager.default.removeItem(at: tempURL) }
        try DecodeChecker.validate(kindName: "helper", filePath: tempURL.path)
    }
}
