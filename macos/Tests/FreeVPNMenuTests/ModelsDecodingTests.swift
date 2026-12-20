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

    func testTunnelStateMarksARelayThatIsReconnecting() throws {
        func status(_ extra: String) throws -> VPNStatusResponse {
            let json = """
            {"ok": true, "running": true, "pid": 7, "country": "JP", "egress": "UNKNOWN", "servers": []\(extra)}
            """
            return try JSONDecoder().decode(VPNStatusResponse.self, from: Data(json.utf8))
        }
        // An older CLI sends no tunnel_state: the pid alone still counts as connected.
        XCTAssertEqual(try status("").tunnelState, "")
        XCTAssertFalse(try status("").relayReconnecting)
        XCTAssertFalse(try status(", \"tunnel_state\": \"CONNECTED\"").relayReconnecting)
        XCTAssertTrue(try status(", \"tunnel_state\": \"RECONNECTING\"").relayReconnecting)
        XCTAssertTrue(try status(", \"tunnel_state\": \"WAIT\"").relayReconnecting)
        // A null or odd value cannot fail the decode.
        XCTAssertFalse(try status(", \"tunnel_state\": null").relayReconnecting)
        XCTAssertFalse(try status(", \"tunnel_state\": 3").relayReconnecting)
        // Nothing running is never "reconnecting", whatever the state says.
        let down = try JSONDecoder().decode(
            VPNStatusResponse.self,
            from: Data(#"{"ok": true, "running": false, "tunnel_state": "RECONNECTING", "servers": []}"#.utf8)
        )
        XCTAssertFalse(down.relayReconnecting)
        // The state rides along when a bare poll is merged over the last detailed one.
        let merged = try status(", \"tunnel_state\": \"RECONNECTING\"").preservingDetails(from: VPNStatusResponse(running: true, ip: "1.2.3.4"))
        XCTAssertTrue(merged.relayReconnecting)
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
        XCTAssertNil(stop.status, "an older CLI embeds no status")

        let embeddedJSON = Data("""
        {"ok": true, "stopped": true, "was_running": true, "firewall": false, "stop_reason": "stopped",
         "stopped_at": 1700000000.5, "error": null,
         "status": {"ok": true, "running": false, "pid": null, "country": "US", "egress": "DOWN",
                    "stop_reason": "stopped", "helper_installed": true}}
        """.utf8)
        let embedded = try JSONDecoder().decode(VPNStopResponse.self, from: embeddedJSON)
        XCTAssertTrue(embedded.ok)
        XCTAssertEqual(embedded.status?.running, false)
        XCTAssertEqual(embedded.status?.helperInstalled, true)

        // A status the app cannot read never fails the stop itself.
        let malformedJSON = Data("""
        {"ok": true, "stopped": true, "was_running": true, "firewall": false, "error": null, "status": "nope"}
        """.utf8)
        let malformed = try JSONDecoder().decode(VPNStopResponse.self, from: malformedJSON)
        XCTAssertTrue(malformed.stopped)
        XCTAssertNil(malformed.status)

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

    func testDecodeLatencyRoutingFieldsAndBackwardCompatibility() throws {
        let countriesJSON = Data("""
        {
          "ok": true,
          "countries": [
            {
              "code": "US", "name": "United States", "region": "Americas", "servers": 19,
              "providers": ["coopvpn", "riseup", "vpngate"], "best_ping_ms": 22, "best_speed_mbps": null,
              "provider_details": [
                {"id": "coopvpn", "name": "CoopVPN", "servers": 3, "best_ping_ms": 22, "measured_ping_ms": 22, "reachable": true, "best_speed_mbps": null},
                {"id": "riseup", "name": "RiseupVPN", "servers": 4, "best_ping_ms": 31, "measured_ping_ms": 31, "reachable": true, "best_speed_mbps": null},
                {"id": "vpngate", "name": "VPNGate", "servers": 12, "best_ping_ms": 58, "measured_ping_ms": null, "reachable": null, "best_speed_mbps": 120.5}
              ],
              "best_provider": "coopvpn",
              "latency_measured": true
            },
            {"code": "JP", "name": "Japan", "region": "Asia-Pacific", "servers": 5, "providers": ["vpngate"], "best_ping_ms": 95}
          ],
          "providers_queried": ["vpngate", "riseup", "coopvpn"],
          "provider_errors": {}
        }
        """.utf8)
        let countries = try JSONDecoder().decode(CountriesResponse.self, from: countriesJSON)
        let us = countries.countries[0]
        XCTAssertEqual(us.bestProvider, "coopvpn")
        XCTAssertTrue(us.latencyMeasured)
        XCTAssertEqual(us.providerDetails.map(\.id), ["coopvpn", "riseup", "vpngate"])
        XCTAssertEqual(us.providerDetails[0].measuredPingMs, 22)
        XCTAssertEqual(us.providerDetails[0].reachable, true)
        XCTAssertNil(us.providerDetails[2].measuredPingMs)
        XCTAssertNil(us.providerDetails[2].reachable)
        XCTAssertEqual(us.providerDetails[2].bestSpeedMbps, 120.5)
        let jp = countries.countries[1]
        XCTAssertEqual(jp.providerDetails, [])
        XCTAssertNil(jp.bestProvider)
        XCTAssertFalse(jp.latencyMeasured)

        let serversJSON = Data("""
        {
          "ok": true, "country": "US", "country_name": "United States",
          "providers": [{"id": "coopvpn", "name": "CoopVPN", "servers": 3, "best_ping_ms": 22, "measured_ping_ms": 22, "reachable": true}],
          "servers": [
            {"id": "coopvpn:1", "provider": "coopvpn", "provider_name": "CoopVPN", "hostname": "c1", "ip": "192.0.2.1",
             "port": 1194, "proto": "udp", "country_code": "US", "country_name": "United States",
             "ping_ms": 22, "measured_ping_ms": 22, "reachable": true},
            {"id": "vpngate:1", "provider": "vpngate", "provider_name": "VPNGate", "hostname": "v1", "ip": "203.0.113.1",
             "port": 1194, "proto": "udp", "country_code": "US", "country_name": "United States", "ping_ms": 58}
          ]
        }
        """.utf8)
        let servers = try JSONDecoder().decode(ServersResponse.self, from: serversJSON)
        XCTAssertEqual(servers.providers.first?.name, "CoopVPN")
        XCTAssertEqual(servers.servers[0].measuredPingMs, 22)
        XCTAssertEqual(servers.servers[0].reachable, true)
        XCTAssertNil(servers.servers[1].measuredPingMs)
        XCTAssertNil(servers.servers[1].reachable)

        let pinnedJSON = Data("""
        {"ok": true, "running": true, "provider": "riseup", "requested_provider": "riseup", "auto_provider": false}
        """.utf8)
        let pinned = try JSONDecoder().decode(VPNStatusResponse.self, from: pinnedJSON)
        XCTAssertEqual(pinned.requestedProvider, "riseup")
        XCTAssertFalse(pinned.autoProvider)

        let legacy = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "running": true, "provider": "vpngate"}"#.utf8))
        XCTAssertEqual(legacy.requestedProvider, "")
        XCTAssertTrue(legacy.autoProvider)
        let legacyPinned = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "requested_provider": "coopvpn"}"#.utf8))
        XCTAssertFalse(legacyPinned.autoProvider)

        let merged = VPNStatusResponse(running: true, pid: 7, ip: "", requestedProvider: "riseup", autoProvider: false)
            .preservingDetails(from: VPNStatusResponse(running: true, pid: 7, ip: "198.51.100.1"))
        XCTAssertEqual(merged.ip, "198.51.100.1")
        XCTAssertEqual(merged.requestedProvider, "riseup")
        XCTAssertFalse(merged.autoProvider)

        let refreshed = us.withProviderLatency([
            CountryProviderInfo(id: "riseup", name: "RiseupVPN", servers: 4, bestPingMs: 18, measuredPingMs: 18, reachable: true),
        ])
        XCTAssertEqual(refreshed.bestProvider, "riseup")
        XCTAssertEqual(refreshed.bestPingMs, 18)
        // Probed first; providers the probe did not return (a feed that failed
        // mid-probe) stay listed so a provider filter still finds the country.
        XCTAssertEqual(refreshed.providers, ["riseup", "coopvpn", "vpngate"])
    }

    /// One number written as 25.6 or "1194" (a state file from an older CLI,
    /// a hand-edited cache) used to fail the whole status decode, and the
    /// popover showed "The data couldn't be read because it isn't in the
    /// correct format." instead of the tunnel. Optional numbers are now read
    /// leniently; a value that is no number at all becomes nil.
    func testNumbersInAnyJSONShapeNeverFailTheWholeStatus() throws {
        let json = """
        {
          "ok": true,
          "running": true,
          "pid": 4242.0,
          "country": "JP",
          "ping_ms": 87.6,
          "measured_ping_ms": "91",
          "speed_mbps": "37.5",
          "connected_at": 1797497376,
          "bytes_in": 1.5e3,
          "bytes_out": -4,
          "servers": [{"ip": "219.100.37.109", "port": "443", "proto": "tcp"}],
          "helper_installed": null,
          "stop_reason": null,
          "stopped_at": null
        }
        """
        let status = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(json.utf8))
        XCTAssertTrue(status.running)
        XCTAssertEqual(status.pid, 4242)
        XCTAssertEqual(status.pingMs, 88)
        XCTAssertEqual(status.speedMbps, 37.5)
        XCTAssertEqual(status.connectedAt, 1_797_497_376)
        XCTAssertEqual(status.bytesIn, 1_500)
        XCTAssertEqual(status.bytesOut, 0)
        XCTAssertEqual(status.servers.first?.port, 443)
        XCTAssertNil(status.helperInstalled)
        XCTAssertEqual(status.stopReason, "")

        let junk = try JSONDecoder().decode(
            VPNStatusResponse.self,
            from: Data(#"{"ok": true, "running": true, "pid": "n/a", "ping_ms": {"x": 1}, "bytes_in": "lots"}"#.utf8)
        )
        XCTAssertTrue(junk.running)
        XCTAssertNil(junk.pid)
        XCTAssertNil(junk.pingMs)
        XCTAssertEqual(junk.bytesIn, 0)
    }

    func testListsSurviveFractionalCountsAndNullNames() throws {
        let countries = try JSONDecoder().decode(CountriesResponse.self, from: Data("""
        {"ok": true, "countries": [
          {"code": "JP", "name": null, "servers": 18.0, "best_ping_ms": 95.4,
           "provider_details": [{"id": "vpngate", "name": null, "servers": "12", "best_ping_ms": 95.4, "measured_ping_ms": 96.2}]}
        ]}
        """.utf8))
        XCTAssertEqual(countries.countries.first?.name, "JP")
        XCTAssertEqual(countries.countries.first?.servers, 18)
        XCTAssertEqual(countries.countries.first?.bestPingMs, 95)
        XCTAssertEqual(countries.countries.first?.providerDetails.first?.name, "vpngate")
        XCTAssertEqual(countries.countries.first?.providerDetails.first?.servers, 12)
        XCTAssertEqual(countries.countries.first?.providerDetails.first?.measuredPingMs, 96)

        let providers = try JSONDecoder().decode(ProvidersResponse.self, from: Data(#"""
        {"ok": true, "providers": [{"id": "riseup", "name": null, "server_count": 8.0, "country_count": null}]}
        """#.utf8))
        XCTAssertEqual(providers.providers.first?.name, "riseup")
        XCTAssertEqual(providers.providers.first?.serverCount, 8)

        let servers = try JSONDecoder().decode(ServersResponse.self, from: Data(#"""
        {"ok": true, "servers": [{"id": "s1", "port": "1194", "score": 9000.7, "ping_ms": 30.2, "sessions": null, "uptime": 3600.0, "speed_mbps": 90}]}
        """#.utf8))
        let server = try XCTUnwrap(servers.servers.first)
        XCTAssertEqual(server.port, 1194)
        XCTAssertEqual(server.score, 9001)
        XCTAssertEqual(server.pingMs, 30)
        XCTAssertEqual(server.sessions, 0)
        XCTAssertEqual(server.uptime, 3600)
        XCTAssertEqual(server.speedMbps, 90)

        let speed = try JSONDecoder().decode(SpeedTestResponse.self, from: Data(#"{"ok": true, "download_mbps": "12.5", "latency_ms": 30}"#.utf8))
        XCTAssertEqual(speed.downloadMbps, 12.5)
        XCTAssertEqual(speed.latencyMs, 30)
    }

    /// Double(Int.max) rounds up to 2^63, so a number at 2^63 passed the old
    /// bounds check and Int(_:) trapped: one odd value crashed the app.
    func testNumbersAtTheEdgeOfIntDecodeToNilInsteadOfCrashing() throws {
        for edge in ["9223372036854775808", "9223372036854775807.0", "9.3e18", "-9.3e18", "1e300"] {
            let status = try JSONDecoder().decode(
                VPNStatusResponse.self,
                from: Data(#"{"ok": true, "running": true, "pid": \#(edge), "ping_ms": \#(edge), "bytes_in": \#(edge)}"#.utf8)
            )
            XCTAssertNil(status.pid, edge)
            XCTAssertNil(status.pingMs, edge)
        }
        // Strings take the Double path: 2^64 and past clamp to the top.
        let top = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "running": true, "bytes_in": "18446744073709551616", "bytes_out": "1.8e19"}"#.utf8))
        XCTAssertEqual(top.bytesIn, UInt64.max)
        XCTAssertEqual(top.bytesOut, 18_000_000_000_000_000_000)
        let low = try JSONDecoder().decode(VPNStatusResponse.self, from: Data(#"{"ok": true, "running": true, "pid": -9223372036854775808.0}"#.utf8))
        XCTAssertEqual(low.pid, Int.min)
    }

    /// A connected_at far in the past (a corrupt state file) makes the
    /// elapsed time huge; the duration texts must not trap on it.
    @MainActor
    func testDurationTextsSurviveAbsurdIntervals() {
        for seconds in [1e300, -1e300, .infinity, -.infinity, .nan] {
            _ = ByteFormatting.formatDuration(seconds: seconds)
            _ = HistoryView.formatHours(seconds)
            _ = ElapsedText.humane(seconds)
        }
        XCTAssertEqual(ByteFormatting.formatDuration(seconds: -5), "00:00:00")
        XCTAssertEqual(ByteFormatting.formatDuration(seconds: 3_725), "01:02:05")
    }
}
