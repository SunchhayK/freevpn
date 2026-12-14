import Foundation

// MARK: - Failure-State Preview Fixtures
//
// `status`, `phase` and `reconnectState` are only settable inside
// VPNStore.swift, so these fixtures reach failure states the way the app does:
// a canned CLI answers each command and the store runs its normal code paths.

/// Answers `us-proxy vpn …` with canned JSON, keyed by subcommand
/// ("status", "start", "providers", "countries", "helper").
private final class PreviewFixtureCLI: CLIExecuting, @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [String: Data] = [:]

    func set(_ command: String, json: String) {
        lock.withLock { responses[command] = Data(json.utf8) }
    }

    func set<T: Encodable>(_ command: String, value: T) {
        let data = (try? JSONEncoder().encode(value)) ?? Data()
        lock.withLock { responses[command] = data }
    }

    func execute(arguments: [String]) async throws -> CLIOutput {
        let command = arguments.count > 1 ? arguments[1] : ""
        let data = lock.withLock { responses[command] }
        guard let data else {
            return CLIOutput(exitCode: 0, stdout: Data(#"{"ok": false, "error": "unsupported"}"#.utf8), stderr: Data())
        }
        return CLIOutput(exitCode: 0, stdout: data, stderr: Data())
    }
}

/// Every command fails the way a missing CLI does.
private struct PreviewMissingCLI: CLIExecuting {
    let path: String

    func execute(arguments: [String]) async throws -> CLIOutput {
        throw CLIError.executableNotFound(path)
    }
}

public extension VPNStore {
    /// The tunnel is down and the firewall still blocks traffic: the user is
    /// offline until they reconnect or restore the network.
    static func previewKillSwitchBlocked() async -> VPNStore {
        let (store, cli) = await fixtureStore(suite: "killswitch")
        cli.set("status", json: downStatusJSON(firewall: true))
        await store.refreshStatus(checkEgress: false)
        return store
    }

    /// Auto-reconnect used up its attempts after a drop. With the kill switch
    /// on, the firewall is still armed, as it is in the app.
    static func previewReconnectFailed(killSwitch: Bool = true) async -> VPNStore {
        let (store, cli) = await fixtureStore(suite: "reconnect-failed")
        store.killSwitchEnabled = killSwitch
        store.settings.autoReconnectEnabled = true

        // The first poll adopts a running tunnel; the next one sees it gone.
        cli.set("status", json: upStatusJSON)
        await store.refreshStatus(checkEgress: false)
        cli.set("status", json: downStatusJSON(firewall: killSwitch))
        cli.set("start", json: """
        {"ok": false, "running": false, "country": "US", "firewall": \(killSwitch), "error": "No reachable servers in United States."}
        """)
        await store.refreshStatus(checkEgress: false)

        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            if case .failed = store.reconnectState { break }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return store
    }

    /// The tunnel dropped and auto-reconnect waits before its first attempt.
    static func previewReconnecting() async -> VPNStore {
        let (store, cli) = await fixtureStore(suite: "reconnecting", sleeper: { _ in
            try await Task.sleep(for: .seconds(3600))
        })
        store.settings.autoReconnectEnabled = true
        cli.set("status", json: upStatusJSON)
        await store.refreshStatus(checkEgress: false)
        cli.set("status", json: downStatusJSON(firewall: true))
        await store.refreshStatus(checkEgress: false)

        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            if case .waiting = store.reconnectState { break }
            try? await Task.sleep(for: .milliseconds(5))
        }
        return store
    }

    /// A plain-English error after a failed connect.
    static func previewErrorAlert() async -> VPNStore {
        let (store, cli) = await fixtureStore(suite: "error")
        cli.set("status", json: downStatusJSON(firewall: false))
        await store.refreshStatus(checkEgress: false)
        store.selectCountry("JP")
        store.lastError = "Could not connect to Japan. None of its servers answered. Retry, or try another country."
        return store
    }

    /// The `us-proxy` CLI is not where the app looks for it, so every load fails.
    static func previewCLIMissing() async -> VPNStore {
        let suite = fixtureDefaults("cli-missing")
        let store = VPNStore(
            cli: PreviewMissingCLI(path: "/usr/local/bin/us-proxy"),
            defaults: suite,
            isPreviewMode: true
        )
        await store.loadInitialData()
        return store
    }

    // MARK: Helpers

    /// A disconnected store with the sample providers, countries and an
    /// installed helper, loaded through the fixture CLI.
    private static func fixtureStore(
        suite name: String,
        sleeper: @escaping Sleeper = { _ in }
    ) async -> (VPNStore, PreviewFixtureCLI) {
        let template = previewDisconnected()
        let cli = PreviewFixtureCLI()
        cli.set("providers", value: ProvidersResponse(ok: true, providers: template.providers))
        cli.set("countries", value: CountriesResponse(ok: true, countries: template.countries))
        cli.set("helper", value: HelperStatusResponse(ok: true, installed: true, upToDate: true, version: "4"))

        let store = VPNStore(
            cli: cli,
            defaults: fixtureDefaults(name),
            isPreviewMode: true,
            sleeper: sleeper
        )
        await store.fetchProviders()
        await store.fetchCountries()
        await store.fetchHelperStatus()
        store.killSwitchEnabled = true
        store.selectCountry("US")
        return (store, cli)
    }

    /// A fresh defaults suite per fixture, so favorites and settings written
    /// by one render never leak into the next.
    private static func fixtureDefaults(_ name: String) -> UserDefaults {
        let suiteName = "com.usproxy.freevpn.preview.\(name)"
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        defaults.removePersistentDomain(forName: suiteName)
        return defaults
    }

    private static var upStatusJSON: String {
        """
        {
          "ok": true, "running": true, "pid": 48219,
          "country": "US", "country_name": "United States",
          "provider": "vpngate", "provider_name": "VPNGate",
          "server": "198.51.100.42:1194", "ip": "198.51.100.42",
          "city": "Ashburn", "region": "Virginia",
          "firewall": true, "connected_at": \(Date().timeIntervalSince1970 - 600)
        }
        """
    }

    private static func downStatusJSON(firewall: Bool) -> String {
        """
        {"ok": true, "running": false, "country": "US", "country_name": "United States", "firewall": \(firewall)}
        """
    }
}
