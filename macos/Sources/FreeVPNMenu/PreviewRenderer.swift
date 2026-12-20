import AppKit
import FreeVPNCore
import SwiftUI

enum PreviewRenderError: Error, LocalizedError {
    case imageRenderFailed(String)
    case pngEncodingFailed(String)
    case fixtureTimedOut

    var errorDescription: String? {
        switch self {
        case .imageRenderFailed(let name):
            return "ImageRenderer failed to produce CGImage for \(name)"
        case .pngEncodingFailed(let name):
            return "PNG encoding failed for \(name)"
        case .fixtureTimedOut:
            return "Preview fixture did not finish within 10 s"
        }
    }
}

/// Answers every command with empty output. Preview models are seeded directly.
private struct PreviewSilentCLI: CLIExecuting {
    func execute(arguments: [String]) async throws -> CLIOutput {
        CLIOutput(exitCode: 0, stdout: Data(), stderr: Data())
    }
}

@MainActor
private final class FixtureBox<Value> {
    var value: Value?
}

/// Fails `doctor --json` the way a crashing CLI does.
private struct PreviewFailingDoctorCLI: CLIExecuting {
    func execute(arguments: [String]) async throws -> CLIOutput {
        let stderr = """
        Traceback (most recent call last):
          File "us_proxy/commands/doctor_cmd.py", line 41, in run
        PermissionError: [Errno 13] Permission denied: '/var/run/us-proxy'
        """
        return CLIOutput(exitCode: 1, stdout: Data(), stderr: Data(stderr.utf8))
    }
}

@MainActor
enum PreviewRenderer {
    private static let popoverSize = NSSize(width: 360, height: 540)
    /// `SettingsView` is 560x500 plus 16 pt padding on each side.
    private static let settingsSize = NSSize(width: 592, height: 532)

    static func renderAll(to outputDir: String) throws -> [String] {
        let dirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        let offline = VPNStore.previewDisconnected()
        offline.handleNetworkChange(online: false)
        let tunnelUpOffline = VPNStore.previewConnected()
        tunnelUpOffline.handleNetworkChange(online: false)
        let tunnelUpOfflineLight = VPNStore.previewConnected()
        tunnelUpOfflineLight.handleNetworkChange(online: false)

        let specs: [(filename: String, scheme: ColorScheme, store: VPNStore)] = [
            ("connected-dark.png", .dark, VPNStore.previewConnected()),
            ("regions-dark.png", .dark, VPNStore.previewRegions()),
            ("disconnected-dark.png", .dark, VPNStore.previewDisconnected()),
            ("connecting-dark.png", .dark, VPNStore.previewConnecting()),
            ("disconnected-light.png", .light, VPNStore.previewDisconnected()),
            ("connected-light.png", .light, VPNStore.previewConnected()),
            ("offline-dark.png", .dark, offline),
            ("offline-connected-dark.png", .dark, tunnelUpOffline),
            ("offline-connected-light.png", .light, tunnelUpOfflineLight),
            ("switching-dark.png", .dark, VPNStore.previewSwitching()),
            ("switching-light.png", .light, VPNStore.previewSwitching()),
            ("switching-exposed-dark.png", .dark, VPNStore.previewSwitching(killSwitch: false)),
            ("switching-stuck-dark.png", .dark, VPNStore.previewSwitching(stuckForSeconds: 42)),
            ("connecting-stuck-dark.png", .dark, VPNStore.previewConnectingStuck()),
            ("connecting-stuck-long-light.png", .light, VPNStore.previewConnectingStuck(forSeconds: 7_830)),
            ("cancel-stuck-dark.png", .dark, VPNStore.previewCancelStuck()),
            ("force-stopping-dark.png", .dark, VPNStore.previewForceStopping()),
            ("force-stopping-light.png", .light, VPNStore.previewForceStopping()),
            ("switch-stopping-dark.png", .dark, VPNStore.previewSwitchStopping()),
            ("dropped-without-helper-dark.png", .dark, VPNStore.previewDroppedWithoutHelper()),
            ("dropped-without-helper-light.png", .light, VPNStore.previewDroppedWithoutHelper()),
            ("killswitch-blocked-dark.png", .dark, try resolve { await VPNStore.previewKillSwitchBlocked() }),
            ("killswitch-blocked-light.png", .light, try resolve { await VPNStore.previewKillSwitchBlocked() }),
            ("reconnect-failed-dark.png", .dark, try resolve { await VPNStore.previewReconnectFailed() }),
            ("reconnect-failed-nokillswitch-dark.png", .dark, try resolve { await VPNStore.previewReconnectFailed(killSwitch: false) }),
            ("reconnecting-dark.png", .dark, try resolve { await VPNStore.previewReconnecting() }),
            ("error-dark.png", .dark, try resolve { await VPNStore.previewErrorAlert() }),
            ("cli-missing-dark.png", .dark, try resolve { await VPNStore.previewCLIMissing() }),
        ]

        var writtenPaths: [String] = []
        for spec in specs {
            let fileURL = dirURL.appendingPathComponent(spec.filename)
            try renderHosted(
                view: FreeVPNPopoverView(store: spec.store, forcedColorScheme: spec.scheme),
                size: popoverSize,
                scheme: spec.scheme,
                to: fileURL
            )
            writtenPaths.append(fileURL.path)
        }

        // Settings panes use AppKit-backed controls (Form, Picker, List, TabView)
        // that ImageRenderer draws as placeholders, so host them in a real view.
        let controller = makePreviewController()
        let settingsSpecs: [(filename: String, tab: SettingsTab)] = [
            ("settings.png", .general),
            ("settings-connection.png", .connection),
            ("settings-shortcut.png", .shortcut),
            ("history.png", .history),
            ("diagnostics.png", .diagnostics),
        ]
        for spec in settingsSpecs {
            let fileURL = dirURL.appendingPathComponent(spec.filename)
            let navigation = SettingsNavigation(tab: spec.tab)
            try renderHosted(
                view: SettingsView(controller: controller, navigation: navigation),
                size: settingsSize,
                scheme: .light,
                to: fileURL
            )
            writtenPaths.append(fileURL.path)
        }

        let failedURL = dirURL.appendingPathComponent("diagnostics-failed.png")
        try renderHosted(
            view: SettingsView(
                controller: try makeFailedDiagnosticsController(),
                navigation: SettingsNavigation(tab: .diagnostics)
            ),
            size: settingsSize,
            scheme: .light,
            to: failedURL
        )
        writtenPaths.append(failedURL.path)
        return writtenPaths
    }

    /// Runs an async fixture to completion. The main run loop drains main-actor
    /// work while it spins, so the fixture's CLI calls finish here.
    private static func resolve<Value>(_ make: @escaping @MainActor () async -> Value) throws -> Value {
        let box = FixtureBox<Value>()
        Task { @MainActor in
            box.value = await make()
        }
        let deadline = Date().addingTimeInterval(10)
        while box.value == nil && Date() < deadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.01))
        }
        guard let value = box.value else {
            throw PreviewRenderError.fixtureTimedOut
        }
        return value
    }

    /// Diagnostics after `doctor --json` failed: the tab stays, with Run Again.
    private static func makeFailedDiagnosticsController() throws -> AppController {
        let diagnostics = DiagnosticsModel(cli: PreviewFailingDoctorCLI())
        try resolve { await diagnostics.run() }
        return AppController(store: VPNStore.previewConnected(), diagnostics: diagnostics)
    }

    /// An `AppController` over the connected preview store, with sample history
    /// and a seeded doctor report. `start()` is a no-op in preview mode.
    static func makePreviewController() -> AppController {
        // The sample doctor report warns about the helper; Settings should agree.
        let store = VPNStore.previewConnected(helperUpToDate: false)
        seedHistory(store.history)
        let diagnostics = DiagnosticsModel(cli: PreviewSilentCLI())
        diagnostics.seed(sampleDoctorReport)
        return AppController(store: store, diagnostics: diagnostics)
    }

    private static func seedHistory(_ history: ConnectionHistoryStore) {
        guard history.sessions.isEmpty else { return }
        let end = Date(timeIntervalSince1970: 1_765_600_000)
        let rows: [(String, String, String, String, TimeInterval, TimeInterval, UInt64, UInt64, ConnectionSession.EndReason)] = [
            ("JP", "Japan", "vpngate", "VPNGate", 9_000, 2_700, 412_000_000, 38_000_000, .user),
            ("US", "United States", "riseup", "RiseupVPN", 16_000, 5_400, 1_240_000_000, 96_000_000, .rotated),
            ("CH", "Switzerland", "coopvpn", "CoopVPN", 26_000, 900, 58_000_000, 7_500_000, .dropped),
            ("US", "United States", "vpngate", "VPNGate", 90_000, 7_800, 860_000_000, 71_000_000, .switched),
            ("NL", "Netherlands", "riseup", "RiseupVPN", 180_000, 1_500, 120_000_000, 12_000_000, .user),
        ]
        // record() inserts at the front, so add the oldest first.
        for row in rows.reversed() {
            let endedAt = end.addingTimeInterval(-row.4)
            history.record(ConnectionSession(
                countryCode: row.0,
                countryName: row.1,
                provider: row.2,
                providerName: row.3,
                server: "\(row.0.lowercased())-gw01.\(row.2).example.net",
                ip: "198.51.100.42",
                startedAt: endedAt.addingTimeInterval(-row.5),
                endedAt: endedAt,
                bytesIn: row.6,
                bytesOut: row.7,
                endReason: row.8
            ))
        }
    }

    private static var sampleDoctorReport: DoctorReport {
        DoctorReport(ok: false, checks: [
            DoctorCheck(id: "python", label: "Python runtime", status: .pass, detail: "Python 3.12.4"),
            DoctorCheck(id: "openvpn", label: "OpenVPN binary", status: .pass, detail: "/opt/homebrew/sbin/openvpn 2.6.12"),
            DoctorCheck(id: "helper", label: "One-Click Connect helper", status: .warn, detail: "helper version mismatch: expected 4, got 3", hint: "Run 'us-proxy vpn helper install' (one admin prompt) for password-free tunnels."),
            DoctorCheck(id: "pf", label: "Kill switch (pf)", status: .pass, detail: "pf anchor loaded"),
            DoctorCheck(id: "dns", label: "DNS resolution", status: .fail, detail: "Timed out resolving example.com via 1.1.1.1"),
            DoctorCheck(id: "tailscale", label: "Tailscale", status: .unknown, detail: "Not installed"),
        ])
    }

    /// Renders through an offscreen window so AppKit-backed controls draw for real.
    private static func renderHosted<V: View>(
        view: V,
        size: NSSize,
        scheme: ColorScheme,
        to url: URL
    ) throws {
        let appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
        let hosting = NSHostingView(rootView: view.environment(\.colorScheme, scheme))
        hosting.frame = NSRect(origin: .zero, size: size)
        hosting.appearance = appearance

        let window = NSWindow(
            contentRect: NSRect(origin: NSPoint(x: -10_000, y: -10_000), size: size),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.appearance = appearance
        window.backgroundColor = .windowBackgroundColor
        window.contentView = hosting
        window.orderFrontRegardless()
        defer {
            window.orderOut(nil)
            window.contentView = nil
        }

        // Let SwiftUI finish layout and any first-pass state updates.
        for _ in 0..<3 {
            hosting.layoutSubtreeIfNeeded()
            hosting.displayIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.15))
        }

        guard let bitmap = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) else {
            throw PreviewRenderError.imageRenderFailed(url.lastPathComponent)
        }
        hosting.cacheDisplay(in: hosting.bounds, to: bitmap)
        try writePNG(bitmap, to: url)
    }

    private static func writePNG(_ bitmap: NSBitmapImageRep, to url: URL) throws {
        guard let pngData = bitmap.representation(using: .png, properties: [:]) else {
            throw PreviewRenderError.pngEncodingFailed(url.lastPathComponent)
        }
        try pngData.write(to: url, options: .atomic)
    }
}
