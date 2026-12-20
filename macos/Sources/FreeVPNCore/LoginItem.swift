import Foundation
import ServiceManagement

/// Launch-at-login through `SMAppService.mainApp` (macOS 13+). Only works when
/// running from FreeVPN.app; a bare `swift run` binary cannot be registered.
@MainActor
public enum LoginItem {
    public static var isSupported: Bool {
        guard #available(macOS 13.0, *) else { return false }
        return Bundle.main.bundleURL.pathExtension == "app"
    }

    public static var isEnabled: Bool {
        guard #available(macOS 13.0, *), isSupported else { return false }
        switch cachedStatus() {
        case .enabled, .requiresApproval:
            return true
        default:
            return false
        }
    }

    public static var needsApproval: Bool {
        guard #available(macOS 13.0, *), isSupported else { return false }
        return cachedStatus() == .requiresApproval
    }

    // `SMAppService.status` is a synchronous XPC round trip to smd. Settings
    // reads it from SwiftUI bodies, which re-render every second while the
    // popover ticks; uncached it took ~43% of the main thread's time.
    private static var lastStatus: (value: Int, at: Date)?
    static let statusLifetime: TimeInterval = 5
    static let systemStatus: () -> Int = {
        guard #available(macOS 13.0, *) else { return 0 }
        return SMAppService.mainApp.status.rawValue
    }
    static var queryStatus: () -> Int = systemStatus
    static var now: () -> Date = Date.init

    @available(macOS 13.0, *)
    private static func cachedStatus() -> SMAppService.Status {
        SMAppService.Status(rawValue: cachedStatusRaw()) ?? .notRegistered
    }

    /// At most one query per `statusLifetime`; a change the app makes itself
    /// invalidates it at once.
    static func cachedStatusRaw() -> Int {
        let current = now()
        if let lastStatus, current.timeIntervalSince(lastStatus.at) < statusLifetime {
            return lastStatus.value
        }
        let value = queryStatus()
        lastStatus = (value, current)
        return value
    }

    static func invalidateStatus() {
        lastStatus = nil
    }

    /// Registers or unregisters the app. Returns an error message on failure.
    @discardableResult
    public static func setEnabled(_ enabled: Bool) -> String? {
        guard #available(macOS 13.0, *) else {
            return "Launch at login needs macOS 13 or later."
        }
        guard isSupported else {
            return "Launch at login only works from FreeVPN.app (run macos/build-app.sh)."
        }
        defer { invalidateStatus() }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    public static func openSystemSettings() {
        guard #available(macOS 13.0, *) else { return }
        // The user is about to approve or remove it there.
        invalidateStatus()
        SMAppService.openSystemSettingsLoginItems()
    }
}
