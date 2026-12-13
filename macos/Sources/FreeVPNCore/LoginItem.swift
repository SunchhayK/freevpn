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
        switch SMAppService.mainApp.status {
        case .enabled, .requiresApproval:
            return true
        default:
            return false
        }
    }

    public static var needsApproval: Bool {
        guard #available(macOS 13.0, *), isSupported else { return false }
        return SMAppService.mainApp.status == .requiresApproval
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
        SMAppService.openSystemSettingsLoginItems()
    }
}
