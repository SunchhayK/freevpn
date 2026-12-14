import AppKit
import FreeVPNCore
import SwiftUI

@main
@MainActor
enum FreeVPNEntrypoint {
    static func main() {
        let args = CommandLine.arguments

        if let idx = args.firstIndex(of: "--decode-check") {
            guard args.count > idx + 2 else {
                fputs("Usage: FreeVPNMenu --decode-check <kind> <json_path>\n", stderr)
                Foundation.exit(2)
            }
            let kind = args[idx + 1]
            let jsonPath = args[idx + 2]
            do {
                try DecodeChecker.validate(kindName: kind, filePath: jsonPath)
                print("OK: decoded \(kind) from \(jsonPath)")
                Foundation.exit(0)
            } catch {
                fputs("Decode check failed (\(kind)): \(error.localizedDescription)\n", stderr)
                Foundation.exit(1)
            }
        }

        if let idx = args.firstIndex(of: "--render-previews") {
            guard args.count > idx + 1 else {
                fputs("Usage: FreeVPNMenu --render-previews <output_dir>\n", stderr)
                Foundation.exit(2)
            }
            let outputDir = args[idx + 1]
            let app = NSApplication.shared
            app.setActivationPolicy(.prohibited)

            do {
                let paths = try PreviewRenderer.renderAll(to: outputDir)
                for path in paths {
                    print("Rendered \(path)")
                }
                Foundation.exit(0)
            } catch {
                fputs("Preview render failed: \(error.localizedDescription)\n", stderr)
                Foundation.exit(1)
            }
        }

        // Two copies fight over the tunnel, so hand off to the one already running.
        if let other = SingleInstance.otherRunningInstance() {
            DistributedNotificationCenter.default().postNotificationName(
                SingleInstance.openRequest, object: nil, userInfo: nil, deliverImmediately: true
            )
            other.activate(options: [])
            Foundation.exit(0)
        }

        FreeVPNMenuApp.main()
    }
}

/// Finds another running copy of this app (for example one built from a
/// worktree) by bundle identifier.
enum SingleInstance {
    /// Posted by a second launch so the running copy opens its popover.
    static let openRequest = Notification.Name("com.usproxy.freevpn.openPopover")

    /// The first of `pids` that is not `currentPID`. A bare binary (`swift run`)
    /// has no bundle identifier and is never matched.
    static func otherInstancePID(bundleIdentifier: String?, runningPIDs pids: [pid_t], currentPID: pid_t) -> pid_t? {
        guard let bundleIdentifier, !bundleIdentifier.isEmpty else { return nil }
        return pids.first { $0 != currentPID }
    }

    static func otherRunningInstance() -> NSRunningApplication? {
        guard let bundleID = Bundle.main.bundleIdentifier else { return nil }
        let apps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        let pid = otherInstancePID(
            bundleIdentifier: bundleID,
            runningPIDs: apps.map(\.processIdentifier),
            currentPID: ProcessInfo.processInfo.processIdentifier
        )
        return apps.first { $0.processIdentifier == pid }
    }
}

/// The NSStatusItem that MenuBarExtra creates. SwiftUI has no API to open a
/// `.window` style MenuBarExtra, so find its button and click it.
@MainActor
enum MenuBarStatusItem {
    static func button() -> NSStatusBarButton? {
        for window in NSApp.windows where window.className.contains("NSStatusBarWindow") {
            if let button = window.contentView.flatMap(findButton) {
                return button
            }
        }
        return nil
    }

    /// Opens the popover, or brings it forward when it is already showing.
    static func openPopover() {
        NSApp.activate(ignoringOtherApps: true)
        if let open = NSApp.windows.first(where: { $0.isVisible && $0.className.contains("MenuBarExtraWindow") }) {
            open.makeKeyAndOrderFront(nil)
            return
        }
        button()?.performClick(nil)
    }

    private static func findButton(in view: NSView) -> NSStatusBarButton? {
        if let button = view as? NSStatusBarButton {
            return button
        }
        for subview in view.subviews {
            if let button = findButton(in: subview) {
                return button
            }
        }
        return nil
    }
}

final class FreeVPNAppDelegate: NSObject, NSApplicationDelegate {
    var onLaunch: (@MainActor () -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        DistributedNotificationCenter.default().addObserver(
            forName: SingleInstance.openRequest, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated {
                MenuBarStatusItem.openPopover()
            }
        }
        if let onLaunch {
            Task { @MainActor in
                onLaunch()
            }
        }
    }
}

struct FreeVPNMenuApp: App {
    @NSApplicationDelegateAdaptor(FreeVPNAppDelegate.self) private var appDelegate
    /// Owns the store plus the global shortcut, notifications, diagnostics and
    /// the Settings window.
    @StateObject private var controller = AppController()

    var body: some Scene {
        MenuBarExtra {
            FreeVPNPopoverView(store: controller.store)
                .onAppear {
                    controller.start()
                }
        } label: {
            MenuBarStatusLabel(store: controller.store)
                .onAppear {
                    let controller = controller
                    appDelegate.onLaunch = {
                        controller.start()
                    }
                    let store = controller.store
                    UserNotificationNotifier.onOpen = {
                        MenuBarStatusItem.openPopover()
                    }
                    UserNotificationNotifier.killSwitchBlocking = { [weak store] in
                        store?.status.killSwitchBlocked ?? false
                    }
                    controller.start()
                }
        }
        .menuBarExtraStyle(.window)
    }
}

private struct MenuBarStatusLabel: View {
    @ObservedObject var store: VPNStore

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: store.menuBarSymbolName)
            if let text = store.menuBarLabelText {
                Text(text)
                    .font(.system(size: 11, weight: .medium).monospacedDigit())
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
        // The label renders into the status item's button, which VoiceOver reads.
        .onAppear { MenuBarStatusItem.button()?.setAccessibilityLabel(accessibilityText) }
        .onChange(of: accessibilityText) { text in
            MenuBarStatusItem.button()?.setAccessibilityLabel(text)
        }
    }

    private var accessibilityText: String {
        "FreeVPN, \(stateTitle)"
    }

    private var stateTitle: String {
        let country = store.countryName(for: store.activeCountryCode)
        switch store.phase {
        case .connected:
            return "Connected to \(country)"
        case .connecting:
            return "Connecting to \(country)"
        case .disconnecting:
            return "Disconnecting"
        case .rotating:
            return "Changing server"
        case .disconnected:
            if store.status.killSwitchBlocked {
                return "Internet blocked by the kill switch"
            }
            if store.reconnectState.isActive {
                return "Reconnecting to \(country)"
            }
            return store.networkOnline ? "Disconnected" : "Offline"
        }
    }
}
