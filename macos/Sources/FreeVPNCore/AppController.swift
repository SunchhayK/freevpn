import AppKit
import Combine
import SwiftUI

/// Owns the app-wide services around `VPNStore`: the global shortcut,
/// notifications permission, diagnostics and the Settings window.
@MainActor
public final class AppController: ObservableObject {
    public let store: VPNStore
    public let diagnostics: DiagnosticsModel
    @Published public private(set) var hotKeyError: String?

    private let hotKey = GlobalHotKey()
    private let notifier: UserNotificationNotifier?
    private var settingsWindow: SettingsWindowController?
    private var cancellables: Set<AnyCancellable> = []
    private var started = false
    private var hotKeySuspended = false

    public convenience init() {
        let cli = ProcessCLIExecutor()
        let notifier = UserNotificationNotifier()
        self.init(
            store: VPNStore(cli: cli, notifier: notifier),
            diagnostics: DiagnosticsModel(cli: cli),
            notifier: notifier
        )
    }

    public init(store: VPNStore, diagnostics: DiagnosticsModel, notifier: UserNotificationNotifier? = nil) {
        self.store = store
        self.diagnostics = diagnostics
        self.notifier = notifier
        store.openSettingsHandler = { [weak self] tab in
            self?.showSettings(tab)
        }
    }

    /// Idempotent: safe to call from every `onAppear`.
    public func start() {
        store.startPolling()
        guard !started, !store.isPreviewMode else { return }
        started = true

        store.settings.$toggleHotKey
            .removeDuplicates()
            .sink { [weak self] combo in
                self?.registerHotKey(combo)
            }
            .store(in: &cancellables)

        store.settings.$notificationsEnabled
            .removeDuplicates()
            .sink { [weak self] enabled in
                if enabled {
                    self?.notifier?.requestAuthorizationIfNeeded()
                }
            }
            .store(in: &cancellables)

        // Workspace notifications go through NSWorkspace's own center.
        NSWorkspace.shared.notificationCenter
            .publisher(for: NSWorkspace.didWakeNotification)
            .sink { [weak self] _ in
                self?.store.handleWake()
            }
            .store(in: &cancellables)
    }

    public func showSettings(_ tab: SettingsTab = .general) {
        if settingsWindow == nil {
            settingsWindow = SettingsWindowController(controller: self)
        }
        settingsWindow?.show(tab: tab)
    }

    /// Pauses the global shortcut while the recorder captures a new one.
    public func setHotKeySuspended(_ suspended: Bool) {
        guard suspended != hotKeySuspended else { return }
        hotKeySuspended = suspended
        if suspended {
            hotKey.unregister()
        } else {
            registerHotKey(store.settings.toggleHotKey)
        }
    }

    private func registerHotKey(_ combo: HotKeyCombo?) {
        guard !hotKeySuspended else { return }
        let ok = hotKey.register(combo) { [weak self] in
            guard let self else { return }
            Task { await self.store.toggleConnection() }
        }
        hotKeyError = ok ? nil : "\(combo?.displayString ?? "Shortcut") is already used by another app. Pick a different one."
    }
}

/// Hosts `SettingsView` in a regular window. A MenuBarExtra app has no main
/// window, so an AppKit-managed window is the reliable way to open Settings on
/// macOS 13 through current releases.
@MainActor
final class SettingsWindowController: NSObject, NSWindowDelegate {
    private let navigation = SettingsNavigation()
    private let window: NSWindow

    init(controller: AppController) {
        let hosting = NSHostingController(rootView: SettingsView(controller: controller, navigation: navigation))
        window = NSWindow(contentViewController: hosting)
        window.title = "FreeVPN Settings"
        window.styleMask = [.titled, .closable, .miniaturizable]
        window.isReleasedWhenClosed = false
        window.setFrameAutosaveName("com.usproxy.freevpn.settings")
        super.init()
        window.delegate = self
    }

    func show(tab: SettingsTab) {
        navigation.tab = tab
        if !window.isVisible {
            window.center()
        }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }
}
