import AppKit
import SwiftUI

public enum SettingsTab: String, CaseIterable, Identifiable, Sendable {
    case general
    case connection
    case shortcut
    case history
    case diagnostics

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .general: return "General"
        case .connection: return "Connection"
        case .shortcut: return "Shortcut"
        case .history: return "History"
        case .diagnostics: return "Diagnostics"
        }
    }

    public var symbolName: String {
        switch self {
        case .general: return "gearshape"
        case .connection: return "arrow.triangle.2.circlepath"
        case .shortcut: return "keyboard"
        case .history: return "clock.arrow.circlepath"
        case .diagnostics: return "stethoscope"
        }
    }
}

/// Selected tab, shared between the window controller and the view.
@MainActor
public final class SettingsNavigation: ObservableObject {
    @Published public var tab: SettingsTab

    public init(tab: SettingsTab = .general) {
        self.tab = tab
    }
}

public struct SettingsView: View {
    @ObservedObject var controller: AppController
    @ObservedObject var store: VPNStore
    @ObservedObject var settings: AppSettings
    @ObservedObject var diagnostics: DiagnosticsModel
    @ObservedObject var navigation: SettingsNavigation

    public init(controller: AppController, navigation: SettingsNavigation) {
        self.controller = controller
        self.store = controller.store
        self.settings = controller.store.settings
        self.diagnostics = controller.diagnostics
        self.navigation = navigation
    }

    public var body: some View {
        TabView(selection: $navigation.tab) {
            GeneralSettingsPane(store: store, settings: settings)
                .tabItem { Label(SettingsTab.general.title, systemImage: SettingsTab.general.symbolName) }
                .tag(SettingsTab.general)

            ConnectionSettingsPane(store: store, settings: settings)
                .tabItem { Label(SettingsTab.connection.title, systemImage: SettingsTab.connection.symbolName) }
                .tag(SettingsTab.connection)

            ShortcutSettingsPane(controller: controller, settings: settings)
                .tabItem { Label(SettingsTab.shortcut.title, systemImage: SettingsTab.shortcut.symbolName) }
                .tag(SettingsTab.shortcut)

            // The Form panes inset themselves; these two need the same margin by hand.
            HistoryView(history: store.history)
                .padding(12)
                .tabItem { Label(SettingsTab.history.title, systemImage: SettingsTab.history.symbolName) }
                .tag(SettingsTab.history)

            if diagnostics.isAvailable {
                DiagnosticsView(model: diagnostics, store: store)
                    .padding(12)
                    .tabItem { Label(SettingsTab.diagnostics.title, systemImage: SettingsTab.diagnostics.symbolName) }
                    .tag(SettingsTab.diagnostics)
            }
        }
        .padding(16)
        .frame(width: 560, height: 500)
        .task {
            if diagnostics.state == .idle && !store.isPreviewMode {
                await diagnostics.run()
            }
        }
        .onChange(of: diagnostics.isAvailable) { available in
            if !available && navigation.tab == .diagnostics {
                navigation.tab = .general
            }
        }
    }
}

// MARK: - General

struct GeneralSettingsPane: View {
    @ObservedObject var store: VPNStore
    @ObservedObject var settings: AppSettings
    @State private var launchAtLogin: Bool = LoginItem.isEnabled
    @State private var loginItemError: String?

    private var sortedCountries: [CountryInfo] {
        store.countries.sorted { $0.name < $1.name }
    }

    var body: some View {
        Form {
            Section("Startup") {
                Toggle(isOn: Binding(
                    get: { launchAtLogin },
                    set: { newValue in
                        loginItemError = LoginItem.setEnabled(newValue)
                        launchAtLogin = LoginItem.isEnabled
                    }
                )) {
                    // Caption lives inside the row so it reads as part of the control.
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Launch FreeVPN at login")
                        if let loginItemError {
                            Text(loginItemError)
                                .font(.caption)
                                .foregroundColor(.red)
                        } else if !LoginItem.isSupported {
                            Text("Available when FreeVPN runs as an installed app.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
                .disabled(!LoginItem.isSupported)
                .foregroundColor(LoginItem.isSupported ? .primary : .secondary)
                if LoginItem.isSupported && loginItemError == nil && LoginItem.needsApproval {
                    HStack {
                        Text("Approve FreeVPN in System Settings > Login Items.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Button("Open Login Items") { LoginItem.openSystemSettings() }
                            .controlSize(.small)
                    }
                }
                Toggle(isOn: $settings.autoConnectOnLaunch) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Connect automatically when FreeVPN starts")
                        // Without the helper the launch connect is skipped (it
                        // would be a password prompt at login); say so here
                        // instead of letting the toggle silently do nothing.
                        if settings.autoConnectOnLaunch && !store.isOneClickEnabled
                            && (store.helperStatus != nil || store.status.helperInstalled != nil) {
                            Text("Turn on One-Click Connect in Connection first. Without it FreeVPN won't connect at login.")
                                .font(.caption)
                                .foregroundColor(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }

            Section {
                Picker("Default country", selection: $settings.defaultCountryCode) {
                    Text("Last used").tag(String?.none)
                    if let code = settings.defaultCountryCode,
                       !sortedCountries.contains(where: { $0.code.uppercased() == code }) {
                        Text("\(FlagHelper.flag(for: code)) \(code)").tag(String?.some(code))
                    }
                    ForEach(sortedCountries) { country in
                        Text("\(FlagHelper.flag(for: country.code)) \(country.name)")
                            .tag(String?.some(country.code.uppercased()))
                    }
                }
                Picker(selection: $settings.defaultProviderId) {
                    Text("Any provider (fastest)").tag(String?.none)
                    if let pid = settings.defaultProviderId,
                       !store.providers.contains(where: { $0.id == pid }) {
                        Text(CountryFilter.providerDisplayName(id: pid, providers: [])).tag(String?.some(pid))
                    }
                    ForEach(store.providers) { provider in
                        Text(provider.name).tag(String?.some(provider.id))
                    }
                } label: {
                    Text("Default provider")
                }
            } header: {
                Text("Defaults")
            } footer: {
                Text("Both defaults apply at launch when the VPN is off.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.leading, 10)  // lines up with the row labels above
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Section {
                Picker("Show", selection: $settings.menuBarDisplayMode) {
                    ForEach(MenuBarDisplayMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                Toggle("Show live download and upload speed", isOn: $store.barSpeedEnabled)
            } header: {
                Text("Menu Bar")
            } footer: {
                Text("FreeVPN \(AppVersion.display)")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.leading, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Connection

struct ConnectionSettingsPane: View {
    @ObservedObject var store: VPNStore
    @ObservedObject var settings: AppSettings

    /// Nothing has answered yet; a button now would be a guess.
    private var helperStateUnknown: Bool { store.helperStatus == nil && store.status.helperInstalled == nil }

    private var helperStateText: String {
        guard let helper = store.helperStatus else {
            return store.status.helperInstalled == true ? "Installed" : (store.status.helperInstalled == false ? "Not set up" : "Checking…")
        }
        guard helper.installed else { return "Not set up" }
        let version = "v\(helper.version.isEmpty ? "?" : helper.version)"
        return store.needsHelperUpdate ? "\(version) · update available" : "Installed · \(version)"
    }

    private var backoffText: String {
        let delays = (1...store.reconnectPolicy.maxAttempts).compactMap {
            store.reconnectPolicy.delay(beforeAttempt: $0).map { "\(Int($0)) s" }
        }
        return "Retries the same country up to \(store.reconnectPolicy.maxAttempts) times, waiting \(delays.joined(separator: ", ")) between tries."
    }

    var body: some View {
        Form {
            Section("Protection") {
                Toggle(isOn: $store.killSwitchEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Kill switch")
                        Text("Blocks internet if the VPN drops, until you reconnect or click Restore Network.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
            }

            Section("Auto-Reconnect") {
                Toggle(isOn: $settings.autoReconnectEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Reconnect when the VPN drops unexpectedly")
                        Text(backoffText)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                Toggle("Reconnect when the network comes back", isOn: $settings.reconnectWhenNetworkReturns)
            }

            // Auto-connect and auto-reconnect need the helper, so it lives next to them.
            Section("One-Click Connect") {
                VStack(alignment: .leading, spacing: 4) {
                    LabeledContent {
                        HStack(spacing: 8) {
                            Text(helperStateText)
                                .foregroundColor(.secondary)
                            if store.isConfiguringHelper || helperStateUnknown {
                                ProgressView().controlSize(.small)
                            } else if store.isOneClickEnabled {
                                Button("Remove") { Task { await store.disableOneClick() } }
                                    .controlSize(.small)
                                    .disabled(store.phase.isTransitioning)
                            } else {
                                Button(store.needsHelperUpdate ? "Update…" : "Set Up…") {
                                    Task { await store.enableOneClick() }
                                }
                                .controlSize(.small)
                                // A connect in flight may be showing its own password prompt.
                                .disabled(store.phase.isTransitioning)
                            }
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Helper")
                            Text("Reconnects without asking for your password. macOS asks once to set it up.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                    if let error = store.helperError, !error.isEmpty {
                        Text(error)
                            .font(.caption)
                            .foregroundColor(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            Section("Notifications") {
                Toggle(isOn: $settings.notificationsEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Notify when the VPN connects, disconnects, drops or changes server")
                        if !UserNotificationNotifier.isSupported {
                            Text("Notifications work when FreeVPN runs as an installed app.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
                .disabled(!UserNotificationNotifier.isSupported)
                .foregroundColor(UserNotificationNotifier.isSupported ? .primary : .secondary)
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Shortcut

struct ShortcutSettingsPane: View {
    @ObservedObject var controller: AppController
    @ObservedObject var settings: AppSettings
    @State private var isRecording = false
    @State private var hint: String?
    @State private var monitor: Any?

    var body: some View {
        Form {
            Section("Toggle Connection") {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text("Shortcut")
                        Spacer()
                        Text(isRecording ? "Type shortcut…" : (settings.toggleHotKey?.displayString ?? "None"))
                            .font(.system(.body, design: .rounded).weight(.semibold))
                            .frame(minWidth: 64)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(isRecording ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.08))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .stroke(isRecording ? Color.accentColor.opacity(0.5) : Color.secondary.opacity(0.3), lineWidth: 1)
                            )
                        Button(isRecording ? "Cancel" : "Record") {
                            isRecording ? stopRecording() : startRecording()
                        }
                        Button("Clear") {
                            stopRecording()
                            settings.toggleHotKey = nil
                        }
                        .disabled(settings.toggleHotKey == nil)
                        // Only offered once the shortcut differs from the default.
                        if settings.toggleHotKey != .defaultToggle {
                            Button("Reset") {
                                stopRecording()
                                settings.toggleHotKey = .defaultToggle
                            }
                            .help("Back to \(HotKeyCombo.defaultToggle.displayString)")
                        }
                    }
                    // Caption inside the row, like the toggles on the other tabs.
                    Text("Press it anywhere to connect to the selected country, or to disconnect. Use ⌘, ⌥ or ⌃ with a letter, number or F-key.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let hint {
                        Text(hint)
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    if let error = controller.hotKeyError {
                        Text(error)
                            .font(.caption)
                            .foregroundColor(.red)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onDisappear { stopRecording() }
    }

    private func startRecording() {
        hint = nil
        isRecording = true
        // Let the current shortcut be re-recorded instead of firing.
        controller.setHotKeySuspended(true)
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            if event.keyCode == 53 && flags.isEmpty { // Escape cancels
                stopRecording()
                return nil
            }
            if let combo = HotKeyCombo(keyCode: event.keyCode, modifierFlags: event.modifierFlags) {
                settings.toggleHotKey = combo
                stopRecording()
            } else {
                hint = "Add ⌘, ⌥ or ⌃ and use a letter, number or F-key."
            }
            return nil
        }
    }

    private func stopRecording() {
        if let monitor {
            NSEvent.removeMonitor(monitor)
        }
        monitor = nil
        if isRecording {
            isRecording = false
            controller.setHotKeySuspended(false)
        }
    }
}
