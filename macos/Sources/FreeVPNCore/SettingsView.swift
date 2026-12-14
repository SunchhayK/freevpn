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

            HistoryView(history: store.history)
                .tabItem { Label(SettingsTab.history.title, systemImage: SettingsTab.history.symbolName) }
                .tag(SettingsTab.history)

            if diagnostics.isAvailable {
                DiagnosticsView(model: diagnostics)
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
                Toggle("Launch FreeVPN at login", isOn: Binding(
                    get: { launchAtLogin },
                    set: { newValue in
                        loginItemError = LoginItem.setEnabled(newValue)
                        launchAtLogin = LoginItem.isEnabled
                    }
                ))
                .disabled(!LoginItem.isSupported)
                if let loginItemError {
                    Text(loginItemError)
                        .font(.caption)
                        .foregroundColor(.red)
                } else if !LoginItem.isSupported {
                    Text("Available when running FreeVPN.app (built with macos/build-app.sh).")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else if LoginItem.needsApproval {
                    HStack {
                        Text("Approve FreeVPN in System Settings > Login Items.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Button("Open Login Items") { LoginItem.openSystemSettings() }
                            .controlSize(.small)
                    }
                }
                Toggle("Connect automatically when FreeVPN starts", isOn: $settings.autoConnectOnLaunch)
            }

            Section("Defaults") {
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
                Picker("Default provider", selection: $settings.defaultProviderId) {
                    Text("Any provider (fastest)").tag(String?.none)
                    if let pid = settings.defaultProviderId,
                       !store.providers.contains(where: { $0.id == pid }) {
                        Text(CountryFilter.providerDisplayName(id: pid, providers: [])).tag(String?.some(pid))
                    }
                    ForEach(store.providers) { provider in
                        Text(provider.name).tag(String?.some(provider.id))
                    }
                }
                Text("Applied at launch when no tunnel is running.")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            Section("Menu Bar") {
                Picker("Show", selection: $settings.menuBarDisplayMode) {
                    ForEach(MenuBarDisplayMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                Toggle("Append live download/upload speed", isOn: $store.barSpeedEnabled)
            }

            Section("About") {
                LabeledContent("Version", value: AppVersion.display)
                if let helper = store.helperStatus {
                    LabeledContent("One-Click helper") {
                        HStack(spacing: 8) {
                            Text(helperStatusText(helper))
                                .foregroundColor(.secondary)
                            if store.isConfiguringHelper {
                                ProgressView().controlSize(.small)
                            } else if store.isOneClickEnabled {
                                Button("Remove") { Task { await store.disableOneClick() } }
                                    .controlSize(.small)
                            } else {
                                Button(store.needsHelperUpdate ? "Update" : "Install") {
                                    Task { await store.enableOneClick() }
                                }
                                .controlSize(.small)
                            }
                        }
                    }
                    Text("Lets FreeVPN connect without asking for your password.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            launchAtLogin = LoginItem.isEnabled
        }
    }

    private func helperStatusText(_ helper: HelperStatusResponse) -> String {
        guard helper.installed else { return "Not installed" }
        let version = "v\(helper.version.isEmpty ? "?" : helper.version)"
        return store.needsHelperUpdate ? "\(version) · update available" : version
    }
}

// MARK: - Connection

struct ConnectionSettingsPane: View {
    @ObservedObject var store: VPNStore
    @ObservedObject var settings: AppSettings

    private var backoffText: String {
        let delays = (1...store.reconnectPolicy.maxAttempts).compactMap {
            store.reconnectPolicy.delay(beforeAttempt: $0).map { "\(Int($0)) s" }
        }
        return "Retries the same country up to \(store.reconnectPolicy.maxAttempts) times, waiting \(delays.joined(separator: ", ")) between tries."
    }

    var body: some View {
        Form {
            Section("Notifications") {
                Toggle("Notify on connect, disconnect, drop and rotate", isOn: $settings.notificationsEnabled)
                if !UserNotificationNotifier.isSupported {
                    Text("Notifications need FreeVPN.app (built with macos/build-app.sh).")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }

            Section("Auto-Reconnect") {
                Toggle("Reconnect when the tunnel drops unexpectedly", isOn: $settings.autoReconnectEnabled)
                Text(backoffText)
                    .font(.caption)
                    .foregroundColor(.secondary)
                Toggle("Reconnect when the network comes back", isOn: $settings.reconnectWhenNetworkReturns)
            }

            Section("Network") {
                LabeledContent("Status") {
                    Label(
                        store.networkOnline ? "Online" : "Offline",
                        systemImage: store.networkOnline ? "wifi" : "wifi.slash"
                    )
                    .foregroundColor(store.networkOnline ? .green : .orange)
                }
                Toggle("Kill switch (pf) on connect", isOn: $store.killSwitchEnabled)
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
                LabeledContent("Shortcut") {
                    HStack(spacing: 8) {
                        Text(isRecording ? "Type shortcut…" : (settings.toggleHotKey?.displayString ?? "None"))
                            .font(.system(.body, design: .rounded).weight(.semibold))
                            .frame(minWidth: 110)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(isRecording ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.12))
                            )
                        Button(isRecording ? "Cancel" : "Record") {
                            isRecording ? stopRecording() : startRecording()
                        }
                        Button("Clear") {
                            stopRecording()
                            settings.toggleHotKey = nil
                        }
                        .disabled(settings.toggleHotKey == nil)
                    }
                }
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
                Text("Press the shortcut anywhere to connect to the selected country, or to disconnect. Use ⌘, ⌥ or ⌃ with a letter, number or F-key.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Button("Reset to \(HotKeyCombo.defaultToggle.displayString)") {
                    stopRecording()
                    settings.toggleHotKey = .defaultToggle
                }
                .disabled(settings.toggleHotKey == .defaultToggle)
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
