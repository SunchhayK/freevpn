import Foundation

/// What the menu bar item shows next to the shield icon while connected.
public enum MenuBarDisplayMode: String, CaseIterable, Identifiable, Sendable {
    case iconOnly
    case countryCode
    case flag
    case ping

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .iconOnly:
            return "Icon only"
        case .countryCode:
            return "Icon + country code"
        case .flag:
            return "Icon + country flag"
        case .ping:
            return "Icon + ping"
        }
    }

    /// Label text for a connected tunnel, or nil when only the icon is shown.
    public func label(countryCode: String, pingMs: Int?) -> String? {
        switch self {
        case .iconOnly:
            return nil
        case .countryCode:
            return countryCode
        case .flag:
            return FlagHelper.flag(for: countryCode)
        case .ping:
            return pingMs.map { "\($0) ms" } ?? countryCode
        }
    }
}

/// User preferences shown in the Settings window, persisted in UserDefaults.
@MainActor
public final class AppSettings: ObservableObject {
    /// Country to preselect at launch; nil keeps the last used country.
    @Published public var defaultCountryCode: String? {
        didSet { store(defaultCountryCode?.uppercased(), forKey: Keys.defaultCountry) }
    }
    /// Provider to preselect at launch; nil means Auto (fastest).
    @Published public var defaultProviderId: String? {
        didSet { store(defaultProviderId, forKey: Keys.defaultProvider) }
    }
    @Published public var autoConnectOnLaunch: Bool {
        didSet { defaults.set(autoConnectOnLaunch, forKey: Keys.autoConnect) }
    }
    @Published public var notificationsEnabled: Bool {
        didSet { defaults.set(notificationsEnabled, forKey: Keys.notifications) }
    }
    @Published public var autoReconnectEnabled: Bool {
        didSet { defaults.set(autoReconnectEnabled, forKey: Keys.autoReconnect) }
    }
    @Published public var reconnectWhenNetworkReturns: Bool {
        didSet { defaults.set(reconnectWhenNetworkReturns, forKey: Keys.reconnectOnNetwork) }
    }
    @Published public var menuBarDisplayMode: MenuBarDisplayMode {
        didSet { defaults.set(menuBarDisplayMode.rawValue, forKey: Keys.menuBarMode) }
    }
    /// Global shortcut that toggles the tunnel; nil disables it.
    @Published public var toggleHotKey: HotKeyCombo? {
        didSet {
            if let toggleHotKey, let data = try? JSONEncoder().encode(toggleHotKey) {
                defaults.set(data, forKey: Keys.hotKey)
            } else {
                defaults.set(Data(), forKey: Keys.hotKey)
            }
        }
    }

    private let defaults: UserDefaults

    enum Keys {
        static let defaultCountry = "com.usproxy.freevpn.defaultCountryCode"
        static let defaultProvider = "com.usproxy.freevpn.defaultProviderId"
        static let autoConnect = "com.usproxy.freevpn.autoConnectOnLaunch"
        static let notifications = "com.usproxy.freevpn.notificationsEnabled"
        static let autoReconnect = "com.usproxy.freevpn.autoReconnectEnabled"
        static let reconnectOnNetwork = "com.usproxy.freevpn.reconnectWhenNetworkReturns"
        static let menuBarMode = "com.usproxy.freevpn.menuBarDisplayMode"
        static let hotKey = "com.usproxy.freevpn.toggleHotKey"
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.defaultCountryCode = Self.nonEmpty(defaults.string(forKey: Keys.defaultCountry))?.uppercased()
        self.defaultProviderId = Self.nonEmpty(defaults.string(forKey: Keys.defaultProvider))
        self.autoConnectOnLaunch = defaults.bool(forKey: Keys.autoConnect)
        self.notificationsEnabled = Self.bool(defaults, Keys.notifications, fallback: true)
        self.autoReconnectEnabled = Self.bool(defaults, Keys.autoReconnect, fallback: true)
        self.reconnectWhenNetworkReturns = Self.bool(defaults, Keys.reconnectOnNetwork, fallback: true)
        self.menuBarDisplayMode = defaults.string(forKey: Keys.menuBarMode)
            .flatMap(MenuBarDisplayMode.init(rawValue:)) ?? .countryCode
        if let data = defaults.data(forKey: Keys.hotKey) {
            // An empty blob means the user cleared the shortcut.
            self.toggleHotKey = data.isEmpty ? nil : try? JSONDecoder().decode(HotKeyCombo.self, from: data)
        } else {
            self.toggleHotKey = .defaultToggle
        }
    }

    private func store(_ value: String?, forKey key: String) {
        if let value, !value.isEmpty {
            defaults.set(value, forKey: key)
        } else {
            defaults.removeObject(forKey: key)
        }
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let value, !value.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return value
    }

    private static func bool(_ defaults: UserDefaults, _ key: String, fallback: Bool) -> Bool {
        defaults.object(forKey: key) == nil ? fallback : defaults.bool(forKey: key)
    }
}

/// App version read from the bundle's `Info.plist`, with a compile-time fallback
/// for `swift run`, unit tests, and SwiftUI previews.
public enum AppVersion {
    public static let fallback = "3.8.0"

    public static func current(in bundle: Bundle = .main) -> String {
        if let raw = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return fallback
    }

    public static var display: String {
        "v\(current())"
    }
}
