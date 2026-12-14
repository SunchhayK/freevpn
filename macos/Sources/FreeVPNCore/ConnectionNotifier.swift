import Foundation
import UserNotifications

/// Title and body for one connection notification.
public struct NotificationContent: Equatable, Sendable {
    public let title: String
    public let body: String

    public init(title: String, body: String) {
        self.title = title
        self.body = body
    }

    /// `killSwitchBlocking`: the tunnel is down and the firewall still blocks
    /// traffic, so the user is offline until they act.
    public static func make(for event: ConnectionEvent, killSwitchBlocking: Bool = false) -> NotificationContent {
        switch event {
        case .connected(let snap, let reconnected):
            let flag = FlagHelper.flag(for: snap.countryCode)
            return NotificationContent(
                title: reconnected ? "\(flag) Reconnected to \(snap.countryLabel)" : "\(flag) Connected to \(snap.countryLabel)",
                body: detailLine(snap, ipPrefix: "Egress IP")
            )
        case .disconnected(let snap):
            return NotificationContent(
                title: "Disconnected",
                body: "Left \(snap.countryLabel). Traffic now uses your normal connection."
            )
        case .dropped(let snap):
            return NotificationContent(
                title: "VPN tunnel dropped",
                body: "Lost \(snap.countryLabel)" + (snap.ip.isEmpty ? "." : " (\(snap.ip)).")
            )
        case .rotated(_, let to):
            return NotificationContent(
                title: "\(FlagHelper.flag(for: to.countryCode)) New relay in \(to.countryLabel)",
                body: detailLine(to, ipPrefix: "New egress IP")
            )
        case .reconnectFailed(let snap, let attempts) where killSwitchBlocking:
            return NotificationContent(
                title: "Internet blocked by the kill switch",
                body: "Could not reconnect to \(snap.countryLabel) after \(attempts) attempts. Open FreeVPN to pick another country or restore your network."
            )
        case .reconnectFailed(let snap, let attempts):
            return NotificationContent(
                title: "Reconnect failed",
                body: "Gave up on \(snap.countryLabel) after \(attempts) attempts. Open FreeVPN to pick another country."
            )
        }
    }

    private static func detailLine(_ snap: TunnelSnapshot, ipPrefix: String) -> String {
        var parts: [String] = []
        if !snap.location.isEmpty {
            parts.append(snap.location)
        }
        parts.append(snap.ip.isEmpty ? "\(ipPrefix) pending" : "\(ipPrefix) \(snap.ip)")
        if !snap.providerName.isEmpty {
            parts.append(snap.providerName)
        } else if !snap.provider.isEmpty {
            parts.append(snap.provider)
        }
        return parts.joined(separator: " · ")
    }
}

@MainActor
public protocol ConnectionNotifying: AnyObject {
    func post(_ event: ConnectionEvent)
}

/// Drops every event. Used in previews and tests.
@MainActor
public final class NoopConnectionNotifier: ConnectionNotifying {
    public init() {}
    public func post(_ event: ConnectionEvent) {}
}

/// Delivers events through `UNUserNotificationCenter`.
@MainActor
public final class UserNotificationNotifier: ConnectionNotifying {
    /// Runs when the user clicks a notification. The app entry point owns the
    /// menu bar item, so it injects how to open the popover.
    public static var onOpen: (@MainActor () -> Void)?
    /// Read as each notification is built: true while the tunnel is down and
    /// the kill switch blocks traffic.
    public static var killSwitchBlocking: (@MainActor () -> Bool)?

    private var requestedAuthorization = false
    private let presenter = ForegroundPresenter()

    public init() {}

    /// `UNUserNotificationCenter.current()` raises when the process has no app
    /// bundle (for example `swift run`), so only use it from FreeVPN.app.
    public static var isSupported: Bool {
        Bundle.main.bundleIdentifier != nil && Bundle.main.bundleURL.pathExtension == "app"
    }

    public func requestAuthorizationIfNeeded() {
        guard Self.isSupported, !requestedAuthorization else { return }
        requestedAuthorization = true
        UNUserNotificationCenter.current().delegate = presenter
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    public func post(_ event: ConnectionEvent) {
        guard Self.isSupported else { return }
        requestAuthorizationIfNeeded()
        let content = NotificationContent.make(for: event, killSwitchBlocking: Self.killSwitchBlocking?() ?? false)
        let note = UNMutableNotificationContent()
        note.title = content.title
        note.body = content.body
        if case .dropped = event {
            note.sound = .default
        }
        let request = UNNotificationRequest(
            identifier: "com.usproxy.freevpn.connection",
            content: note,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { _ in }
    }
}

/// Shows banners even while the menu bar popover is the active window, and
/// opens the popover when a notification is clicked.
private final class ForegroundPresenter: NSObject, UNUserNotificationCenterDelegate, Sendable {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier else { return }
        await MainActor.run {
            UserNotificationNotifier.onOpen?()
        }
    }
}
