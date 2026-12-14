import Foundation
import Network

/// Watches the default route with `NWPathMonitor` and reports online/offline
/// changes on the main actor, plus a route change that stays online (another
/// Wi-Fi network, a cable plugged in) so the tunnel can be re-checked.
@MainActor
public final class NetworkMonitor {
    private var monitor: NWPathMonitor?
    private let queue = DispatchQueue(label: "com.usproxy.freevpn.network-monitor")
    private var lastOnline: Bool?
    private var lastSignature: String?

    public init() {}

    public func start(
        onChange: @escaping @MainActor (Bool) -> Void,
        onPathChange: (@MainActor () -> Void)? = nil
    ) {
        guard monitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let online = path.status == .satisfied
            let signature = Self.signature(of: path)
            Task { @MainActor in
                guard let self else { return }
                let onlineChanged = self.lastOnline != online
                let routeChanged = self.lastSignature != nil && self.lastSignature != signature
                self.lastOnline = online
                self.lastSignature = signature
                if onlineChanged {
                    onChange(online)
                } else if routeChanged && online {
                    onPathChange?()
                }
            }
        }
        monitor.start(queue: queue)
        self.monitor = monitor
    }

    /// Interfaces and gateways, so a move between networks is visible even
    /// when both are "online".
    nonisolated static func signature(of path: NWPath) -> String {
        let interfaces = path.availableInterfaces.map(\.name).sorted().joined(separator: ",")
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
        return interfaces + "|" + gateways
    }

    public func stop() {
        monitor?.cancel()
        monitor = nil
        lastOnline = nil
        lastSignature = nil
    }
}
