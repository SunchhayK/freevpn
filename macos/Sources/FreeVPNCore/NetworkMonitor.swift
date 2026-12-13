import Foundation
import Network

/// Watches the default route with `NWPathMonitor` and reports online/offline
/// changes on the main actor.
@MainActor
public final class NetworkMonitor {
    private var monitor: NWPathMonitor?
    private let queue = DispatchQueue(label: "com.usproxy.freevpn.network-monitor")
    private var lastOnline: Bool?

    public init() {}

    public func start(onChange: @escaping @MainActor (Bool) -> Void) {
        guard monitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let online = path.status == .satisfied
            Task { @MainActor in
                guard let self, self.lastOnline != online else { return }
                self.lastOnline = online
                onChange(online)
            }
        }
        monitor.start(queue: queue)
        self.monitor = monitor
    }

    public func stop() {
        monitor?.cancel()
        monitor = nil
        lastOnline = nil
    }
}
