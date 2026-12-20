import Darwin
import Foundation

public struct InterfaceCounters: Sendable, Equatable {
    public let bytesIn: UInt64
    public let bytesOut: UInt64
    public let is32BitCounter: Bool

    public init(bytesIn: UInt64, bytesOut: UInt64, is32BitCounter: Bool = true) {
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.is32BitCounter = is32BitCounter
    }
}

public struct TrafficSample: Identifiable, Sendable, Equatable {
    public let id: Int
    public let downloadBytesPerSec: Double
    public let uploadBytesPerSec: Double

    public init(id: Int, downloadBytesPerSec: Double, uploadBytesPerSec: Double) {
        self.id = id
        self.downloadBytesPerSec = downloadBytesPerSec
        self.uploadBytesPerSec = uploadBytesPerSec
    }
}

public enum DarwinInterfaceReader {
    /// Reads `if_data.ifi_ibytes` and `if_data.ifi_obytes` for `interfaceName` (e.g., `utun4`) via `getifaddrs()`.
    public static func readCounters(for interfaceName: String) -> InterfaceCounters? {
        let trimmed = interfaceName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return nil
        }
        defer { freeifaddrs(firstAddr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }

            guard let sa = current.pointee.ifa_addr,
                  sa.pointee.sa_family == UInt8(AF_LINK),
                  let cName = current.pointee.ifa_name,
                  String(cString: cName) == trimmed,
                  let rawData = current.pointee.ifa_data else {
                continue
            }

            let ifData = rawData.assumingMemoryBound(to: if_data.self).pointee
            return InterfaceCounters(
                bytesIn: UInt64(ifData.ifi_ibytes),
                bytesOut: UInt64(ifData.ifi_obytes),
                is32BitCounter: true
            )
        }

        return nil
    }
}

@MainActor
public final class TrafficMeter: ObservableObject {
    public static let maxSamples = 60

    @Published public private(set) var downloadBytesPerSec: Double = 0
    @Published public private(set) var uploadBytesPerSec: Double = 0
    @Published public private(set) var sessionBytesIn: UInt64 = 0
    @Published public private(set) var sessionBytesOut: UInt64 = 0
    @Published public private(set) var samples: [TrafficSample] = []

    public typealias InterfaceReader = @Sendable (String) -> InterfaceCounters?

    private let interfaceReader: InterfaceReader
    private var trackedInterface: String = ""
    private var trackedConnectedAt: Double?
    private var lastCounters: InterfaceCounters?
    private var lastSampleTime: TimeInterval?
    private var nextSampleId: Int = 0

    public init(interfaceReader: @escaping InterfaceReader = DarwinInterfaceReader.readCounters) {
        self.interfaceReader = interfaceReader
    }

    public func reset() {
        downloadBytesPerSec = 0
        uploadBytesPerSec = 0
        sessionBytesIn = 0
        sessionBytesOut = 0
        samples = []
        trackedInterface = ""
        trackedConnectedAt = nil
        lastCounters = nil
        lastSampleTime = nil
    }

    /// Updates live rates from Darwin `getifaddrs()` on `tunnelIf` when available, falling back to `fallbackBytesIn`/`fallbackBytesOut`.
    public func sample(
        running: Bool,
        tunnelIf: String,
        connectedAt: Double?,
        fallbackBytesIn: UInt64,
        fallbackBytesOut: UInt64,
        now: TimeInterval = Date().timeIntervalSince1970
    ) {
        guard running else {
            if !samples.isEmpty || downloadBytesPerSec != 0 || uploadBytesPerSec != 0 {
                reset()
            }
            return
        }

        if trackedInterface != tunnelIf || trackedConnectedAt != connectedAt {
            reset()
            trackedInterface = tunnelIf
            trackedConnectedAt = connectedAt
        }

        let counters: InterfaceCounters
        if let native = interfaceReader(tunnelIf) {
            counters = native
        } else {
            counters = InterfaceCounters(
                bytesIn: fallbackBytesIn,
                bytesOut: fallbackBytesOut,
                is32BitCounter: false
            )
        }

        guard let previous = lastCounters, let prevTime = lastSampleTime else {
            lastCounters = counters
            lastSampleTime = now
            // Establish baseline without an artificial initial spike; keep status totals if fallback has them.
            if !counters.is32BitCounter {
                sessionBytesIn = counters.bytesIn
                sessionBytesOut = counters.bytesOut
            }
            appendSample(down: 0, up: 0)
            return
        }

        // The interface counters and the CLI's byte counts start from
        // different zeros. When the source changes (the utun vanished for a
        // moment, or came back) only re-baseline; a difference across the two
        // is not traffic.
        if previous.is32BitCounter != counters.is32BitCounter {
            lastCounters = counters
            lastSampleTime = now
            downloadBytesPerSec = 0
            uploadBytesPerSec = 0
            if !counters.is32BitCounter {
                sessionBytesIn = max(sessionBytesIn, counters.bytesIn)
                sessionBytesOut = max(sessionBytesOut, counters.bytesOut)
            }
            appendSample(down: 0, up: 0)
            return
        }

        let elapsed = max(0.25, now - prevTime)
        let deltaIn = computeDelta(previous: previous.bytesIn, current: counters.bytesIn, is32Bit: counters.is32BitCounter, elapsed: elapsed)
        let deltaOut = computeDelta(previous: previous.bytesOut, current: counters.bytesOut, is32Bit: counters.is32BitCounter, elapsed: elapsed)

        let downRate = Double(deltaIn) / elapsed
        let upRate = Double(deltaOut) / elapsed

        downloadBytesPerSec = downRate
        uploadBytesPerSec = upRate

        if counters.is32BitCounter {
            sessionBytesIn &+= deltaIn
            sessionBytesOut &+= deltaOut
        } else {
            sessionBytesIn = max(sessionBytesIn &+ deltaIn, counters.bytesIn)
            sessionBytesOut = max(sessionBytesOut &+ deltaOut, counters.bytesOut)
        }

        lastCounters = counters
        lastSampleTime = now

        appendSample(down: downRate, up: upRate)
    }

    public func seedPreviewSamples(_ previewSamples: [TrafficSample], totalIn: UInt64, totalOut: UInt64) {
        samples = Array(previewSamples.suffix(Self.maxSamples))
        downloadBytesPerSec = samples.last?.downloadBytesPerSec ?? 0
        uploadBytesPerSec = samples.last?.uploadBytesPerSec ?? 0
        sessionBytesIn = totalIn
        sessionBytesOut = totalOut
        nextSampleId = (samples.last?.id ?? 0) + 1
    }

    private func appendSample(down: Double, up: Double) {
        nextSampleId += 1
        samples.append(TrafficSample(id: nextSampleId, downloadBytesPerSec: down, uploadBytesPerSec: up))
        if samples.count > Self.maxSamples {
            samples.removeFirst(samples.count - Self.maxSamples)
        }
    }

    /// Fastest link a wrap can be believed on: 10 Gbit/s.
    static let maxPlausibleBytesPerSec: Double = 1_250_000_000
    /// The longest gap the wrap test scales with. Samples are a second
    /// apart; a longer gap is sleep or a stalled tick, and scaling with it
    /// let any reset pass as a wrap once the gap passed about 3.4 s.
    static let maxWrapWindow: TimeInterval = 2

    private func computeDelta(previous: UInt64, current: UInt64, is32Bit: Bool, elapsed: TimeInterval) -> UInt64 {
        if current >= previous {
            return current - previous
        }
        if is32Bit {
            // A 32-bit counter that went down either wrapped past 4 GiB or was
            // reset (OpenVPN recreated the utun under the same name). Only a
            // counter that was close to the top can have wrapped in one sample.
            // Past a short gap there is no telling the two apart, and a reset
            // read as a wrap is a 4 GiB spike, so the window stays short.
            let wrapped = (UInt64(UInt32.max) - previous) + current + 1
            if Double(wrapped) <= Self.maxPlausibleBytesPerSec * min(elapsed, Self.maxWrapWindow) {
                return wrapped
            }
        }
        return current
    }
}
