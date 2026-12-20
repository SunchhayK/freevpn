import XCTest
@testable import FreeVPNCore

@MainActor
final class TrafficMeterTests: XCTestCase {
    func testBaselineAndDeltaRatesFromNativeInterface() {
        final class CounterBox: @unchecked Sendable {
            var current = InterfaceCounters(bytesIn: 10_000, bytesOut: 5_000, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { iface in
            iface == "utun4" ? box.current : nil
        }

        // First sample establishes baseline without spiking
        meter.sample(running: true, tunnelIf: "utun4", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1001)
        XCTAssertEqual(meter.downloadBytesPerSec, 0)
        XCTAssertEqual(meter.uploadBytesPerSec, 0)
        XCTAssertEqual(meter.samples.count, 1)

        // 1 second later with +2048 down, +1024 up
        box.current = InterfaceCounters(bytesIn: 12_048, bytesOut: 6_024, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun4", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1002)
        XCTAssertEqual(meter.downloadBytesPerSec, 2048, accuracy: 0.01)
        XCTAssertEqual(meter.uploadBytesPerSec, 1024, accuracy: 0.01)
        XCTAssertEqual(meter.sessionBytesIn, 2048)
        XCTAssertEqual(meter.sessionBytesOut, 1024)
    }

    func test32BitCounterWraparound() {
        final class CounterBox: @unchecked Sendable {
            var current = InterfaceCounters(bytesIn: UInt64(UInt32.max) - 99, bytesOut: 100, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { _ in box.current }

        meter.sample(running: true, tunnelIf: "utun3", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1000)
        // Wrapped past UInt32.max by 400 bytes -> total delta = 100 + 400 = 500 bytes
        box.current = InterfaceCounters(bytesIn: 400, bytesOut: 300, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun3", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1001)

        XCTAssertEqual(meter.downloadBytesPerSec, 500, accuracy: 0.01)
        XCTAssertEqual(meter.uploadBytesPerSec, 200, accuracy: 0.01)
        XCTAssertEqual(meter.sessionBytesIn, 500)
    }

    func testFallbackToStatusBytesWhenInterfaceUnavailable() {
        let meter = TrafficMeter { _ in nil }

        meter.sample(running: true, tunnelIf: "", connectedAt: 500, fallbackBytesIn: 1000, fallbackBytesOut: 250, now: 500)
        XCTAssertEqual(meter.sessionBytesIn, 1000)
        XCTAssertEqual(meter.sessionBytesOut, 250)

        meter.sample(running: true, tunnelIf: "", connectedAt: 500, fallbackBytesIn: 5000, fallbackBytesOut: 1250, now: 502)
        XCTAssertEqual(meter.downloadBytesPerSec, 2000, accuracy: 0.01)
        XCTAssertEqual(meter.uploadBytesPerSec, 500, accuracy: 0.01)
        XCTAssertEqual(meter.sessionBytesIn, 5000)
    }

    func testSixtySampleWindowCapAndDisconnectReset() {
        let meter = TrafficMeter { _ in InterfaceCounters(bytesIn: 100, bytesOut: 50, is32BitCounter: true) }

        for i in 0..<75 {
            meter.sample(running: true, tunnelIf: "utun1", connectedAt: 100, fallbackBytesIn: 0, fallbackBytesOut: 0, now: Double(100 + i))
        }
        XCTAssertEqual(meter.samples.count, 60)

        meter.sample(running: false, tunnelIf: "", connectedAt: nil, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 200)
        XCTAssertTrue(meter.samples.isEmpty)
        XCTAssertEqual(meter.sessionBytesIn, 0)
        XCTAssertEqual(meter.downloadBytesPerSec, 0)
    }

    /// OpenVPN recreating its utun under the same name (a soft restart after
    /// sleep) starts the counter again from zero. That is not a wrap past
    /// 4 GiB: reading it as one added ~4 GB to the session in one second.
    func testCounterResetOnTheSameInterfaceIsNotAWrap() {
        final class CounterBox: @unchecked Sendable {
            var current = InterfaceCounters(bytesIn: 80_000_000, bytesOut: 9_000_000, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { _ in box.current }
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1000)
        box.current = InterfaceCounters(bytesIn: 80_100_000, bytesOut: 9_050_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1001)
        XCTAssertEqual(meter.sessionBytesIn, 100_000)

        box.current = InterfaceCounters(bytesIn: 3_000, bytesOut: 1_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1002)

        XCTAssertEqual(meter.downloadBytesPerSec, 3_000, accuracy: 0.01)
        XCTAssertEqual(meter.uploadBytesPerSec, 1_000, accuracy: 0.01)
        XCTAssertEqual(meter.sessionBytesIn, 103_000)
        XCTAssertEqual(meter.sessionBytesOut, 51_000)
    }

    /// The same reset, but noticed after a long gap (sleep, a stalled tick).
    /// Scaling the plausible wrap with the gap let any drop pass as a 4 GiB
    /// wrap once the gap passed about 3.4 s.
    func testCounterResetAfterALongGapIsNotAWrap() {
        final class CounterBox: @unchecked Sendable {
            var current = InterfaceCounters(bytesIn: 80_000_000, bytesOut: 9_000_000, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { _ in box.current }
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1000)
        box.current = InterfaceCounters(bytesIn: 80_100_000, bytesOut: 9_050_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1001)

        box.current = InterfaceCounters(bytesIn: 3_000, bytesOut: 1_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun5", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1601)

        XCTAssertEqual(meter.sessionBytesIn, 103_000)
        XCTAssertEqual(meter.sessionBytesOut, 51_000)
        XCTAssertLessThan(meter.downloadBytesPerSec, 10)
    }

    /// A real wrap is still a wrap after a gap: the counter was near the top.
    func testWrapAfterALongGapIsStillAWrap() {
        final class CounterBox: @unchecked Sendable {
            var current = InterfaceCounters(bytesIn: UInt64(UInt32.max) - 99, bytesOut: 100, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { _ in box.current }
        meter.sample(running: true, tunnelIf: "utun3", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1000)
        box.current = InterfaceCounters(bytesIn: 400, bytesOut: 300, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun3", connectedAt: 1000, fallbackBytesIn: 0, fallbackBytesOut: 0, now: 1030)
        XCTAssertEqual(meter.sessionBytesIn, 500)
    }

    /// The interface vanishing for a moment switches the meter to the CLI's
    /// byte counts, which count from a different zero. Differencing one
    /// against the other produced a spike; the switch now only re-baselines.
    func testSwitchingBetweenInterfaceAndStatusCountersDoesNotSpike() {
        final class CounterBox: @unchecked Sendable {
            var current: InterfaceCounters? = InterfaceCounters(bytesIn: 2_000_000_000, bytesOut: 500_000_000, is32BitCounter: true)
        }
        let box = CounterBox()
        let meter = TrafficMeter { _ in box.current }
        meter.sample(running: true, tunnelIf: "utun6", connectedAt: 1000, fallbackBytesIn: 7_000_000, fallbackBytesOut: 1_000_000, now: 1000)
        box.current = InterfaceCounters(bytesIn: 2_000_010_000, bytesOut: 500_005_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun6", connectedAt: 1000, fallbackBytesIn: 7_000_000, fallbackBytesOut: 1_000_000, now: 1001)
        XCTAssertEqual(meter.sessionBytesIn, 10_000)

        box.current = nil
        meter.sample(running: true, tunnelIf: "utun6", connectedAt: 1000, fallbackBytesIn: 7_000_000, fallbackBytesOut: 1_000_000, now: 1002)
        XCTAssertEqual(meter.downloadBytesPerSec, 0, accuracy: 0.01, "a source switch is not traffic")
        XCTAssertLessThan(meter.sessionBytesIn, 1_000_000_000)

        meter.sample(running: true, tunnelIf: "utun6", connectedAt: 1000, fallbackBytesIn: 7_004_000, fallbackBytesOut: 1_001_000, now: 1003)
        XCTAssertEqual(meter.downloadBytesPerSec, 4_000, accuracy: 0.01)

        box.current = InterfaceCounters(bytesIn: 2_000_030_000, bytesOut: 500_009_000, is32BitCounter: true)
        meter.sample(running: true, tunnelIf: "utun6", connectedAt: 1000, fallbackBytesIn: 7_004_000, fallbackBytesOut: 1_001_000, now: 1004)
        XCTAssertEqual(meter.downloadBytesPerSec, 0, accuracy: 0.01)
        XCTAssertLessThan(meter.sessionBytesIn, 1_000_000_000)
    }
}
