import SwiftUI

public struct TelemetryCard: View {
    @ObservedObject public var store: VPNStore
    @ObservedObject public var meter: TrafficMeter
    public let palette: FreeVPNPalette

    public init(store: VPNStore, meter: TrafficMeter, palette: FreeVPNPalette) {
        self.store = store
        self.meter = meter
        self.palette = palette
    }

    public var body: some View {
        VStack(spacing: 6) {
            HStack(spacing: 6) {
                HStack(spacing: 2) {
                    Text("↓")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundColor(palette.emerald)
                        .fixedSize()
                    Text(ByteFormatting.formatRate(meter.downloadBytesPerSec))
                        .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(palette.textPrimary)
                        .lineLimit(1)
                        .fixedSize()
                }

                HStack(spacing: 2) {
                    Text("↑")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundColor(palette.cyan)
                        .fixedSize()
                    Text(ByteFormatting.formatRate(meter.uploadBytesPerSec))
                        .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(palette.textPrimary)
                        .lineLimit(1)
                        .fixedSize()
                }

                Spacer(minLength: 2)

                if let st = store.speedTestResult {
                    Text(String(format: "%.0fM · %.0fms", st.downloadMbps, st.latencyMs))
                        .font(.system(size: 9.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(palette.emerald)
                        .lineLimit(1)
                        .fixedSize()
                }

                Button {
                    Task { await store.runSpeedTest() }
                } label: {
                    HStack(spacing: 4) {
                        if store.isRunningSpeedTest {
                            ProgressView()
                                .controlSize(.mini)
                        } else {
                            Image(systemName: "speedometer")
                                .font(.system(size: 10, weight: .semibold))
                        }
                        Text(store.isRunningSpeedTest ? "Testing" : "Speed Test")
                            .font(.system(size: 10, weight: .semibold))
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .foregroundColor(palette.textPrimary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3.5)
                    .background(palette.cardElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(palette.hairline, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
                .disabled(store.isRunningSpeedTest)
            }

            SparklineView(
                samples: meter.samples,
                palette: palette,
                isActive: store.status.running
            )

            HStack(spacing: 5) {
                TelemetryChip(
                    label: "↓ \(ByteFormatting.formatTotalBytes(meter.sessionBytesIn)) / ↑ \(ByteFormatting.formatTotalBytes(meter.sessionBytesOut))",
                    palette: palette
                )

                let pingText = store.status.pingMs.flatMap { $0 > 0 ? "\($0) ms" : nil } ?? "-- ms"
                TelemetryChip(label: pingText, palette: palette)

                let pfActive = store.status.firewall || (store.status.running && store.killSwitchEnabled)
                TelemetryChip(
                    label: pfActive ? "pf ON" : "pf OFF",
                    accent: pfActive ? palette.emerald : palette.textMuted,
                    palette: palette
                )

                let dnsText = store.status.dns.isEmpty ? "--" : store.status.dns
                TelemetryChip(label: "DNS \(dnsText)", palette: palette)
            }
        }
        .padding(10)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 11))
        .overlay(
            RoundedRectangle(cornerRadius: 11)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }
}

private struct TelemetryChip: View {
    let label: String
    var accent: Color? = nil
    let palette: FreeVPNPalette

    var body: some View {
        Text(label)
            .font(.system(size: 9.5, weight: .medium).monospacedDigit())
            .foregroundColor(accent ?? palette.textSecondary)
            .lineLimit(1)
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(palette.cardElevated)
            .clipShape(RoundedRectangle(cornerRadius: 5))
    }
}
