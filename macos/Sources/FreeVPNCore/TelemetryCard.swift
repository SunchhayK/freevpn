import SwiftUI

/// Live traffic for the running tunnel: one quiet row that expands into the
/// sparkline, session totals, firewall and DNS state, and the speed test.
public struct TelemetryCard: View {
    @ObservedObject public var store: VPNStore
    @ObservedObject public var meter: TrafficMeter
    public let palette: FreeVPNPalette
    @State private var isExpanded: Bool

    public init(store: VPNStore, meter: TrafficMeter, palette: FreeVPNPalette, initiallyExpanded: Bool = false) {
        self.store = store
        self.meter = meter
        self.palette = palette
        _isExpanded = State(initialValue: initiallyExpanded)
    }

    public var body: some View {
        VStack(spacing: 0) {
            summaryRow
            if isExpanded {
                details
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    private var summaryRow: some View {
        Button {
            withAnimation(.easeInOut(duration: 0.2)) {
                isExpanded.toggle()
            }
        } label: {
            HStack(spacing: 10) {
                rate(arrow: "↓", value: meter.downloadBytesPerSec, tint: palette.emerald)
                rate(arrow: "↑", value: meter.uploadBytesPerSec, tint: palette.cyan)

                if let ping = store.status.pingMs, ping > 0 {
                    Text("\(ping) ms")
                        .font(.system(size: 11, weight: .medium).monospacedDigit())
                        .foregroundColor(palette.textSecondary)
                        .lineLimit(1)
                        .fixedSize()
                }

                Spacer(minLength: 4)

                Image(systemName: "chevron.down")
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundColor(palette.textMuted)
                    .rotationEffect(.degrees(isExpanded ? 180 : 0))
            }
            .padding(.horizontal, 12)
            .frame(height: 32)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(isExpanded ? "Hide traffic details" : "Show traffic details")
    }

    private func rate(arrow: String, value: Double, tint: Color) -> some View {
        HStack(spacing: 3) {
            Text(arrow)
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(tint)
            Text(ByteFormatting.formatRate(value))
                .font(.system(size: 11, weight: .medium).monospacedDigit())
                .foregroundColor(palette.textPrimary)
                .lineLimit(1)
        }
        .fixedSize()
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            SparklineView(
                samples: meter.samples,
                palette: palette,
                isActive: store.status.running
            )

            HStack(spacing: 10) {
                detail(
                    "Session",
                    "↓ \(ByteFormatting.formatTotalBytes(meter.sessionBytesIn))  ↑ \(ByteFormatting.formatTotalBytes(meter.sessionBytesOut))"
                )

                let pfActive = store.status.firewall || (store.status.running && store.killSwitchEnabled)
                detail("pf", pfActive ? "ON" : "OFF", accent: pfActive ? palette.emerald : palette.textMuted)
                    .help(pfActive ? "Kill switch firewall is active" : "Kill switch firewall is off")

                detail("DNS", store.status.dns.isEmpty ? "--" : store.status.dns)

                Spacer(minLength: 0)
            }

            HStack(spacing: 8) {
                Text(store.activeLocationSubtitle)
                    .font(.system(size: 10.5))
                    .foregroundColor(palette.textMuted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help("Relay: \(store.activeLocationSubtitle)")

                Spacer(minLength: 4)

                if let st = store.speedTestResult, !store.isRunningSpeedTest {
                    Text(String(format: "%.0f Mbps", st.downloadMbps))
                        .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(palette.emerald)
                        .lineLimit(1)
                        .fixedSize()
                        .help(String(format: "Last speed test: %.1f Mbps, %.0f ms", st.downloadMbps, st.latencyMs))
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
                                .font(.system(size: 10, weight: .medium))
                        }
                        Text(store.isRunningSpeedTest ? "Testing" : "Speed Test")
                            .font(.system(size: 10.5, weight: .medium))
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .foregroundColor(palette.textPrimary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(palette.cardElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
                .disabled(store.isRunningSpeedTest)
            }
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 10)
    }

    private func detail(_ label: String, _ value: String, accent: Color? = nil) -> some View {
        HStack(spacing: 4) {
            Text(label)
                .foregroundColor(palette.textMuted)
            Text(value)
                .foregroundColor(accent ?? palette.textSecondary)
        }
        .font(.system(size: 10.5, weight: .medium).monospacedDigit())
        .lineLimit(1)
        .fixedSize()
    }
}
