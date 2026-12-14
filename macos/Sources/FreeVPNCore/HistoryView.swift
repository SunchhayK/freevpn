import SwiftUI

public struct HistoryView: View {
    @Environment(\.colorScheme) private var colorScheme
    @ObservedObject var history: ConnectionHistoryStore
    @State private var confirmClear = false

    public init(history: ConnectionHistoryStore) {
        self.history = history
    }

    public var body: some View {
        let summary = history.summary

        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                HistoryStatTile(title: "Sessions", value: "\(summary.sessionCount)", symbol: "number")
                HistoryStatTile(title: "Connected", value: Self.formatHours(summary.totalDuration), symbol: "clock")
                HistoryStatTile(title: "Downloaded", value: ByteFormatting.formatTotalBytes(summary.totalBytesIn), symbol: "arrow.down")
                HistoryStatTile(title: "Uploaded", value: ByteFormatting.formatTotalBytes(summary.totalBytesOut), symbol: "arrow.up")
            }

            HStack(spacing: 4) {
                if let top = summary.topCountryCode {
                    Text("Most used: \(FlagHelper.flag(for: top)) \(Self.countryName(for: top))")
                }
                if summary.dropCount > 0 {
                    if summary.topCountryCode != nil {
                        Text("·")
                    }
                    Text("\(summary.dropCount) dropped")
                        .foregroundColor(FreeVPNPalette.forColorScheme(colorScheme).amber)
                }
                Spacer()
                Button("Clear History…") { confirmClear = true }
                    .disabled(history.sessions.isEmpty)
            }
            .font(.callout)
            .foregroundColor(.secondary)

            if history.sessions.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "clock.arrow.circlepath")
                        .font(.system(size: 28))
                        .foregroundColor(.secondary)
                    Text("No sessions yet")
                        .font(.headline)
                    Text("Finished connections show up here with their duration and traffic.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(history.sessions) { session in
                    HistoryRow(session: session)
                        .listRowSeparator(.visible)
                }
                .listStyle(.inset)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.primary.opacity(0.08), lineWidth: 1)
                )
            }
        }
        .confirmationDialog("Clear all connection history?", isPresented: $confirmClear) {
            Button("Clear History", role: .destructive) { history.clear() }
        }
    }

    /// Full country name for the summary line, so it matches the rows below.
    static func countryName(for code: String) -> String {
        Locale.current.localizedString(forRegionCode: code.uppercased()) ?? code.uppercased()
    }

    static func formatHours(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        if hours > 0 {
            return "\(hours)h \(minutes)m"
        }
        if minutes > 0 {
            return "\(minutes)m"
        }
        return "\(total)s"
    }
}

private struct HistoryStatTile: View {
    let title: String
    let value: String
    let symbol: String

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(title, systemImage: symbol)
                .font(.caption)
                .foregroundColor(.secondary)
            Text(value)
                .font(.system(size: 15, weight: .semibold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.04)))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.07), lineWidth: 1))
    }
}

private struct HistoryRow: View {
    let session: ConnectionSession

    private static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.doesRelativeDateFormatting = true
        return formatter
    }()

    private var reasonLabel: (String, String, Color) {
        switch session.endReason {
        case .user: return ("Disconnected", "power", .secondary)
        case .dropped: return ("Dropped", "exclamationmark.triangle.fill", .orange)
        case .rotated: return ("Rotated", "arrow.triangle.2.circlepath", .blue)
        case .switched: return ("Switched", "arrow.left.arrow.right", .blue)
        case .unknown: return ("Ended", "stop.circle", .secondary)
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            Text(FlagHelper.flag(for: session.countryCode))
                .font(.system(size: 20))
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(session.countryName.isEmpty ? session.countryCode : session.countryName)
                        .font(.system(size: 12.5, weight: .semibold))
                        .lineLimit(1)
                    Text(subtitleParts.joined(separator: " · "))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                }
                Text(Self.dateFormatter.string(from: session.startedAt))
                    .font(.system(size: 10.5))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                // Same shape as the Connected tile above ("1h 30m"), not a stopwatch.
                Text(HistoryView.formatHours(session.duration))
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
                Text("↓\(ByteFormatting.formatTotalBytes(session.bytesIn))  ↑\(ByteFormatting.formatTotalBytes(session.bytesOut))")
                    .font(.system(size: 10.5).monospacedDigit())
                    .foregroundColor(.secondary)
            }
            // Icon plus word: the icons alone did not say what ended the session.
            VStack(spacing: 2) {
                Image(systemName: reasonLabel.1)
                    .foregroundColor(reasonLabel.2)
                Text(reasonLabel.0)
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }
            .frame(width: 78)
            .help(reasonLabel.0)
        }
        .padding(.vertical, 3)
        .help(session.server.isEmpty ? reasonLabel.0 : "\(reasonLabel.0) · \(session.server)")
    }

    /// City and provider, quiet next to the country name.
    private var subtitleParts: [String] {
        let provider = session.providerName.isEmpty ? session.provider : session.providerName
        return [session.location ?? "", provider].filter { !$0.isEmpty }
    }
}
