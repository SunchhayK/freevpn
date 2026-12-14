import SwiftUI

/// The one card that answers "am I protected?" and holds the main action.
///
/// Top: a status badge and plain-language state. Middle: the location the
/// next connect (or the live tunnel) uses. Bottom: one full-width button and,
/// while connected, a single line of live stats.
public struct HeroConnectionCard: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var running: Bool { store.status.running }
    private var transitioning: Bool { store.phase.isTransitioning }
    private var offline: Bool { !store.networkOnline && !running && !transitioning }

    private var stateColor: Color {
        if transitioning || offline { return palette.amber }
        return running ? palette.emerald : palette.textMuted
    }

    private var stateSymbol: String {
        if offline { return "wifi.slash" }
        if transitioning { return "shield.lefthalf.filled" }
        return running ? "lock.shield.fill" : "shield.slash.fill"
    }

    private var title: String {
        if offline { return "Offline" }
        switch store.phase {
        case .connected: return "Protected"
        case .connecting: return "Connecting…"
        case .rotating: return "Switching server…"
        case .disconnecting: return "Disconnecting…"
        case .disconnected: return running ? "Protected" : "Not protected"
        }
    }

    private var detail: String {
        if offline {
            return "Waiting for a network connection"
        }
        if store.phase == .disconnecting {
            return "Restoring your normal connection"
        }
        if running || transitioning {
            if let line = store.activeLocationLine, line.kind != .cities {
                return line.kind == .exit ? line.text : "Via \(line.text)"
            }
            return running ? "Verifying your new IP…" : "Finding the fastest server"
        }
        return "Your IP address and location are visible"
    }

    private var killSwitchOn: Bool {
        store.status.firewall || (running && store.killSwitchEnabled)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            statusRow
            locationRow
            primaryButton
            if running {
                LiveStatsRow(store: store, meter: store.trafficMeter, palette: palette)
            }
            alerts
        }
        .padding(14)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .stroke(running ? palette.emerald.opacity(0.35) : palette.hairline, lineWidth: 1)
        )
    }

    // MARK: Status

    private var statusRow: some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(stateColor.opacity(running || transitioning ? 0.16 : 0.12))
                Circle()
                    .stroke(stateColor.opacity(0.45), lineWidth: 1.5)
                if transitioning && !store.isPreviewMode {
                    ProgressView()
                        .controlSize(.small)
                        .tint(palette.amber)
                } else {
                    Image(systemName: stateSymbol)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(stateColor)
                }
            }
            .frame(width: 44, height: 44)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(running ? palette.emerald : palette.textPrimary)
                        .lineLimit(1)
                    if running && killSwitchOn {
                        Label("Kill switch", systemImage: "lock.fill")
                            .labelStyle(.titleAndIcon)
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(palette.emerald)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(palette.emerald.opacity(0.12))
                            .clipShape(Capsule())
                            .help("The firewall blocks traffic if the VPN drops")
                    }
                }
                HStack(spacing: 5) {
                    Text(detail)
                        .font(.system(size: 12))
                        .foregroundColor(palette.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    if running {
                        ipButton
                    }
                }
            }

            Spacer(minLength: 0)
        }
    }

    // MARK: Location

    private var providerLine: String {
        if running {
            return store.activeProviderBadgeText
        }
        let base = store.isAutoRouting ? "Fastest server" : store.activeProviderDisplayName
        if let country = store.countries.first(where: {
            $0.code.caseInsensitiveCompare(store.activeCountryCode) == .orderedSame
        }) {
            let count = country.servers == 1 ? "1 server" : "\(country.servers) servers"
            return "\(base) · \(count)"
        }
        return base
    }

    private var locationRow: some View {
        HStack(spacing: 10) {
            Text(FlagHelper.flag(for: store.activeCountryCode))
                .font(.system(size: 24))
                .frame(width: 30)

            VStack(alignment: .leading, spacing: 2) {
                Text(store.activeCountryDisplayName)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(palette.textPrimary)
                    .lineLimit(1)
                HStack(spacing: 4) {
                    if store.isAutoRouting {
                        Image(systemName: "bolt.fill")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundColor(palette.emerald)
                    }
                    Text(providerLine)
                        .font(.system(size: 11))
                        .foregroundColor(palette.textMuted)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 6)

            if running {
                CircleIconButton(
                    symbol: "arrow.triangle.2.circlepath",
                    palette: palette,
                    help: store.status.autoProvider ? "Switch to the next fastest server" : "Switch to a new server"
                ) {
                    Task { await store.rotate() }
                }
                .disabled(transitioning)
            }
        }
        .padding(10)
        .background(palette.cardElevated.opacity(0.7))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder
    private var ipButton: some View {
        let ip = store.status.displayIP
        if !ip.isEmpty {
            Text("·")
                .font(.system(size: 12))
                .foregroundColor(palette.textMuted)
            Button {
                store.copyIPToClipboard()
            } label: {
                HStack(spacing: 3) {
                    Text(store.copiedIP ? "Copied" : ip)
                        .font(.system(size: 11.5, weight: .medium, design: store.copiedIP ? .default : .monospaced))
                        .lineLimit(1)
                        .fixedSize()
                    Image(systemName: store.copiedIP ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 9, weight: .semibold))
                }
                .foregroundColor(store.copiedIP ? palette.emerald : palette.textSecondary)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Your VPN IP address. Click to copy.")
        }
    }

    // MARK: Primary action

    private var primaryTitle: String {
        switch store.phase {
        case .connecting: return "Connecting…"
        case .rotating: return "Switching…"
        case .disconnecting: return "Disconnecting…"
        case .connected: return "Disconnect"
        case .disconnected: return running ? "Disconnect" : "Connect"
        }
    }

    private var buttonForeground: Color {
        if transitioning { return palette.amber }
        return running ? palette.textPrimary : .white
    }

    private var buttonBackground: Color {
        if transitioning { return palette.amber.opacity(0.14) }
        return running ? palette.cardElevated : palette.emerald
    }

    private var buttonBorder: Color {
        if transitioning { return palette.amber.opacity(0.4) }
        return running ? palette.textMuted.opacity(0.35) : Color.clear
    }

    private var primaryButton: some View {
        Button {
            Task { await store.toggleConnection() }
        } label: {
            HStack(spacing: 7) {
                if transitioning && !store.isPreviewMode {
                    ProgressView()
                        .controlSize(.small)
                        .tint(palette.amber)
                } else if !transitioning {
                    Image(systemName: "power")
                        .font(.system(size: 13, weight: .bold))
                }
                Text(primaryTitle)
                    .font(.system(size: 14, weight: .semibold))
            }
            .frame(maxWidth: .infinity)
            .frame(height: 38)
            .foregroundColor(buttonForeground)
            .background(buttonBackground)
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(buttonBorder, lineWidth: 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
        .disabled(transitioning || offline)
        .opacity(offline ? 0.55 : 1)
        .help(offline ? "Reconnect to a network first" : (running ? "Disconnect VPN" : "Connect to \(store.activeCountryDisplayName)"))
    }

    // MARK: Rare alerts

    @ViewBuilder
    private var alerts: some View {
        if store.status.killSwitchBlocked {
            InlineAlert(
                symbol: "exclamationmark.triangle.fill",
                message: "Kill switch is blocking all traffic.",
                tint: palette.amber,
                palette: palette,
                actionTitle: "Restore Network",
                action: { Task { await store.restoreNetwork() } }
            )
        } else if !store.isOneClickEnabled && !running && !transitioning && !offline && !store.oneClickPromptDismissed {
            // Dismissable for this launch; it stays one click away in the ⋯ menu.
            InlineAlert(
                symbol: "bolt.shield.fill",
                message: store.needsHelperUpdate ? "One-Click Connect needs an update." : "Skip the password prompt.",
                tint: palette.cyan,
                palette: palette,
                actionTitle: store.isConfiguringHelper ? "Setting up…" : (store.needsHelperUpdate ? "Update" : "Set Up"),
                action: { Task { await store.enableOneClick() } },
                onDismiss: { store.oneClickPromptDismissed = true }
            )
            .disabled(store.isConfiguringHelper)
        }

        if let error = store.lastError, !error.isEmpty {
            InlineAlert(
                symbol: "exclamationmark.circle.fill",
                message: error,
                tint: palette.danger,
                palette: palette,
                actionTitle: nil,
                action: nil,
                onDismiss: { store.lastError = nil }
            )
        }
    }
}

/// ↓ download · ↑ upload · session time, in one quiet line.
private struct LiveStatsRow: View {
    @ObservedObject var store: VPNStore
    @ObservedObject var meter: TrafficMeter
    let palette: FreeVPNPalette

    var body: some View {
        HStack(spacing: 0) {
            stat(symbol: "arrow.down", tint: palette.emerald, text: ByteFormatting.formatRate(meter.downloadBytesPerSec), help: "Download speed")
            Spacer(minLength: 4)
            stat(symbol: "arrow.up", tint: palette.cyan, text: ByteFormatting.formatRate(meter.uploadBytesPerSec), help: "Upload speed")
            Spacer(minLength: 4)
            stat(symbol: "clock", tint: palette.textMuted, text: ByteFormatting.formatDuration(seconds: store.elapsedSeconds), help: "Time connected")
        }
        .padding(.horizontal, 4)
    }

    private func stat(symbol: String, tint: Color, text: String, help: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.system(size: 10, weight: .bold))
                .foregroundColor(tint)
            Text(text)
                .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                .foregroundColor(palette.textSecondary)
                .lineLimit(1)
                .fixedSize()
        }
        .help(help)
    }
}

/// A one-line notice with an optional action, used for rare states only.
struct InlineAlert: View {
    let symbol: String
    let message: String
    let tint: Color
    let palette: FreeVPNPalette
    let actionTitle: String?
    let action: (() -> Void)?
    var onDismiss: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(tint)
            Text(message)
                .font(.system(size: 11.5))
                .foregroundColor(palette.textPrimary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.plain)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(tint)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(tint.opacity(0.14))
                    .clipShape(Capsule())
            }
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 18, height: 18)
                }
                .buttonStyle(.plain)
                .help("Dismiss")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(tint.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).stroke(tint.opacity(0.25), lineWidth: 1))
    }
}

/// Small round icon button used in cards.
struct CircleIconButton: View {
    let symbol: String
    let palette: FreeVPNPalette
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(palette.textSecondary)
                .frame(width: 28, height: 28)
                .background(palette.cardBackground)
                .clipShape(Circle())
                .overlay(Circle().stroke(palette.hairline, lineWidth: 1))
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .help(help)
    }
}
