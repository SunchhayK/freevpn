import SwiftUI

/// The one card that answers "am I protected?" and holds the main action.
///
/// Top: a status ring, the state in plain words, and where you exit. Below:
/// one full-width button (plus a small rotate button while connected) and,
/// while connected, a single line with speeds and the copyable VPN IP.
public struct HeroConnectionCard: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var running: Bool { store.status.running }
    private var transitioning: Bool { store.phase.isTransitioning }
    private var offline: Bool { !store.networkOnline && !running && !transitioning }
    /// Tunnel is up but the Mac has no network underneath it.
    private var runningOffline: Bool { running && !store.networkOnline && !transitioning }
    /// Auto-reconnect is counting down or waiting for the network.
    private var reconnectPending: Bool { store.reconnectState.isActive && !running && !transitioning }
    /// Connecting while the old tunnel is still up: a country switch.
    private var switching: Bool { store.phase == .connecting && running }
    /// A switch or rotation normally takes a few seconds. Past this, offer a way out.
    private static let stuckAfter: TimeInterval = 20
    private func stuckSeconds(at date: Date) -> Int? {
        guard switching || store.phase == .rotating, let started = store.transitionStartedAt else { return nil }
        let elapsed = date.timeIntervalSince(started)
        return elapsed >= Self.stuckAfter ? Int(elapsed) : nil
    }

    private var stateColor: Color {
        if offline { return palette.textMuted }
        if transitioning || runningOffline { return palette.amber }
        return running ? palette.emerald : palette.textMuted
    }

    private var stateSymbol: String {
        if offline || runningOffline { return "wifi.slash" }
        if transitioning { return "shield.lefthalf.filled" }
        return running ? "lock.shield.fill" : "shield.slash.fill"
    }

    private var title: String {
        if offline || runningOffline { return "No internet" }
        switch store.phase {
        case .connected: return "Protected"
        case .connecting: return switching ? "Switching…" : "Connecting…"
        case .rotating: return "Switching server…"
        case .disconnecting: return "Disconnecting…"
        case .disconnected: return running ? "Protected" : "Not protected"
        }
    }

    /// Second line under the title. While connected it is the exit location.
    private var detail: String {
        if reconnectPending {
            // The banner above carries the specifics.
            return "Auto-reconnect is on"
        }
        if runningOffline {
            return "Tunnel up · waiting for network"
        }
        if offline {
            return "Waiting for a network connection"
        }
        switch store.phase {
        case .disconnecting:
            return "Restoring your normal connection"
        case .connecting:
            // Same shape as the connected line: place first, then what qualifies it.
            let target = store.countryName(for: store.selectedCountryCode)
            return store.connectingTargetLocation.isEmpty ? target : "\(store.connectingTargetLocation) · \(target)"
        case .rotating:
            return "\(store.activeCountryDisplayName) · picking another server"
        case .connected, .disconnected:
            break
        }
        if running {
            if let line = store.activeLocationLine, line.kind != .cities {
                return "\(line.text) · \(store.activeProviderBadgeText)"
            }
            return "Verifying your new IP…"
        }
        return "Your IP address and location are visible"
    }

    /// Only claim the firewall is up when the backend says pf is active.
    private var killSwitchOn: Bool { store.status.firewall }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            statusRow
            actionRow
            // Hidden mid-switch too: those numbers belong to the old tunnel.
            if running && !runningOffline && !transitioning {
                LiveStatsRow(store: store, meter: store.trafficMeter, palette: palette)
            }
            if (store.isRunningSpeedTest || store.speedTestResult != nil) && !runningOffline && !transitioning {
                speedTestLine
            }
            alerts
        }
        .padding(14)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(runningOffline || (running && transitioning) ? palette.amber.opacity(0.35) : (running ? palette.emerald.opacity(0.35) : palette.hairline), lineWidth: 1)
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
                if transitioning && !reduceMotion {
                    SpinnerArc(color: palette.amber, lineWidth: 2.5)
                        .frame(width: 20, height: 20)
                } else {
                    Image(systemName: stateSymbol)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(stateColor)
                }
            }
            .frame(width: 44, height: 44)
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(running && !runningOffline && !transitioning ? palette.emerald : palette.textPrimary)
                        .lineLimit(1)
                    if running && killSwitchOn && !runningOffline && !transitioning {
                        Label("Kill switch on", systemImage: "lock.fill")
                            .labelStyle(.titleAndIcon)
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(palette.emerald)
                            .padding(.top, 3)
                            .help("The firewall blocks all traffic if the VPN drops. Change this in Settings.")
                    }
                    if switching {
                        // The one thing that matters mid-switch: is traffic exposed right now?
                        Label(store.killSwitchEnabled ? "Traffic blocked" : "Briefly exposed",
                              systemImage: store.killSwitchEnabled ? "lock.fill" : "lock.open.fill")
                            .labelStyle(.titleAndIcon)
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(store.killSwitchEnabled ? palette.emerald : palette.amber)
                            .padding(.top, 3)
                            .help(store.killSwitchEnabled
                                  ? "The kill switch blocks all traffic until the new tunnel is up."
                                  : "The kill switch is off, so traffic can leave unprotected until the new tunnel is up.")
                    }
                }
                HStack(spacing: 5) {
                    if (running || transitioning) && !runningOffline {
                        Text(FlagHelper.flag(for: store.phase == .connecting ? store.selectedCountryCode : store.activeCountryCode))
                            .font(.system(size: 12))
                    }
                    Text(detail)
                        .font(.system(size: 12))
                        .foregroundColor(palette.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    if running && !runningOffline && store.pinnedProviderId != nil {
                        Image(systemName: "pin.fill")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundColor(palette.textMuted)
                            .help("You chose this provider. Pick \"Provider: Any\" to let FreeVPN choose.")
                            .accessibilityLabel("Pinned provider")
                    }
                }
            }

            Spacer(minLength: 0)
        }
    }

    // MARK: Primary action

    /// A fresh connect can be cancelled. A switch cannot: the start command
    /// has already replaced the old tunnel, so cancelling would only drop
    /// protection. It finishes in a few seconds instead.
    private var canCancel: Bool { store.phase == .connecting && !switching && !store.cancelRequested }

    private var primaryTitle: String {
        switch store.phase {
        case .connecting:
            if switching { return "One moment…" }
            return store.cancelRequested ? "Cancelling…" : "Cancel"
        case .rotating, .disconnecting: return "One moment…"
        case .connected: return "Disconnect"
        case .disconnected:
            if running { return "Disconnect" }
            if reconnectPending { return "Stop Reconnecting" }
            return "Connect to \(FlagHelper.flag(for: store.activeCountryCode)) \(store.activeCountryDisplayName)"
        }
    }

    private var helpText: String {
        if reconnectPending { return "Give up on reconnecting automatically" }
        if offline { return "Reconnect to a network first" }
        if canCancel { return "Stop connecting. You stay unprotected." }
        if switching {
            return store.killSwitchEnabled
                ? "Finishing the switch. The kill switch blocks traffic until the new tunnel is up."
                : "Finishing the switch. Traffic is unprotected until the new tunnel is up."
        }
        if running { return "Disconnect VPN" }
        return "Connect through the fastest server in \(store.activeCountryDisplayName)"
    }

    /// Cancel looks like the quiet secondary button; Switching/Disconnecting
    /// stay amber so a disabled wait is visibly different from an action.
    /// Quiet (secondary) look for everything that is not the one primary action.
    private var quietButton: Bool { canCancel || reconnectPending || offline || running }

    /// Every disabled wait (offline, switching, disconnecting) shares one look.
    private var waiting: Bool { offline || (transitioning && !canCancel) }

    private var buttonForeground: Color {
        if waiting { return palette.textMuted }
        return quietButton ? palette.textPrimary : .white
    }

    private var buttonBackground: Color {
        quietButton || waiting ? palette.cardElevated : palette.buttonFill
    }

    private var buttonBorder: Color {
        quietButton || waiting ? palette.textMuted.opacity(0.35) : Color.clear
    }

    private var actionRow: some View {
        HStack(spacing: 8) {
            Button {
                if canCancel {
                    store.cancelConnect()
                } else {
                    Task { await store.toggleConnection() }
                }
            } label: {
                HStack(spacing: 7) {
                    if !transitioning && !reconnectPending {
                        Image(systemName: "power")
                            .font(.system(size: 13, weight: .bold))
                    }
                    Text(primaryTitle)
                        .font(.system(size: 14, weight: .semibold))
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity)
                .frame(height: 38)
                .foregroundColor(buttonForeground)
                .saturation(waiting ? 0 : 1)  // greys the flag emoji with the text
                .background(buttonBackground)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(buttonBorder, lineWidth: 1)
                )
                .contentShape(RoundedRectangle(cornerRadius: 8))
            }
            .buttonStyle(.plain)
            .disabled((transitioning && !canCancel) || (offline && !reconnectPending))
            .help(helpText)

            if running && !transitioning {
                Button {
                    Task { await store.rotate() }
                } label: {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(store.networkOnline ? palette.textPrimary : palette.textMuted)
                        .frame(width: 38, height: 38)
                        .background(palette.cardElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(palette.textMuted.opacity(0.35), lineWidth: 1)
                        )
                        .contentShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .disabled(transitioning || !store.networkOnline)
                .accessibilityLabel("Switch server")
                .help(!store.networkOnline
                      ? "No internet. Switching needs a network."
                      : (store.status.autoProvider ? "Switch to the next fastest server" : "Switch to a new server"))
            }
        }
    }

    // MARK: Rare alerts

    private var speedTestLine: some View {
        HStack(spacing: 8) {
            Image(systemName: "gauge.with.dots.needle.33percent")
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(palette.cyan)
            Group {
                if store.isRunningSpeedTest {
                    Text("Measuring speed\(running ? " through the VPN" : "")…")
                } else if let result = store.speedTestResult {
                    Text(String(format: "Speed test: %.0f Mbps down · %.0f ms", result.downloadMbps, result.latencyMs))
                }
            }
            .font(.system(size: 11.5))
            .foregroundColor(palette.textSecondary)
            .lineLimit(1)
            Spacer(minLength: 4)
            if store.isRunningSpeedTest {
                ProgressView().controlSize(.mini)
            } else {
                Button {
                    store.dismissSpeedTestResult()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss speed test result")
                .help("Dismiss")
            }
        }
        .padding(.horizontal, 2)
    }

    @ViewBuilder
    private var alerts: some View {
        if switching || store.phase == .rotating {
            // Ticks once a second only while a switch is in flight.
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if let seconds = stuckSeconds(at: context.date) {
                    InlineAlert(
                        symbol: "clock.badge.exclamationmark",
                        message: "Taking longer than usual (\(seconds) s). You can stop and reconnect.",
                        tint: palette.amber,
                        palette: palette,
                        actionTitle: "Disconnect",
                        action: { Task { await store.forceDisconnect() } }
                    )
                }
            }
        }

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
            // Dismissal persists; the feature stays one click away in the ⋯ menu.
            InlineAlert(
                symbol: "bolt.shield.fill",
                message: store.needsHelperUpdate
                    ? "One-Click Connect needs an update."
                    : "One-Click Connect skips the password prompt.",
                tint: palette.cyan,
                palette: palette,
                actionTitle: store.isConfiguringHelper ? "Setting up…" : (store.needsHelperUpdate ? "Update" : "Turn On"),
                action: { Task { await store.enableOneClick() } },
                onDismiss: { store.oneClickPromptDismissed = true },
                quiet: true,
                actionDisabled: store.isConfiguringHelper
            )
            .help("Installs a small helper. macOS asks for your password once, then never again for connecting.")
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

/// An amber arc that spins. `ProgressView` ignores `.tint` on macOS and its
/// grey spinner falls under 3:1 on the state ring.
struct SpinnerArc: View {
    let color: Color
    let lineWidth: CGFloat
    @State private var spinning = false

    var body: some View {
        Circle()
            .trim(from: 0.15, to: 0.85)
            .stroke(color, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
            .rotationEffect(.degrees(spinning ? 360 : 0))
            .animation(.linear(duration: 0.9).repeatForever(autoreverses: false), value: spinning)
            .onAppear { spinning = true }
            .accessibilityHidden(true)
    }
}

/// ↓ download · ↑ upload · VPN IP (click to copy), in one quiet line.
private struct LiveStatsRow: View {
    @ObservedObject var store: VPNStore
    @ObservedObject var meter: TrafficMeter
    let palette: FreeVPNPalette

    var body: some View {
        HStack(spacing: 0) {
            stat(symbol: "arrow.down", tint: palette.emerald, text: ByteFormatting.formatRate(meter.downloadBytesPerSec), help: "Download speed")
            Spacer(minLength: 6)
            stat(symbol: "arrow.up", tint: palette.cyan, text: ByteFormatting.formatRate(meter.uploadBytesPerSec), help: "Upload speed")
            Spacer(minLength: 6)
            ipButton
        }
        .padding(.horizontal, 2)
    }

    private func stat(symbol: String, tint: Color, text: String, help: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.system(size: 10, weight: .bold))
                .foregroundColor(tint)
            Text(text)
                .font(.system(size: 11, weight: .medium).monospacedDigit())
                .foregroundColor(palette.textSecondary)
                .lineLimit(1)
                .fixedSize()
        }
        .help(help)
    }

    @ViewBuilder
    private var ipButton: some View {
        let ip = store.status.displayIP
        Button {
            store.copyIPToClipboard()
        } label: {
            HStack(spacing: 4) {
                Image(systemName: store.copiedIP ? "checkmark" : "globe")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(store.copiedIP ? palette.emerald : palette.textMuted)
                Text(store.copiedIP ? "Copied" : (ip.isEmpty ? "Verifying IP…" : ip))
                    .font(.system(size: 11, weight: .medium, design: ip.isEmpty || store.copiedIP ? .default : .monospaced))
                    .foregroundColor(store.copiedIP ? palette.emerald : palette.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(height: 24)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(ip.isEmpty)
        .accessibilityLabel("VPN IP address \(ip)")
        .help("Your VPN IP address. Click to copy.")
    }
}

/// A one-line notice with an optional action, used for rare states only.
/// `quiet` drops the tinted box for low-urgency hints.
struct InlineAlert: View {
    let symbol: String
    let message: String
    let tint: Color
    let palette: FreeVPNPalette
    let actionTitle: String?
    let action: (() -> Void)?
    var onDismiss: (() -> Void)? = nil
    var quiet: Bool = false
    var actionDisabled: Bool = false

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(tint)
            Text(message)
                .font(.system(size: 11.5))
                .foregroundColor(quiet ? palette.textSecondary : palette.textPrimary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            if let actionTitle, let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.plain)
                    .disabled(actionDisabled)
                    .opacity(actionDisabled ? 0.6 : 1)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(tint)
                    .padding(.horizontal, 10)
                    .frame(height: 24)
                    .background(tint.opacity(0.14))
                    .clipShape(Capsule())
            }
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss")
                .help("Dismiss")
            }
        }
        .padding(.horizontal, quiet ? 2 : 10)
        .padding(.vertical, quiet ? 0 : 6)
        .background(quiet ? Color.clear : tint.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(quiet ? Color.clear : tint.opacity(0.25), lineWidth: 1))
    }
}
