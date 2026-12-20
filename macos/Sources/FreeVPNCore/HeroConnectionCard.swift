import SwiftUI

/// The one card that answers "am I protected?" and holds the main action.
///
/// Top: a status ring, the state in plain words, and where you exit. Below:
/// one full-width button (plus a New Server button while connected) and,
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
    /// OpenVPN is up but between relays (after sleep or a relay reset): no
    /// traffic flows, so the card must not read Protected.
    private var relayReconnecting: Bool { store.status.relayReconnecting && !runningOffline && !transitioning }
    /// Auto-reconnect is counting down or waiting for the network.
    private var reconnectPending: Bool { store.reconnectState.isActive && !running && !transitioning }
    /// Connecting while the old tunnel is still up: a country switch.
    private var switching: Bool { store.phase == .connecting && running }
    /// A switch or rotation normally takes a few seconds; a fresh connect may
    /// probe relays for longer. Past these, offer a way out.
    private static let stuckAfterSwitch: TimeInterval = 20
    private static let stuckAfterConnect: TimeInterval = 45
    private var replacingTunnel: Bool { switching || store.phase == .rotating }
    private func stuckSeconds(at date: Date) -> Int? {
        guard store.phase == .connecting || store.phase == .rotating,
              let started = store.transitionStartedAt else { return nil }
        let limit = replacingTunnel ? Self.stuckAfterSwitch : Self.stuckAfterConnect
        let elapsed = date.timeIntervalSince(started)
        return elapsed >= limit ? Int(elapsed) : nil
    }

    /// The kill switch is holding traffic with no tunnel up: blocked, not leaking.
    private var blockedByKillSwitch: Bool { store.status.killSwitchBlocked && !running && !transitioning }

    private var stateColor: Color {
        if offline { return palette.textMuted }
        if transitioning || runningOffline || blockedByKillSwitch || reconnectPending || relayReconnecting { return palette.amber }
        return running ? palette.emerald : palette.textMuted
    }

    private var stateSymbol: String {
        if offline || runningOffline { return "wifi.slash" }
        if transitioning { return "shield.lefthalf.filled" }
        if reconnectPending || relayReconnecting { return "arrow.triangle.2.circlepath" }
        if blockedByKillSwitch { return "lock.shield.fill" }
        return running ? "lock.shield.fill" : "shield.slash.fill"
    }

    private var title: String {
        if offline || runningOffline { return "No internet" }
        // The retry is the live state; the kill switch becomes the badge beside it.
        if reconnectPending || relayReconnecting { return "Reconnecting…" }
        if blockedByKillSwitch { return "Internet blocked" }
        if store.forceStopInFlight && store.phase.isTransitioning { return "Stopping…" }
        switch store.phase {
        case .connected: return "Protected"
        case .connecting:
            // Cancel was pressed: the start is being undone, not still tried.
            if store.cancelRequested { return "Cancelling…" }
            return switching ? "Switching…" : (store.reconnectState.isActive ? "Reconnecting…" : "Connecting…")
        case .rotating: return "Switching server…"
        case .disconnecting: return "Disconnecting…"
        case .disconnected: return running ? "Protected" : "Not protected"
        }
    }

    /// Second line under the title. While connected it is the exit location.
    private var detail: String {
        if reconnectPending {
            // Countdown and attempt live here, so no second banner stacks on the card.
            return store.reconnectState.shortMessage(naming: store.countryName(for:))
        }
        if runningOffline {
            return "\(store.activeCountryDisplayName) · Waiting for network"
        }
        if relayReconnecting {
            return "\(store.activeCountryDisplayName) · Waiting for the relay"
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
        if store.status.killSwitchBlocked {
            return "Kill switch is on until you connect"
        }
        return "Your IP address and location are visible"
    }

    /// What the kill-switch banner says depends on what the user can do right now:
    /// rows are locked offline and mid-attempt, so "pick another country" only
    /// appears while the countdown is running on a live network.
    private var killSwitchAlertMessage: String {
        if reconnectFailureShown {
            return store.reconnectState.shortMessage(naming: store.countryName(for:))
                + ". Try another country, or restore the network unprotected."
        }
        if store.reconnectState.isActive {
            if offline {
                return "Restore Network stops waiting and goes online unprotected."
            }
            if transitioning {
                return "Reconnecting now. Restore Network stops it and goes online unprotected."
            }
            return "Pick another country to switch now, or restore the network unprotected."
        }
        return "Connect to go online safely, or restore the network unprotected."
    }

    /// The failure banner above already says what went wrong; a second red
    /// alert with the raw attempt error would only stack noise under it.
    private var reconnectFailureShown: Bool {
        if case .failed = store.reconnectState { return true }
        return false
    }

    /// Helper status is only known once the CLI has answered; before that the
    /// "turn on One-Click" nudge would be a guess (and wrong when the CLI is missing).
    private var helperStateKnown: Bool {
        store.helperStatus != nil || store.status.helperInstalled != nil
    }

    /// Only claim the firewall is up when the backend says pf is active.
    private var killSwitchOn: Bool { store.status.firewall }

    /// Small status badge beside the title; the glyph sits tight against its own words.
    private func badge(_ text: String, symbol: String, tint: Color) -> some View {
        HStack(spacing: 3) {
            Image(systemName: symbol)
            Text(text)
        }
        .font(.system(size: 10, weight: .semibold))
        .foregroundColor(tint)
        .padding(.top, 3)
    }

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
                // The border follows the ring: amber for every waiting state, emerald when protected.
                .stroke(running || transitioning || blockedByKillSwitch || (reconnectPending && !offline) ? stateColor.opacity(0.35) : palette.hairline, lineWidth: 1)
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
                if (transitioning || (reconnectPending && !offline)) && !reduceMotion {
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
                HStack(spacing: 9) {
                    Text(title)
                        .font(.system(size: 17, weight: .bold))
                        .foregroundColor(running && !runningOffline && !transitioning ? palette.emerald : palette.textPrimary)
                        .lineLimit(1)
                    if running && killSwitchOn && !transitioning {
                        badge("Kill switch on", symbol: "lock.fill", tint: palette.emerald)
                            .help("The firewall blocks all traffic if the VPN drops. Change this in Settings.")
                    }
                    if reconnectPending && store.status.killSwitchBlocked {
                        badge("Internet blocked", symbol: "lock.fill", tint: palette.amber)
                            .help("The kill switch holds all traffic until the VPN is back.")
                    }
                    if switching {
                        // The one thing that matters mid-switch: is traffic exposed right now?
                        badge(store.killSwitchEnabled ? "Kill switch on" : "Briefly exposed",
                              symbol: store.killSwitchEnabled ? "lock.fill" : "lock.open.fill",
                              tint: store.killSwitchEnabled ? palette.emerald : palette.amber)
                            .help(store.killSwitchEnabled
                                  ? "The kill switch blocks all traffic until the new tunnel is up."
                                  : "The kill switch is off, so traffic can leave unprotected until the new tunnel is up.")
                    }
                }
                HStack(spacing: 5) {
                    if running || transitioning {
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
    private var canCancel: Bool {
        store.phase == .connecting && !switching && !store.cancelRequested && !store.forceStopInFlight
    }

    /// A switch or server change has run past its stuck threshold. Ticks
    /// with the TimelineView around the action row, so the button can change.
    private func switchStuck(at date: Date) -> Bool {
        replacingTunnel && stuckSeconds(at: date) != nil
    }

    /// The way out the button offers when a transition hangs, or nil. A switch
    /// past its threshold offers Disconnect; a Cancel that has waited too long
    /// offers Force Stop, so "Cancelling…" can never be the last word.
    private func escapeTitle(at date: Date) -> String? {
        // Pressed once is enough: the button reads Stopping… and waits.
        if store.forceStopInFlight { return nil }
        if store.cancelIsStuck(at: date) { return "Force Stop" }
        if switchStuck(at: date) { return "Disconnect" }
        return nil
    }

    private var primaryTitle: String {
        if store.forceStopInFlight && store.phase.isTransitioning { return "Stopping…" }
        switch store.phase {
        case .connecting:
            // Locked for the first 20 s of a switch; the same button unlocks when it drags on.
            if switching { return "Disconnect" }
            return store.cancelRequested ? "Cancelling…" : "Cancel"
        case .rotating: return "Disconnect"
        case .disconnecting: return "Disconnecting…"
        case .connected: return "Disconnect"
        case .disconnected:
            if running { return "Disconnect" }
            if reconnectPending { return "Stop Reconnecting" }
            if let error = store.lastError, !error.isEmpty, !store.cliUnavailable {
                return "Retry \(FlagHelper.flag(for: store.activeCountryCode)) \(store.activeCountryDisplayName)"
            }
            // No locations loaded: naming one would promise what the app cannot do yet.
            if store.cliUnavailable && store.countries.isEmpty { return "Connect" }
            return "Connect to \(FlagHelper.flag(for: store.activeCountryCode)) \(store.activeCountryDisplayName)"
        }
    }

    /// VoiceOver reads the flag emoji's name otherwise ("flag: United States").
    private var primaryAccessibilityLabel: String {
        if store.forceStopInFlight && store.phase.isTransitioning { return "Stopping" }
        if replacingTunnel { return "Disconnect, available if the switch takes longer than 20 seconds" }
        if store.phase == .disconnected && !running && !reconnectPending {
            if !(store.lastError ?? "").isEmpty && !store.cliUnavailable { return "Retry \(store.activeCountryDisplayName)" }
            return "Connect to \(store.activeCountryDisplayName)"
        }
        return primaryTitle
    }

    private var helpText: String {
        if reconnectPending { return "Give up on reconnecting automatically" }
        if offline { return "Reconnect to a network first" }
        if store.cliUnavailable && !running { return "FreeVPN cannot find its command line tool yet" }
        if store.forceStopInFlight { return "Stopping the tunnel. This waits for the connection attempt to give up." }
        if canCancel { return "Stop connecting. You stay unprotected." }
        if store.phase == .disconnecting { return "Stopping the tunnel and restoring your normal connection." }
        if replacingTunnel {
            return (store.killSwitchEnabled
                ? "Finishing the switch. The kill switch blocks traffic until the new tunnel is up."
                : "Finishing the switch. Traffic is unprotected until the new tunnel is up.")
                + " Disconnect unlocks if it takes longer than 20 s."
        }
        if running { return "Disconnect VPN" }
        return "Connect through the fastest server in \(store.activeCountryDisplayName)"
    }

    /// Cancel looks like the quiet secondary button; Switching/Disconnecting
    /// stay amber so a disabled wait is visibly different from an action.
    /// Quiet (secondary) look for everything that is not the one primary action.
    private var quietButton: Bool { canCancel || reconnectPending || offline || running }

    /// Every disabled wait (offline, switching, disconnecting) shares one look.
    private var waiting: Bool { offline || (transitioning && !canCancel) || (store.cliUnavailable && !running) }

    private var buttonForeground: Color {
        if waiting { return palette.textPrimary }  // .disabled() dims once; a muted colour on top fell under 3:1
        return quietButton ? palette.textPrimary : .white
    }

    private var buttonBackground: Color {
        quietButton || waiting ? palette.cardElevated : palette.buttonFill
    }

    private var buttonBorder: Color {
        quietButton || waiting ? palette.textMuted.opacity(0.35) : Color.clear
    }

    @ViewBuilder
    private var actionRow: some View {
        if store.phase == .connecting || store.phase == .rotating {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                actionRow(escapeTitle: escapeTitle(at: context.date))
            }
        } else {
            actionRow(escapeTitle: nil)
        }
    }

    private func actionRow(escapeTitle: String?) -> some View {
        let escaping = escapeTitle != nil
        return HStack(spacing: 8) {
            Button {
                if escaping {
                    Task { await store.forceDisconnect() }
                } else if canCancel {
                    // Past the stuck threshold a soft cancel (wait for the start
                    // to return) is not enough; stop the tunnel outright.
                    if stuckSeconds(at: Date()) != nil {
                        Task { await store.forceDisconnect() }
                    } else {
                        store.cancelConnect()
                    }
                } else {
                    Task { await store.toggleConnection() }
                }
            } label: {
                HStack(spacing: 7) {
                    if (!transitioning && !reconnectPending) || escaping {
                        Image(systemName: !escaping && primaryTitle.hasPrefix("Retry") ? "arrow.clockwise" : "power")
                            .font(.system(size: 13, weight: .bold))
                    } else if replacingTunnel && !store.forceStopInFlight {
                        // Locked, not broken: the lock swaps for the power glyph when it unlocks.
                        Image(systemName: "lock.fill")
                            .font(.system(size: 13, weight: .bold))
                    }
                    Text(escapeTitle ?? primaryTitle)
                        .font(.system(size: 14, weight: .semibold))
                        .lineLimit(1)
                }
                .frame(maxWidth: .infinity)
                .frame(height: 38)
                .foregroundColor(escaping ? palette.textPrimary : buttonForeground)
                .saturation(waiting && !escaping ? 0 : 1)  // greys the flag emoji with the text
                .opacity(waiting && !escaping ? 0.6 : 1)   // the one dim pass for a locked button
                .background(escaping ? palette.cardElevated : buttonBackground)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(escaping ? palette.textMuted.opacity(0.35) : buttonBorder, lineWidth: 1)
                )
                .contentShape(RoundedRectangle(cornerRadius: 8))
            }
            .buttonStyle(.plain)
            .disabled(!escaping && ((transitioning && !canCancel) || (offline && !reconnectPending) || (store.cliUnavailable && !running)))
            .accessibilityLabel(escapeTitle ?? primaryAccessibilityLabel)
            .help(escapeTitle == "Force Stop"
                ? "Take the tunnel down without waiting for the connection attempt to finish"
                : escaping ? "Stop waiting for the switch and disconnect" : helpText)

            // An unlabeled icon read as "refresh"; the label says what it does.
            // Offline it hides outright instead of sitting there greyed out.
            if running && !transitioning && store.networkOnline {
                Button {
                    Task { await store.rotate() }
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "shuffle")
                            .font(.system(size: 13, weight: .bold))
                        Text("New Server")
                            .font(.system(size: 14, weight: .semibold))
                            .lineLimit(1)
                    }
                    .foregroundColor(palette.textPrimary)
                    .frame(maxWidth: .infinity)
                    .frame(height: 38)
                    .background(palette.cardElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(palette.textMuted.opacity(0.35), lineWidth: 1)
                    )
                    .contentShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("New server")
                .help(store.status.autoProvider ? "Switch to the next fastest server" : "Switch to a new server in \(store.activeCountryDisplayName)")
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
        // Auto-reconnect progress lives with the other alerts, inside the card.
        if !store.status.killSwitchBlocked {
            StatusBannerView(store: store, palette: palette)
        }

        if store.phase == .connecting || store.phase == .rotating {
            // Ticks once a second only while a connect or switch is in flight.
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if let seconds = stuckSeconds(at: context.date) {
                    // A fresh connect already has Cancel above (which now stops
                    // outright); only a switch needs its own way out here.
                    let elapsed = ElapsedText.humane(TimeInterval(seconds))
                    InlineAlert(
                        symbol: "clock.badge.exclamationmark",
                        message: store.forceStopInFlight
                            ? "Stopping the tunnel. This waits for the connection attempt to give up."
                            : store.cancelIsStuck(at: context.date)
                            ? "Still cancelling after \(ElapsedText.humane(context.date.timeIntervalSince(store.cancelRequestedAt ?? context.date))). Force Stop takes the tunnel down without waiting for the attempt to finish."
                            : store.cancelRequested
                            ? "Still connecting after \(elapsed). Cancelling…"
                            : replacingTunnel
                            ? "Still switching after \(elapsed). Disconnect to stop waiting."
                            : "Still connecting after \(elapsed). Cancel to stop and try again.",
                        tint: palette.amber,
                        palette: palette,
                        actionTitle: nil,
                        action: nil
                    )
                }
            }
        }

        if let dropped = store.droppedWithoutHelper, !running, !transitioning {
            InlineAlert(
                symbol: "bolt.shield.fill",
                message: "VPN dropped. Set up One\u{2011}Click Connect (your password once) so FreeVPN can reconnect by itself.",
                tint: palette.amber,
                palette: palette,
                actionTitle: store.isConfiguringHelper ? "Setting up…" : "Set Up…",
                action: { Task { await store.enableOneClick() } },
                onDismiss: { store.dismissDroppedWithoutHelper() },
                actionDisabled: store.isConfiguringHelper
            )
            .help("The VPN to \(store.countryName(for: dropped)) dropped. One-Click Connect installs a small helper so reconnecting never needs your password; macOS asks for it once.")
        }

        if store.status.killSwitchBlocked {
            // After a failed reconnect the failure and the way out share one banner;
            // two stacked boxes pushed the country list off the bottom of the card.
            InlineAlert(
                symbol: "exclamationmark.triangle.fill",
                message: killSwitchAlertMessage,
                tint: palette.amber,
                palette: palette,
                actionTitle: "Restore Network",
                action: { Task { await store.restoreNetwork() } }
            )
        } else if helperStateKnown && !store.isOneClickEnabled && !running && !transitioning && !offline
                    && !store.oneClickPromptDismissed && store.droppedWithoutHelper == nil {
            // Dismissal persists; the feature stays one click away in the ⋯ menu.
            InlineAlert(
                symbol: "bolt.shield.fill",
                message: store.needsHelperUpdate
                    ? "One\u{2011}Click Connect needs an update."
                    : "One\u{2011}Click Connect skips the password prompt.",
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

        if let error = store.lastError, !error.isEmpty, !reconnectFailureShown {
            InlineAlert(
                symbol: "exclamationmark.circle.fill",
                message: error,
                tint: palette.danger,
                palette: palette,
                actionTitle: store.cliUnavailable ? "Check Again" : nil,
                action: store.cliUnavailable ? { Task { await store.refreshAll() } } : nil,
                onDismiss: store.cliUnavailable ? nil : { store.lastError = nil }
            )
            // The technical text (decoder error, errno) stays out of the
            // sentence but is a hover away for anyone reporting a bug.
            .help(store.lastErrorDetail ?? "")
        }
    }
}

/// Elapsed time the way a person says it: "45 s", "4 min 51 s", "2 h 10 min",
/// "3 d 9 h". Never "291036 s".
public enum ElapsedText {
    public static func humane(_ interval: TimeInterval) -> String {
        let total = wholeSeconds(interval)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let seconds = total % 60
        func pair(_ big: Int, _ bigUnit: String, _ small: Int, _ smallUnit: String) -> String {
            small == 0 ? "\(big) \(bigUnit)" : "\(big) \(bigUnit) \(small) \(smallUnit)"
        }
        if days > 0 { return pair(days, "d", hours, "h") }
        if hours > 0 { return pair(hours, "h", minutes, "min") }
        if minutes > 0 { return pair(minutes, "min", seconds, "s") }
        return "\(seconds) s"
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

    /// A pill beside the text squeezed the message into three narrow lines;
    /// the message now takes the full width and the pill sits under it.
    private var stacked: Bool { !quiet && actionTitle != nil && action != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(tint)
                Text(message)
                    .font(.system(size: 11.5))
                    .foregroundColor(quiet ? palette.textSecondary : palette.textPrimary)
                    .lineLimit(4)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if !stacked {
                    actionPill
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
            if stacked {
                HStack {
                    Spacer(minLength: 0)
                    actionPill
                }
            }
        }
        .padding(.horizontal, quiet ? 2 : 10)
        .padding(.vertical, quiet ? 0 : 7)
        .background(quiet ? Color.clear : tint.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(quiet ? Color.clear : tint.opacity(0.25), lineWidth: 1))
    }

    @ViewBuilder
    private var actionPill: some View {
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
    }
}
