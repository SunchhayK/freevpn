import SwiftUI

/// Brand on the left, one "more" menu on the right. Everything that is not
/// connecting or picking a location lives in that menu.
public struct HeaderView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    public var body: some View {
        HStack(spacing: 7) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(palette.emerald)

            Text("FreeVPN")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(palette.textPrimary)
                .lineLimit(1)
                .fixedSize()

            Spacer(minLength: 8)

            // `.button` + `.plain` keeps the whole custom label; `.borderlessButton`
            // would strip it down to a bare glyph.
            Menu {
                menuItems
            } label: {
                moreLabel
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("More")
            .accessibilityLabel("More")
        }
        .padding(.horizontal, 16)
        .padding(.top, 12)
        .padding(.bottom, 2)
    }

    private var moreLabel: some View {
        Image(systemName: "ellipsis")
            .font(.system(size: 13, weight: .bold))
            .foregroundColor(palette.textSecondary)
            .frame(width: 28, height: 28)
            .accessibilityLabel("More")
            .background(palette.cardElevated)
            .clipShape(Circle())
            .overlay(Circle().stroke(palette.hairline, lineWidth: 1))
            .contentShape(Circle())
    }

    @ViewBuilder
    private var menuItems: some View {
        Button(speedTestTitle) {
            Task { await store.runSpeedTest() }
        }
        .disabled(store.isRunningSpeedTest || store.phase.isTransitioning)

        Button("Refresh Servers") {
            Task { await store.refreshAll() }
        }
        .disabled(store.isRefreshing || store.phase.isTransitioning)

        Divider()

        Button("Connection History…") {
            store.openSettings(.history)
        }

        Button("Settings…") {
            store.openSettings(.general)
        }
        .keyboardShortcut(",", modifiers: .command)

        Divider()

        // Not while a connect runs: it may be showing its own password prompt,
        // as the Settings and Diagnostics buttons already allow for.
        if store.isOneClickEnabled {
            Button("Turn Off One-Click Connect") {
                Task { await store.disableOneClick() }
            }
            .disabled(store.isConfiguringHelper || store.phase.isTransitioning)
        } else {
            Button(store.needsHelperUpdate ? "Update One-Click Connect…" : "Turn On One-Click Connect…") {
                Task { await store.enableOneClick() }
            }
            .disabled(store.isConfiguringHelper || store.phase.isTransitioning)
        }

        Divider()

        if store.status.running {
            Text("Connected for \(ByteFormatting.formatDuration(seconds: store.elapsedSeconds))")
        }
        Text(versionLine)

        Button("Quit FreeVPN") {
            store.requestQuit()
        }
        .keyboardShortcut("q", modifiers: .command)
    }

    private var speedTestTitle: String {
        if store.isRunningSpeedTest {
            return "Testing Speed…"
        }
        if let result = store.speedTestResult, !store.phase.isTransitioning {
            return String(format: "Run Speed Test (last %.0f Mbps)", result.downloadMbps)
        }
        return "Run Speed Test"
    }

    private var versionLine: String {
        if let helper = store.helperStatus?.version, !helper.isEmpty {
            return "FreeVPN \(AppVersion.display) · Helper v\(helper)"
        }
        return "FreeVPN \(AppVersion.display)"
    }
}
