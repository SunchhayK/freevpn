import SwiftUI

public struct FreeVPNPopoverView: View {
    @ObservedObject public var store: VPNStore
    @Environment(\.colorScheme) private var systemColorScheme
    private let forcedColorScheme: ColorScheme?

    public init(store: VPNStore, forcedColorScheme: ColorScheme? = nil) {
        self.store = store
        self.forcedColorScheme = forcedColorScheme
    }

    private var effectiveScheme: ColorScheme {
        forcedColorScheme ?? systemColorScheme
    }

    public var body: some View {
        let palette = FreeVPNPalette.forColorScheme(effectiveScheme)

        VStack(spacing: 10) {
            HeaderView(store: store, palette: palette)

            VStack(spacing: 10) {
                if store.showQuitChoice {
                    QuitChoiceBanner(store: store, palette: palette)
                }
                StatusBannerView(store: store, palette: palette)
                HeroConnectionCard(store: store, palette: palette)
                RegionPickerView(store: store, palette: palette)
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 12)
        }
        .frame(width: 360, height: 540)
        .background(palette.windowBackground)
        .preferredColorScheme(forcedColorScheme)
    }
}

/// Asked only when quitting with the tunnel up.
private struct QuitChoiceBanner: View {
    @ObservedObject var store: VPNStore
    let palette: FreeVPNPalette

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("The VPN is still connected.")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(palette.textPrimary)
                Spacer()
                Button {
                    store.showQuitChoice = false
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Cancel")
            }
            HStack(spacing: 8) {
                Button("Disconnect & Quit") {
                    Task { await store.disconnectAndQuit() }
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundColor(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background(palette.danger)
                .clipShape(RoundedRectangle(cornerRadius: 7))

                Button("Keep VPN & Quit") {
                    store.keepTunnelAndQuit()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundColor(palette.textPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background(palette.cardElevated)
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(palette.hairline, lineWidth: 1))
            }
        }
        .padding(10)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(palette.danger.opacity(0.35), lineWidth: 1))
    }
}
