import SwiftUI

/// Auto-reconnect progress banner shown above the hero card.
public struct StatusBannerView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var isVisible: Bool {
        store.reconnectState != .idle
    }

    public var body: some View {
        if isVisible {
            content
        }
    }

    private var content: some View {
        let failed: Bool = {
            if case .failed = store.reconnectState { return true }
            return false
        }()
        let tint = failed ? palette.danger : palette.amber
        let message = store.reconnectState.message(naming: store.countryName(for:))

        return HStack(spacing: 7) {
            Group {
                if case .connecting = store.reconnectState {
                    ProgressView()
                        .controlSize(.mini)
                        .tint(tint)
                } else {
                    Image(systemName: bannerSymbol)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(tint)
                }
            }
            .frame(width: 14)

            Text(message)
                .font(.system(size: 11.5))
                .foregroundColor(palette.textPrimary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 4)

            // While an attempt runs, the hero's Cancel is the one control.
            if store.reconnectState.isActive && !store.phase.isTransitioning {
                Button("Cancel") {
                    store.cancelAutoReconnect()
                }
                .font(.system(size: 11, weight: .semibold))
                .foregroundColor(palette.textPrimary)
                .padding(.horizontal, 9)
                .frame(height: 24)
                .background(palette.cardElevated)
                .clipShape(Capsule())
                .buttonStyle(.plain)
            } else if failed {
                Button {
                    store.dismissReconnectFailure()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Dismiss")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(tint.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8).stroke(tint.opacity(0.25), lineWidth: 1)
        )
    }

    private var bannerSymbol: String {
        switch store.reconnectState {
        case .waitingForNetwork:
            return "wifi.slash"
        case .idle:
            return ""
        case .failed:
            return "exclamationmark.triangle.fill"
        case .waiting, .connecting:
            return "arrow.triangle.2.circlepath"
        }
    }
}
