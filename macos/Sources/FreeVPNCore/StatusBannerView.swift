import SwiftUI

/// Offline and auto-reconnect banner shown above the hero card.
public struct StatusBannerView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var isVisible: Bool {
        store.reconnectState != .idle || !store.networkOnline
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
        let message = store.reconnectState == .idle
            ? "No network connection. Status will refresh when you are back online."
            : store.reconnectState.message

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
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(palette.textPrimary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 4)

            if store.reconnectState.isActive {
                Button("Cancel") {
                    store.cancelAutoReconnect()
                }
                .font(.system(size: 10, weight: .semibold))
                .foregroundColor(palette.textPrimary)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(palette.cardElevated)
                .clipShape(RoundedRectangle(cornerRadius: 5))
                .buttonStyle(.plain)
            } else if failed {
                Button {
                    store.dismissReconnectFailure()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundColor(palette.textMuted)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .background(tint.opacity(0.13))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8).stroke(tint.opacity(0.35), lineWidth: 1)
        )
    }

    private var bannerSymbol: String {
        switch store.reconnectState {
        case .waitingForNetwork, .idle:
            return "wifi.slash"
        case .failed:
            return "exclamationmark.triangle.fill"
        case .waiting, .connecting:
            return "arrow.triangle.2.circlepath"
        }
    }
}
