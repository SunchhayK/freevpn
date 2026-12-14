import SwiftUI

public struct HeaderView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var statusColor: Color {
        if store.phase.isTransitioning {
            return palette.amber
        }
        return store.status.running ? palette.emerald : palette.textMuted
    }

    private var statusText: String {
        switch store.phase {
        case .disconnected:
            return "Off"
        default:
            return store.phase.statusLabel
        }
    }

    public var body: some View {
        HStack(spacing: 8) {
            Image(systemName: store.phase.symbolName)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(store.status.running || store.phase.isTransitioning ? statusColor : palette.textSecondary)

            Text("FreeVPN")
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(palette.textPrimary)
                .lineLimit(1)
                .fixedSize()

            HStack(spacing: 4) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 6, height: 6)
                Text(statusText)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(store.status.running ? palette.emerald : palette.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
            }

            Spacer(minLength: 4)

            HStack(spacing: 2) {
                HeaderIconButton(symbol: "clock.arrow.circlepath", palette: palette) {
                    store.openSettings(.history)
                }
                .help("Connection history")

                HeaderIconButton(symbol: "gearshape", palette: palette) {
                    store.openSettings(.general)
                }
                .help("Settings")

                HeaderIconButton(symbol: "arrow.clockwise", palette: palette) {
                    Task { await store.refreshAll() }
                }
                .disabled(store.isRefreshing || store.phase.isTransitioning)
                .help("Refresh status, providers, and servers")
            }
        }
        .padding(.leading, 16)
        .padding(.trailing, 10)
        .padding(.top, 10)
        .padding(.bottom, 2)
    }
}

private struct HeaderIconButton: View {
    let symbol: String
    let palette: FreeVPNPalette
    let action: () -> Void
    @State private var isHovering = false
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(isHovering ? palette.textPrimary : palette.textSecondary)
                .frame(width: 26, height: 26)
                .background(
                    RoundedRectangle(cornerRadius: 6)
                        .fill(isHovering ? palette.cardElevated : Color.clear)
                )
                .contentShape(Rectangle())
                .opacity(isEnabled ? 1 : 0.45)
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
    }
}
