import SwiftUI

public struct HeaderView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var pillColor: Color {
        if store.phase.isTransitioning {
            return palette.amber
        }
        return store.status.running ? palette.emerald : palette.slate
    }

    public var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: store.phase.symbolName)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(pillColor)

                Text("FreeVPN")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(palette.textPrimary)
            }

            HStack(spacing: 5) {
                Circle()
                    .fill(pillColor)
                    .frame(width: 6, height: 6)
                Text(store.phase.statusLabel)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(pillColor)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(pillColor.opacity(0.14))
            .clipShape(Capsule())

            Spacer()

            if store.status.running {
                Text(ByteFormatting.formatDuration(seconds: store.elapsedSeconds))
                    .font(.system(size: 11, weight: .medium).monospacedDigit())
                    .foregroundColor(palette.textSecondary)
            }

            Button {
                Task { await store.refreshAll() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundColor(palette.textSecondary)
                    .frame(width: 24, height: 24)
                    .background(palette.cardElevated)
                    .clipShape(Circle())
                    .overlay(
                        Circle().stroke(palette.hairline, lineWidth: 1)
                    )
            }
            .buttonStyle(.plain)
            .disabled(store.isRefreshing || store.phase.isTransitioning)
            .help("Refresh status, providers, and servers")
        }
        .padding(.horizontal, 14)
        .padding(.top, 11)
        .padding(.bottom, 6)
    }
}
