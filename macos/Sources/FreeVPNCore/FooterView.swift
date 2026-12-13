import SwiftUI

public struct FooterView: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette
    @State private var showOneClickChoice: Bool = false

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    public var body: some View {
        VStack(spacing: 6) {
            if showOneClickChoice && store.isOneClickEnabled {
                HStack(spacing: 6) {
                    Text("One-Click helper active:")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundColor(palette.textPrimary)

                    Spacer()

                    Button("Disable One-Click Helper") {
                        showOneClickChoice = false
                        Task { await store.disableOneClick() }
                    }
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 4)
                    .background(palette.danger)
                    .clipShape(RoundedRectangle(cornerRadius: 5))
                    .buttonStyle(.plain)

                    Button {
                        showOneClickChoice = false
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundColor(palette.textMuted)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(palette.cardBackground)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(palette.hairline, lineWidth: 1)
                )
            }

            if store.showQuitChoice {
                HStack(spacing: 6) {
                    Text("Tunnel active:")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundColor(palette.textPrimary)

                    Spacer()

                    Button("Disconnect & Quit") {
                        Task { await store.disconnectAndQuit() }
                    }
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 4)
                    .background(palette.danger)
                    .clipShape(RoundedRectangle(cornerRadius: 5))
                    .buttonStyle(.plain)

                    Button("Keep Running & Quit") {
                        store.keepTunnelAndQuit()
                    }
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(palette.textPrimary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 4)
                    .background(palette.cardElevated)
                    .clipShape(RoundedRectangle(cornerRadius: 5))
                    .overlay(
                        RoundedRectangle(cornerRadius: 5).stroke(palette.hairline, lineWidth: 1)
                    )
                    .buttonStyle(.plain)

                    Button {
                        store.showQuitChoice = false
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundColor(palette.textMuted)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(palette.cardBackground)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8).stroke(palette.hairline, lineWidth: 1)
                )
            }

            HStack(spacing: 7) {
                FooterToggle(
                    title: "Kill Switch (pf)",
                    isOn: $store.killSwitchEnabled,
                    tint: palette.emerald,
                    palette: palette
                )

                FooterToggle(
                    title: "Bar Speed",
                    isOn: $store.barSpeedEnabled,
                    tint: palette.cyan,
                    palette: palette
                )

                Spacer(minLength: 2)

                if store.isOneClickEnabled {
                    Button {
                        showOneClickChoice.toggle()
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "bolt.shield.fill")
                                .font(.system(size: 9.5, weight: .semibold))
                            Text("One-Click")
                                .font(.system(size: 9.5, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize()
                        }
                        .foregroundColor(palette.emerald)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3.5)
                        .background(palette.emerald.opacity(0.12))
                        .clipShape(Capsule())
                        .overlay(
                            Capsule().stroke(palette.emerald.opacity(0.28), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(store.isConfiguringHelper)
                    .help("One-Click passwordless helper active — click to manage")
                }

                Button {
                    store.requestQuit()
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: "power.circle")
                            .font(.system(size: 10))
                        Text("Quit")
                            .font(.system(size: 10.5, weight: .semibold))
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .foregroundColor(palette.textSecondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 4)
                    .background(palette.cardBackground)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(palette.hairline, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 6) {
                Text("FreeVPN \(AppVersion.display)")
                    .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                    .foregroundColor(palette.textMuted)

                Spacer()

                if let helperVersion = store.helperStatus?.version, !helperVersion.isEmpty {
                    Text("Helper v\(helperVersion)")
                        .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                        .foregroundColor(palette.textMuted)
                }
            }
            .padding(.top, 1)
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 8)
        .padding(.top, 2)
    }
}

private struct FooterToggle: View {
    let title: String
    @Binding var isOn: Bool
    let tint: Color
    let palette: FreeVPNPalette

    var body: some View {
        Button {
            isOn.toggle()
        } label: {
            HStack(spacing: 4) {
                ZStack(alignment: isOn ? .trailing : .leading) {
                    Capsule()
                        .fill(isOn ? tint : palette.cardElevated)
                        .frame(width: 22, height: 13)
                        .overlay(
                            Capsule().stroke(isOn ? tint : palette.hairline, lineWidth: 1)
                        )
                    Circle()
                        .fill(Color.white)
                        .frame(width: 9, height: 9)
                        .padding(2)
                }
                Text(title)
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(palette.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
            }
        }
        .buttonStyle(.plain)
    }
}
