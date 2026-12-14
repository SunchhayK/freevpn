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

            HStack(spacing: 8) {
                FooterToggle(
                    title: "Kill Switch",
                    isOn: $store.killSwitchEnabled,
                    tint: palette.emerald,
                    palette: palette
                )
                .help("Block all traffic with pf if the tunnel drops")

                Spacer(minLength: 4)

                versionButton

                FooterTextButton(title: "Quit", palette: palette) {
                    store.requestQuit()
                }
                .help("Quit FreeVPN")
            }
            .frame(height: 24)
        }
        .padding(.leading, 16)
        .padding(.trailing, 10)
        .padding(.bottom, 8)
    }

    private var helperNeedsAttention: Bool {
        !store.isOneClickEnabled || store.needsHelperUpdate
    }

    private var versionHelp: String {
        var lines = ["FreeVPN \(AppVersion.display)"]
        if let helper = store.helperStatus, helper.installed {
            let version = helper.version.isEmpty ? "?" : helper.version
            lines.append(store.needsHelperUpdate ? "Helper v\(version) · update available" : "Helper v\(version)")
            if store.isOneClickEnabled {
                lines.append("Click to manage the One-Click helper")
            }
        } else {
            lines.append("One-Click helper not installed")
        }
        return lines.joined(separator: "\n")
    }

    /// Quiet version label. A small amber dot flags a missing or outdated
    /// helper; when the helper is active, clicking offers to remove it.
    private var versionButton: some View {
        Button {
            if store.isOneClickEnabled {
                showOneClickChoice.toggle()
            }
        } label: {
            HStack(spacing: 4) {
                if helperNeedsAttention {
                    Circle()
                        .fill(palette.amber)
                        .frame(width: 5, height: 5)
                }
                Text(AppVersion.display)
                    .font(.system(size: 10.5).monospacedDigit())
                    .foregroundColor(palette.textMuted)
                    .lineLimit(1)
                    .fixedSize()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(store.isConfiguringHelper)
        .help(versionHelp)
    }
}

private struct FooterTextButton: View {
    let title: String
    let palette: FreeVPNPalette
    let action: () -> Void
    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(isHovering ? palette.textPrimary : palette.textSecondary)
                .padding(.horizontal, 8)
                .frame(height: 22)
                .background(
                    RoundedRectangle(cornerRadius: 6)
                        .fill(isHovering ? palette.cardElevated : Color.clear)
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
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
            HStack(spacing: 6) {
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
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(palette.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
            }
        }
        .buttonStyle(.plain)
    }
}
