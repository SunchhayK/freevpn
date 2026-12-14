import SwiftUI

public struct HeroConnectionCard: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette
    @State private var isHoveringIP = false

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var activeCountry: CountryInfo? {
        store.countries.first { $0.code.caseInsensitiveCompare(store.activeCountryCode) == .orderedSame }
    }

    private func locationHelp(_ line: (text: String, kind: LocationLineKind)) -> String {
        let host = store.status.running ? store.status.hostname : ""
        let via = host.isEmpty ? "" : " via \(host)"
        switch line.kind {
        case .exit: return "Your traffic exits in \(line.text)\(via)"
        case .relay: return "Connecting through a relay in \(line.text)\(via)"
        case .cities: return "Cities with servers in this country"
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            topZone
                .padding(12)

            if store.status.running {
                Rectangle()
                    .fill(palette.hairline)
                    .frame(height: 1)
                connectedMeta
                    .padding(.horizontal, 12)
                    .frame(height: 36)
            }

            notices
        }
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }

    // MARK: - Top zone

    private var topZone: some View {
        HStack(alignment: .center, spacing: 12) {
            powerButton

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(FlagHelper.flag(for: store.activeCountryCode))
                        .font(.system(size: 16))
                    Text(store.activeCountryDisplayName)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(palette.textPrimary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    providerIndicator
                }

                if let line = store.activeLocationLine {
                    HStack(spacing: 4) {
                        if line.kind != .cities {
                            Image(systemName: "mappin.and.ellipse")
                                .font(.system(size: 10))
                                .foregroundColor(palette.textMuted)
                        }
                        Text(line.text)
                            .font(.system(size: 11.5))
                            .foregroundColor(palette.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        if line.kind == .relay {
                            Text("Relay")
                                .font(.system(size: 9, weight: .semibold))
                                .foregroundColor(palette.amber)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(palette.amber.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                    .help(locationHelp(line))
                }

                if !store.status.running {
                    Text(idleMetaText)
                        .font(.system(size: 11))
                        .foregroundColor(store.phase.isTransitioning ? palette.amber : palette.textMuted)
                        .lineLimit(1)
                }
            }
        }
    }

    private var idleMetaText: String {
        if store.phase.isTransitioning {
            return store.phase.statusLabel
        }
        guard let country = activeCountry else { return "Ready to connect" }
        let servers = country.servers == 1 ? "1 server" : "\(country.servers) servers"
        return "Ready · \(servers)"
    }

    private var powerButton: some View {
        let running = store.status.running
        let transitioning = store.phase.isTransitioning
        let tint: Color = running ? palette.emerald : (transitioning ? palette.amber : palette.textSecondary)
        return Button {
            Task { await store.toggleConnection() }
        } label: {
            ZStack {
                Circle()
                    .fill(running || transitioning ? tint.opacity(0.14) : palette.cardElevated)
                Circle()
                    .stroke(running || transitioning ? tint.opacity(0.55) : palette.hairline, lineWidth: 1.5)

                if transitioning {
                    ProgressView()
                        .controlSize(.small)
                        .tint(palette.amber)
                } else {
                    Image(systemName: "power")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(running ? palette.emerald : palette.textPrimary)
                }
            }
            .frame(width: 46, height: 46)
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(transitioning)
        .help(running ? "Disconnect VPN" : "Connect VPN")
    }

    /// Quiet text naming how traffic is routed. When the tunnel is pinned to a
    /// provider, clicking it switches back to Auto.
    @ViewBuilder
    private var providerIndicator: some View {
        let pinnedWhileRunning = store.status.running && !store.status.autoProvider
        let label = HStack(spacing: 3) {
            Image(systemName: store.isAutoRouting ? "bolt.fill" : "pin.fill")
                .font(.system(size: 8, weight: .semibold))
                .foregroundColor(store.isAutoRouting ? palette.emerald.opacity(0.85) : palette.textMuted)
            Text(store.activeProviderBadgeText)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(palette.textSecondary)
                .lineLimit(1)
        }
        .fixedSize()

        if pinnedWhileRunning {
            Button {
                Task {
                    await store.connect(
                        countryCode: store.activeCountryCode,
                        providerId: nil,
                        serverId: nil,
                        forceAuto: true
                    )
                }
            } label: {
                label
            }
            .buttonStyle(.plain)
            .disabled(store.phase.isTransitioning)
            .help("Pinned to \(store.activeProviderDisplayName). Click to switch back to Auto (fastest)")
        } else {
            label
                .help(store.isAutoRouting ? "Auto routing picks the lowest-latency provider" : "Pinned provider")
        }
    }

    // MARK: - Connected meta strip

    private var connectedMeta: some View {
        HStack(spacing: 8) {
            let ipText = store.status.displayIP
            if ipText.isEmpty {
                Text("Verifying IP…")
                    .font(.system(size: 11))
                    .foregroundColor(palette.textMuted)
            } else {
                Button {
                    store.copyIPToClipboard()
                } label: {
                    HStack(spacing: 5) {
                        Text(ipText)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundColor(palette.textPrimary)
                            .lineLimit(1)
                        Image(systemName: store.copiedIP ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 9.5, weight: .medium))
                            .foregroundColor(store.copiedIP ? palette.emerald : palette.textMuted)
                            .opacity(store.copiedIP || isHoveringIP ? 1 : 0)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { isHoveringIP = $0 }
                .help(store.copiedIP ? "Copied" : "Public IP · click to copy")
            }

            HStack(spacing: 4) {
                Image(systemName: "clock")
                    .font(.system(size: 9.5))
                Text(ByteFormatting.formatDuration(seconds: store.elapsedSeconds))
                    .font(.system(size: 11).monospacedDigit())
                    .lineLimit(1)
                    .fixedSize()
            }
            .foregroundColor(palette.textMuted)
            .help("Connected for")

            Spacer(minLength: 4)

            Button {
                Task { await store.rotate() }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .font(.system(size: 9.5, weight: .medium))
                    Text("Rotate")
                        .font(.system(size: 10.5, weight: .medium))
                }
                .foregroundColor(palette.textPrimary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(palette.cardElevated)
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
            .buttonStyle(.plain)
            .disabled(store.phase.isTransitioning)
            .help(store.status.autoProvider ? "Rotate to next fastest provider" : "Rotate to a new server")
        }
    }

    // MARK: - Notices

    @ViewBuilder
    private var notices: some View {
        if store.status.killSwitchBlocked {
            notice(tint: palette.amber) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 11))
                    .foregroundColor(palette.amber)
                Text("Kill switch is blocking the network")
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundColor(palette.textPrimary)
                    .lineLimit(2)
                Spacer(minLength: 4)
                Button("Restore Network") {
                    Task { await store.restoreNetwork() }
                }
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundColor(.black)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(palette.amber)
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .buttonStyle(.plain)
            }
        } else if !store.isOneClickEnabled {
            notice(tint: nil) {
                Image(systemName: "bolt.shield")
                    .font(.system(size: 11))
                    .foregroundColor(palette.cyan)
                Text(store.needsHelperUpdate ? "Helper update available" : "Skip password prompts")
                    .font(.system(size: 10.5))
                    .foregroundColor(palette.textSecondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Button {
                    Task { await store.enableOneClick() }
                } label: {
                    HStack(spacing: 4) {
                        if store.isConfiguringHelper {
                            ProgressView()
                                .controlSize(.mini)
                        }
                        let buttonTitle = store.isConfiguringHelper
                            ? (store.needsHelperUpdate ? "Updating..." : "Enabling...")
                            : (store.needsHelperUpdate ? "Update One-Click" : "Enable One-Click")
                        Text(buttonTitle)
                            .font(.system(size: 10.5, weight: .semibold))
                            .lineLimit(1)
                            .fixedSize()
                    }
                    .foregroundColor(palette.cyan)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(store.isConfiguringHelper)
                .help("Install a helper so connecting does not ask for your password")
            }
        }

        if let errorMessage = store.lastError, !errorMessage.isEmpty {
            notice(tint: palette.danger) {
                Image(systemName: "exclamationmark.circle.fill")
                    .font(.system(size: 11))
                    .foregroundColor(palette.danger)
                Text(errorMessage)
                    .font(.system(size: 10.5))
                    .foregroundColor(palette.danger)
                    .lineLimit(2)
                Spacer(minLength: 4)
                Button {
                    store.lastError = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(palette.textMuted)
                }
                .buttonStyle(.plain)
            }
        }
    }

    /// A slim strip along the bottom of the card, separated by a hairline.
    private func notice<Content: View>(tint: Color?, @ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: 0) {
            Rectangle()
                .fill(palette.hairline)
                .frame(height: 1)
            HStack(spacing: 7) {
                content()
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(tint.map { $0.opacity(0.08) } ?? Color.clear)
        }
    }
}
