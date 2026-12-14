import SwiftUI

public struct HeroConnectionCard: View {
    @ObservedObject public var store: VPNStore
    public let palette: FreeVPNPalette

    public init(store: VPNStore, palette: FreeVPNPalette) {
        self.store = store
        self.palette = palette
    }

    private var powerColor: Color {
        if store.phase.isTransitioning {
            return palette.amber
        }
        return store.status.running ? palette.emerald : palette.textSecondary
    }

    private var providerBadgeColor: Color {
        if store.isAutoRouting {
            return palette.emerald
        }
        let pid = store.status.running ? store.status.provider : (store.selectedProviderId ?? "")
        return palette.providerTint(pid)
    }

    private func locationTint(_ kind: LocationLineKind) -> Color {
        switch kind {
        case .exit: return palette.emerald
        case .relay: return palette.amber
        case .cities: return palette.textMuted
        }
    }

    private func locationHelp(_ line: (text: String, kind: LocationLineKind)) -> String {
        switch line.kind {
        case .exit: return "Your traffic exits in \(line.text)"
        case .relay: return "Connecting through a relay in \(line.text)"
        case .cities: return "Cities with servers in this country"
        }
    }

    public var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 12) {
                Button {
                    Task { await store.toggleConnection() }
                } label: {
                    ZStack {
                        Circle()
                            .fill(
                                store.status.running
                                    ? palette.emerald.opacity(0.16)
                                    : (store.phase.isTransitioning ? palette.amber.opacity(0.16) : palette.cardElevated)
                            )
                            .frame(width: 48, height: 48)
                            .overlay(
                                Circle().stroke(
                                    store.status.running
                                        ? palette.emerald.opacity(0.75)
                                        : (store.phase.isTransitioning ? palette.amber.opacity(0.75) : palette.hairline),
                                    lineWidth: 1.5
                                )
                            )

                        if store.phase.isTransitioning {
                            ProgressView()
                                .controlSize(.small)
                                .tint(palette.amber)
                        } else {
                            Image(systemName: "power")
                                .font(.system(size: 19, weight: .bold))
                                .foregroundColor(store.status.running ? palette.emerald : palette.textPrimary)
                        }
                    }
                }
                .buttonStyle(.plain)
                .disabled(store.phase.isTransitioning)
                .help(store.status.running ? "Disconnect VPN" : "Connect VPN")

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(FlagHelper.flag(for: store.activeCountryCode))
                            .font(.system(size: 18))

                        Text(store.activeCountryDisplayName)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundColor(palette.textPrimary)
                            .lineLimit(1)

                        Spacer(minLength: 4)

                        HStack(spacing: 3) {
                            if store.isAutoRouting {
                                Image(systemName: "bolt.fill")
                                    .font(.system(size: 8.5, weight: .bold))
                            }
                            Text(store.activeProviderBadgeText)
                                .font(.system(size: 10, weight: .semibold))
                                .lineLimit(1)
                        }
                        .foregroundColor(providerBadgeColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(providerBadgeColor.opacity(0.14))
                        .clipShape(Capsule())
                        .help(
                            store.isAutoRouting
                                ? "Auto routing picks the lowest-latency provider"
                                : "Pinned provider"
                        )

                        if store.status.running && !store.status.autoProvider {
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
                                Text("Auto")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundColor(palette.textSecondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            .disabled(store.phase.isTransitioning)
                            .help("Switch back to the fastest provider automatically")
                        }
                    }

                    if let line = store.activeLocationLine {
                        HStack(spacing: 4) {
                            Image(systemName: line.kind == .cities ? "mappin.and.ellipse" : "mappin.circle.fill")
                                .font(.system(size: 10.5))
                                .foregroundColor(locationTint(line.kind))
                            Text(line.text)
                                .font(.system(size: line.kind == .cities ? 11 : 12, weight: line.kind == .cities ? .regular : .semibold))
                                .foregroundColor(line.kind == .cities ? palette.textSecondary : palette.textPrimary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            if !line.kind.tag.isEmpty {
                                Text(line.kind.tag.uppercased())
                                    .font(.system(size: 8.5, weight: .bold))
                                    .foregroundColor(locationTint(line.kind))
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 1)
                                    .background(locationTint(line.kind).opacity(0.14))
                                    .clipShape(Capsule())
                            }
                        }
                        .help(locationHelp(line))
                    }

                    Text(store.activeLocationSubtitle)
                        .font(.system(size: 11))
                        .foregroundColor(palette.textSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Divider().overlay(palette.hairline)

            HStack(spacing: 6) {
                Image(systemName: store.status.running ? "network.badge.shield.half.filled" : "globe")
                    .font(.system(size: 11))
                    .foregroundColor(store.status.running ? palette.emerald : palette.textMuted)

                Text(store.status.running ? "Public IP" : "Status")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(palette.textMuted)

                let ipText = store.status.displayIP
                Text(ipText.isEmpty ? (store.status.running ? "Verifying..." : "Not connected") : ipText)
                    .font(.system(size: 11.5, weight: .semibold, design: ipText.isEmpty ? .default : .monospaced))
                    .foregroundColor(ipText.isEmpty ? palette.textMuted : palette.textPrimary)
                    .lineLimit(1)

                if store.status.running && !ipText.isEmpty {
                    Button {
                        store.copyIPToClipboard()
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: store.copiedIP ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 10, weight: .semibold))
                            if store.copiedIP {
                                Text("Copied")
                                    .font(.system(size: 10, weight: .semibold))
                            }
                        }
                        .foregroundColor(store.copiedIP ? palette.emerald : palette.textSecondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(palette.cardElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Public IP")
                }

                Spacer()

                if store.status.running {
                    Button {
                        Task { await store.rotate() }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .font(.system(size: 10, weight: .semibold))
                            Text("Rotate")
                                .font(.system(size: 10.5, weight: .semibold))
                        }
                        .foregroundColor(palette.textPrimary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3.5)
                        .background(palette.cardElevated)
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(palette.hairline, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(store.phase.isTransitioning)
                    .help(store.status.autoProvider ? "Rotate to next fastest provider" : "Rotate to a new server")
                }
            }

            if !store.isOneClickEnabled && !store.status.killSwitchBlocked {
                HStack(spacing: 7) {
                    Image(systemName: "bolt.shield.fill")
                        .font(.system(size: 11.5))
                        .foregroundColor(palette.cyan)

                    Text(store.needsHelperUpdate ? "Helper update available" : "Skip password prompts")
                        .font(.system(size: 10.5, weight: .medium))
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
                                .font(.system(size: 10, weight: .semibold))
                                .lineLimit(1)
                                .fixedSize()
                        }
                        .foregroundColor(.white)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3.5)
                        .background(palette.cyan)
                        .clipShape(RoundedRectangle(cornerRadius: 5.5))
                    }
                    .buttonStyle(.plain)
                    .disabled(store.isConfiguringHelper)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5.5)
                .background(palette.cyan.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 7))
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(palette.cyan.opacity(0.28), lineWidth: 1)
                )
            }

            if store.status.killSwitchBlocked {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11.5))
                        .foregroundColor(palette.amber)

                    Text("Kill switch active — network blocked. Click Restore Network")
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
                .padding(8)
                .background(palette.amber.opacity(0.14))
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(palette.amber.opacity(0.4), lineWidth: 1)
                )
            }

            if let errorMessage = store.lastError, !errorMessage.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 11))
                        .foregroundColor(palette.danger)
                    Text(errorMessage)
                        .font(.system(size: 10.5))
                        .foregroundColor(palette.danger)
                        .lineLimit(2)
                    Spacer()
                    Button {
                        store.lastError = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundColor(palette.textMuted)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(palette.danger.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(10)
        .background(palette.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 11))
        .overlay(
            RoundedRectangle(cornerRadius: 11)
                .stroke(palette.hairline, lineWidth: 1)
        )
    }
}
