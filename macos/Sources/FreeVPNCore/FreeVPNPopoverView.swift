import SwiftUI

public struct FreeVPNPopoverView: View {
    @ObservedObject public var store: VPNStore
    @Environment(\.colorScheme) private var systemColorScheme
    private let forcedColorScheme: ColorScheme?
    private let telemetryInitiallyExpanded: Bool

    public init(store: VPNStore, forcedColorScheme: ColorScheme? = nil, telemetryInitiallyExpanded: Bool = false) {
        self.store = store
        self.forcedColorScheme = forcedColorScheme
        self.telemetryInitiallyExpanded = telemetryInitiallyExpanded
    }

    private var effectiveScheme: ColorScheme {
        forcedColorScheme ?? systemColorScheme
    }

    /// Popover size, shared with the preview renderer.
    public static let size = CGSize(width: 360, height: 580)

    public var body: some View {
        let palette = FreeVPNPalette.forColorScheme(effectiveScheme)

        VStack(spacing: 8) {
            HeaderView(store: store, palette: palette)

            VStack(spacing: 8) {
                StatusBannerView(store: store, palette: palette)
                HeroConnectionCard(store: store, palette: palette)
                // Live traffic only means something while the tunnel is up.
                if store.status.running {
                    TelemetryCard(
                        store: store,
                        meter: store.trafficMeter,
                        palette: palette,
                        initiallyExpanded: telemetryInitiallyExpanded
                    )
                }
                RegionPickerView(store: store, palette: palette)
            }
            .padding(.horizontal, 12)

            FooterView(store: store, palette: palette)
        }
        .frame(width: Self.size.width, height: Self.size.height)
        .background(palette.windowBackground)
        .preferredColorScheme(forcedColorScheme)
    }
}
