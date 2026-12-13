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

        VStack(spacing: 8) {
            HeaderView(store: store, palette: palette)

            VStack(spacing: 8) {
                StatusBannerView(store: store, palette: palette)
                HeroConnectionCard(store: store, palette: palette)
                TelemetryCard(store: store, meter: store.trafficMeter, palette: palette)
                RegionPickerView(store: store, palette: palette)
            }
            .padding(.horizontal, 12)

            FooterView(store: store, palette: palette)
        }
        .frame(width: 360, height: 540)
        .background(palette.windowBackground)
        .preferredColorScheme(forcedColorScheme)
    }
}
