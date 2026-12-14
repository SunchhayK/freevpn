import SwiftUI

public struct FreeVPNPalette: Sendable {
    public let windowBackground: Color
    public let cardBackground: Color
    public let cardElevated: Color
    public let hairline: Color
    public let textPrimary: Color
    public let textSecondary: Color
    public let textMuted: Color
    public let emerald: Color
    public let cyan: Color
    public let amber: Color
    public let slate: Color
    public let danger: Color
    /// Fill for the primary Connect button: white text reads at 5.5:1 on it.
    public let buttonFill: Color
    /// Favorite star fill. An icon, so it can stay brighter than amber text.
    public let favorite: Color
    /// Destructive button fill: white text reads at 4.8:1 on it in both modes.
    public let dangerFill: Color

    public static func forColorScheme(_ scheme: ColorScheme) -> FreeVPNPalette {
        switch scheme {
        case .light:
            return FreeVPNPalette(
                windowBackground: Color(red: 0.949, green: 0.961, blue: 0.976), // #F2F5F9
                cardBackground: Color.white,
                cardElevated: Color(red: 0.925, green: 0.941, blue: 0.965),     // #ECF0F6
                hairline: Color.black.opacity(0.08),
                textPrimary: Color(red: 0.059, green: 0.090, blue: 0.165),      // #0F172A
                textSecondary: Color(red: 0.278, green: 0.333, blue: 0.412),    // #475569
                textMuted: Color(red: 0.333, green: 0.384, blue: 0.459),        // #556275 (4.6:1 on hover tint)
                emerald: Color(red: 0.016, green: 0.471, blue: 0.341),          // #047857 (5.5:1 on white)
                cyan: Color(red: 0.012, green: 0.412, blue: 0.631),             // #0369A1
                amber: Color(red: 0.659, green: 0.282, blue: 0.039),            // #A8480A (5.0:1 on its own tint)
                slate: Color(red: 0.392, green: 0.455, blue: 0.545),            // #64748B
                danger: Color(red: 0.863, green: 0.149, blue: 0.149),           // #DC2626
                buttonFill: Color(red: 0.016, green: 0.471, blue: 0.341),       // #047857
                favorite: Color(red: 0.851, green: 0.467, blue: 0.024),         // #D97706
                dangerFill: Color(red: 0.863, green: 0.149, blue: 0.149)        // #DC2626
            )
        case .dark:
            fallthrough
        @unknown default:
            return FreeVPNPalette(
                windowBackground: Color(red: 0.051, green: 0.067, blue: 0.090), // #0D1117
                cardBackground: Color(red: 0.082, green: 0.106, blue: 0.141),   // #151B24
                cardElevated: Color(red: 0.114, green: 0.145, blue: 0.196),     // #1D2532
                hairline: Color.white.opacity(0.07),
                textPrimary: Color(red: 0.945, green: 0.961, blue: 0.976),      // #F1F5F9
                textSecondary: Color(red: 0.659, green: 0.702, blue: 0.769),    // #A8B3C4
                textMuted: Color(red: 0.522, green: 0.576, blue: 0.659),        // #8593A8 (4.6:1 on tinted rows)
                emerald: Color(red: 0.063, green: 0.725, blue: 0.506),          // #10B981
                cyan: Color(red: 0.220, green: 0.741, blue: 0.973),             // #38BDF8
                amber: Color(red: 0.961, green: 0.620, blue: 0.043),            // #F59E0B
                slate: Color(red: 0.392, green: 0.455, blue: 0.545),            // #64748B
                danger: Color(red: 0.973, green: 0.443, blue: 0.443),           // #F87171
                buttonFill: Color(red: 0.016, green: 0.471, blue: 0.341),       // #047857
                favorite: Color(red: 0.961, green: 0.620, blue: 0.043),         // #F59E0B
                dangerFill: Color(red: 0.863, green: 0.149, blue: 0.149)        // #DC2626
            )
        }
    }

    /// Green under 60 ms, amber under 140 ms, red above.
    public func latencyTint(_ pingMs: Int) -> Color {
        if pingMs <= 60 { return emerald }
        if pingMs <= 140 { return amber }
        return danger
    }

    public func providerTint(_ providerId: String) -> Color {
        switch providerId.lowercased() {
        case "vpngate":
            return emerald
        case "vpngate_mirror", "vpngate-mirror":
            return cyan
        case "riseup", "riseupvpn":
            return Color(red: 0.659, green: 0.333, blue: 0.969)
        case "coop", "coopvpn":
            return amber
        case "vpnbook":
            return Color(red: 0.984, green: 0.443, blue: 0.522)  // #FB7185
        case "home", "home_server", "home-server":
            return Color(red: 0.506, green: 0.549, blue: 0.973)  // #818CF8
        default:
            return slate
        }
    }
}
