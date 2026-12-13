import AppKit
import FreeVPNCore
import SwiftUI

@main
@MainActor
enum FreeVPNEntrypoint {
    static func main() {
        let args = CommandLine.arguments

        if let idx = args.firstIndex(of: "--decode-check") {
            guard args.count > idx + 2 else {
                fputs("Usage: FreeVPNMenu --decode-check <kind> <json_path>\n", stderr)
                Foundation.exit(2)
            }
            let kind = args[idx + 1]
            let jsonPath = args[idx + 2]
            do {
                try DecodeChecker.validate(kindName: kind, filePath: jsonPath)
                print("OK: decoded \(kind) from \(jsonPath)")
                Foundation.exit(0)
            } catch {
                fputs("Decode check failed (\(kind)): \(error.localizedDescription)\n", stderr)
                Foundation.exit(1)
            }
        }

        if let idx = args.firstIndex(of: "--render-previews") {
            guard args.count > idx + 1 else {
                fputs("Usage: FreeVPNMenu --render-previews <output_dir>\n", stderr)
                Foundation.exit(2)
            }
            let outputDir = args[idx + 1]
            let app = NSApplication.shared
            app.setActivationPolicy(.prohibited)

            do {
                let paths = try PreviewRenderer.renderAll(to: outputDir)
                for path in paths {
                    print("Rendered \(path)")
                }
                Foundation.exit(0)
            } catch {
                fputs("Preview render failed: \(error.localizedDescription)\n", stderr)
                Foundation.exit(1)
            }
        }

        FreeVPNMenuApp.main()
    }
}

final class FreeVPNAppDelegate: NSObject, NSApplicationDelegate {
    var onLaunch: (@MainActor () -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        if let onLaunch {
            Task { @MainActor in
                onLaunch()
            }
        }
    }
}

struct FreeVPNMenuApp: App {
    @NSApplicationDelegateAdaptor(FreeVPNAppDelegate.self) private var appDelegate
    /// Owns the store plus the global shortcut, notifications, diagnostics and
    /// the Settings window.
    @StateObject private var controller = AppController()

    var body: some Scene {
        MenuBarExtra {
            FreeVPNPopoverView(store: controller.store)
                .onAppear {
                    controller.start()
                }
        } label: {
            MenuBarStatusLabel(store: controller.store)
                .onAppear {
                    let controller = controller
                    appDelegate.onLaunch = {
                        controller.start()
                    }
                    controller.start()
                }
        }
        .menuBarExtraStyle(.window)
    }
}

private struct MenuBarStatusLabel: View {
    @ObservedObject var store: VPNStore

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: store.phase.symbolName)
            if let text = store.menuBarLabelText {
                Text(text)
                    .font(.system(size: 11, weight: .medium).monospacedDigit())
            }
        }
    }
}
