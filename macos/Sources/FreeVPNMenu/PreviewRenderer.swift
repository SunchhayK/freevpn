import AppKit
import FreeVPNCore
import SwiftUI

enum PreviewRenderError: Error, LocalizedError {
    case imageRenderFailed(String)
    case pngEncodingFailed(String)

    var errorDescription: String? {
        switch self {
        case .imageRenderFailed(let name):
            return "ImageRenderer failed to produce CGImage for \(name)"
        case .pngEncodingFailed(let name):
            return "PNG encoding failed for \(name)"
        }
    }
}

@MainActor
enum PreviewRenderer {
    static func renderAll(to outputDir: String) throws -> [String] {
        let dirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        let specs: [(filename: String, scheme: ColorScheme, store: VPNStore)] = [
            ("connected-dark.png", .dark, VPNStore.previewConnected()),
            ("regions-dark.png", .dark, VPNStore.previewRegions()),
            ("disconnected-dark.png", .dark, VPNStore.previewDisconnected()),
            ("connected-light.png", .light, VPNStore.previewConnected()),
        ]

        var writtenPaths: [String] = []
        for spec in specs {
            let fileURL = dirURL.appendingPathComponent(spec.filename)
            try renderOne(
                view: FreeVPNPopoverView(store: spec.store, forcedColorScheme: spec.scheme),
                scheme: spec.scheme,
                to: fileURL
            )
            writtenPaths.append(fileURL.path)
        }
        return writtenPaths
    }

    private static func renderOne<V: View>(
        view: V,
        scheme: ColorScheme,
        to url: URL
    ) throws {
        let appearanceName: NSAppearance.Name = scheme == .dark ? .darkAqua : .aqua
        let renderer = ImageRenderer(content: view)
        renderer.scale = 2.0
        renderer.proposedSize = ProposedViewSize(width: 360, height: 540)

        var renderedCGImage: CGImage?
        if let appearance = NSAppearance(named: appearanceName) {
            appearance.performAsCurrentDrawingAppearance {
                renderedCGImage = renderer.cgImage
            }
        } else {
            renderedCGImage = renderer.cgImage
        }

        guard let cgImage = renderedCGImage else {
            throw PreviewRenderError.imageRenderFailed(url.lastPathComponent)
        }

        let bitmap = NSBitmapImageRep(cgImage: cgImage)
        bitmap.size = NSSize(width: 360, height: 540)
        guard let pngData = bitmap.representation(using: .png, properties: [:]) else {
            throw PreviewRenderError.pngEncodingFailed(url.lastPathComponent)
        }

        try pngData.write(to: url, options: .atomic)
    }
}
