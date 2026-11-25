import SwiftUI

public struct SparklineView: View {
    public let samples: [TrafficSample]
    public let palette: FreeVPNPalette
    public let isActive: Bool

    public init(samples: [TrafficSample], palette: FreeVPNPalette, isActive: Bool) {
        self.samples = samples
        self.palette = palette
        self.isActive = isActive
    }

    public var body: some View {
        Canvas { context, size in
            let width = size.width
            let height = size.height
            guard width > 4, height > 4 else { return }

            // Subtle baseline grid lines
            let gridColor = palette.hairline
            for ratio in [0.25, 0.5, 0.75, 1.0] {
                let y = height - CGFloat(ratio) * (height - 4) - 2
                var gridPath = Path()
                gridPath.move(to: CGPoint(x: 0, y: y))
                gridPath.addLine(to: CGPoint(x: width, y: y))
                context.stroke(
                    gridPath,
                    with: .color(gridColor),
                    style: StrokeStyle(lineWidth: 0.5, dash: ratio < 1.0 ? [2, 3] : [])
                )
            }

            let count = TrafficMeter.maxSamples
            let padded: [TrafficSample]
            if samples.count >= count {
                padded = Array(samples.suffix(count))
            } else {
                let missing = count - samples.count
                let zeros = (0..<missing).map { TrafficSample(id: -$0 - 1, downloadBytesPerSec: 0, uploadBytesPerSec: 0) }
                padded = zeros + samples
            }

            let peak = max(
                64_000.0,
                padded.reduce(0.0) { max($0, max($1.downloadBytesPerSec, $1.uploadBytesPerSec)) } * 1.15
            )

            let downPoints = points(for: padded.map(\.downloadBytesPerSec), width: width, height: height, peak: peak)
            let upPoints = points(for: padded.map(\.uploadBytesPerSec), width: width, height: height, peak: peak)

            let downPath = smoothPath(through: downPoints)
            var fillPath = downPath
            if let last = downPoints.last, let first = downPoints.first {
                fillPath.addLine(to: CGPoint(x: last.x, y: height - 2))
                fillPath.addLine(to: CGPoint(x: first.x, y: height - 2))
                fillPath.closeSubpath()
            }

            let downGradient = Gradient(colors: [
                palette.emerald.opacity(isActive ? 0.30 : 0.08),
                palette.emerald.opacity(0.01),
            ])
            context.fill(
                fillPath,
                with: .linearGradient(
                    downGradient,
                    startPoint: CGPoint(x: 0, y: 0),
                    endPoint: CGPoint(x: 0, y: height)
                )
            )
            context.stroke(
                downPath,
                with: .color(palette.emerald.opacity(isActive ? 0.95 : 0.35)),
                style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round)
            )

            let upPath = smoothPath(through: upPoints)
            context.stroke(
                upPath,
                with: .color(palette.cyan.opacity(isActive ? 0.85 : 0.30)),
                style: StrokeStyle(lineWidth: 1.2, lineCap: .round, lineJoin: .round)
            )
        }
        .frame(height: 50)
    }

    private func points(for values: [Double], width: CGFloat, height: CGFloat, peak: Double) -> [CGPoint] {
        guard values.count > 1 else { return [] }
        let usableHeight = max(4, height - 6)
        let stepX = width / CGFloat(values.count - 1)
        return values.enumerated().map { idx, val in
            let norm = min(1.0, max(0.0, val / peak))
            let x = CGFloat(idx) * stepX
            let y = (height - 2) - CGFloat(norm) * usableHeight
            return CGPoint(x: x, y: y)
        }
    }

    private func smoothPath(through pts: [CGPoint]) -> Path {
        var path = Path()
        guard let first = pts.first else { return path }
        path.move(to: first)
        guard pts.count > 1 else { return path }

        for i in 1..<pts.count {
            let prev = pts[i - 1]
            let curr = pts[i]
            let midX = (prev.x + curr.x) / 2
            path.addCurve(
                to: curr,
                control1: CGPoint(x: midX, y: prev.y),
                control2: CGPoint(x: midX, y: curr.y)
            )
        }
        return path
    }
}
