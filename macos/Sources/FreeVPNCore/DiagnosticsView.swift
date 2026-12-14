import SwiftUI

/// Shows `us-proxy doctor --json`. The Settings window drops this tab when the
/// CLI does not support the command.
public struct DiagnosticsView: View {
    @ObservedObject var model: DiagnosticsModel

    public init(model: DiagnosticsModel) {
        self.model = model
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                summaryBadge
                Spacer()
                if let lastRun = model.lastRun {
                    Text("Checked \(lastRun.formatted(date: .omitted, time: .shortened))")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                Button {
                    Task { await model.run() }
                } label: {
                    if model.isLoading {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Run Again", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(model.isLoading)
            }

            switch model.state {
            case .loaded(let report):
                List(report.checks) { check in
                    DiagnosticsRow(check: check)
                }
                .listStyle(.inset)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.primary.opacity(0.08), lineWidth: 1)
                )
            case .idle, .loading:
                VStack(spacing: 8) {
                    ProgressView()
                    Text("Running us-proxy doctor…")
                        .foregroundColor(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .unavailable(let message):
                Text(message)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    @ViewBuilder
    private var summaryBadge: some View {
        if case .loaded(let report) = model.state {
            let fails = report.count(.fail)
            let warns = report.count(.warn)
            let passes = report.count(.pass)
            let (text, symbol, color): (String, String, Color) = {
                if fails > 0 {
                    return ("\(fails) failing", "xmark.octagon.fill", .red)
                }
                if warns > 0 {
                    return ("\(warns) warning\(warns == 1 ? "" : "s")", "exclamationmark.triangle.fill", .orange)
                }
                return ("All \(passes) checks passed", "checkmark.seal.fill", .green)
            }()
            Label(text, systemImage: symbol)
                .font(.headline)
                .foregroundColor(color)
        } else {
            Label("Diagnostics", systemImage: "stethoscope")
                .font(.headline)
        }
    }
}

private struct DiagnosticsRow: View {
    let check: DoctorCheck

    private var icon: (String, Color) {
        switch check.status {
        case .pass: return ("checkmark.circle.fill", .green)
        case .warn: return ("exclamationmark.triangle.fill", .orange)
        case .fail: return ("xmark.circle.fill", .red)
        case .unknown: return ("questionmark.circle", .secondary)
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon.0)
                .foregroundColor(icon.1)
                .font(.system(size: 14))
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(check.label)
                    .font(.system(size: 12.5, weight: .semibold))
                if !check.detail.isEmpty {
                    Text(check.detail)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
        }
        .padding(.vertical, 3)
    }
}
