import AppKit
import SwiftUI

/// Shows `us-proxy doctor --json`. The Settings window drops this tab only when
/// the CLI has no doctor command; other errors show here with Run Again.
public struct DiagnosticsView: View {
    @ObservedObject var model: DiagnosticsModel
    /// Lets the helper row offer Set Up… / Update… instead of a Terminal command.
    @ObservedObject var store: VPNStore
    @State private var copied = false
    @State private var showFailureDetails = false

    public init(model: DiagnosticsModel, store: VPNStore) {
        self.model = model
        self.store = store
    }

    /// One line per check, the shape people paste into a bug report.
    static func reportText(_ report: DoctorReport) -> String {
        report.checks.map { check in
            let tag = check.status.rawValue.uppercased()
            let line = check.detail.isEmpty ? "[\(tag)] \(check.label)" : "[\(tag)] \(check.label): \(check.detail)"
            return check.hint.isEmpty ? line : line + " (\(check.hint))"
        }.joined(separator: "\n")
    }

    /// What Copy Report puts on the clipboard: the checks, or the failure text.
    private var copyableText: String? {
        switch model.state {
        case .loaded(let report): return Self.reportText(report)
        case .failed(let message), .unavailable(let message): return message
        default: return nil
        }
    }

    private func copy(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        copied = true
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            copied = false
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    summaryBadge
                    if let lastRun = model.lastRun {
                        Text("Checked \(lastRun.formatted(date: .omitted, time: .shortened))")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                Spacer()
                if let text = copyableText {
                    Button {
                        copy(text)
                    } label: {
                        Label(copied ? "Copied" : "Copy Report", systemImage: copied ? "checkmark" : "doc.on.doc")
                    }
                    .help("Copy every check and its detail as text, for a bug report")
                }
                if !showsInlineRunAgain {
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
            }

            switch model.state {
            case .loaded(let report):
                List(report.checks) { check in
                    DiagnosticsRow(check: check, helper: helperAction(for: check))
                        .listRowSeparator(.visible)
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
            case .failed(let message), .unavailable(let message):
                failure(message)
            }
        }
    }

    /// The failure view has its own Run Again; two identical buttons read twice.
    private var showsInlineRunAgain: Bool {
        if case .failed = model.state { return true }
        if case .unavailable = model.state { return true }
        return false
    }

    /// The helper check is the one a button can fix from here. Not while a
    /// connect is running: that may be showing its own password prompt.
    private func helperAction(for check: DoctorCheck) -> DiagnosticsRow.HelperAction? {
        guard check.id == "helper", check.status != .pass else { return nil }
        // Installed per the tunnel status yet not passing here means it needs replacing.
        let outdated = store.needsHelperUpdate || (store.helperStatus == nil && store.status.helperInstalled == true)
        return DiagnosticsRow.HelperAction(
            title: store.isConfiguringHelper ? "Setting up…" : (outdated ? "Update…" : "Set Up…"),
            busy: store.isConfiguringHelper || store.phase.isTransitioning,
            error: store.helperError,
            run: {
                Task {
                    await store.enableOneClick()
                    await model.run()
                }
            }
        )
    }

    /// The header's Run Again button retries. The traceback stays available
    /// for a bug report but a person reads one sentence first.
    private func failure(_ message: String) -> some View {
        let raw = message.trimmingCharacters(in: .whitespacesAndNewlines)
        var plain = UserFacingError.describe(message: raw)
        if let last = plain.last, !".!?…".contains(last) { plain += "." }
        return VStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 26))
                .foregroundColor(.orange)
            Text("Diagnostics could not run")
                .font(.headline)
            Text(plain)
                .font(.system(size: 12))
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: 420)
            Button {
                Task { await model.run() }
            } label: {
                Label("Run Again", systemImage: "arrow.clockwise")
            }
            .disabled(model.isLoading)
            .padding(.bottom, 4)
            DisclosureGroup(isExpanded: $showFailureDetails) {
                Text(raw)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(12)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .background(Color.primary.opacity(0.04))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            } label: {
                Text("Technical details")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.secondary)
            }
            .padding(10)
            .frame(maxWidth: 420)
            .background(Color.primary.opacity(0.04))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private var summaryBadge: some View {
        if case .loaded(let report) = model.state {
            let fails = report.count(.fail)
            let warns = report.count(.warn)
            let passes = report.count(.pass)
            let (text, symbol, color): (String, String, Color) = {
                if fails > 0 {
                    let warnPart = warns > 0 ? ", \(warns) warning\(warns == 1 ? "" : "s")" : ""
                    return ("\(fails) failing\(warnPart)", "xmark.octagon.fill", .red)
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
    struct HelperAction {
        let title: String
        let busy: Bool
        let error: String?
        let run: () -> Void
    }

    let check: DoctorCheck
    var helper: HelperAction? = nil

    /// A command after "Run:" is set in monospace so it reads as something to type.
    static func styledDetail(_ detail: String) -> AttributedString {
        var text = AttributedString(detail)
        if let range = detail.range(of: "Run: "),
           let start = AttributedString.Index(range.upperBound, within: text) {
            text[start..<text.endIndex].font = .system(size: 11, design: .monospaced)
        } else if let open = detail.range(of: "Run '"),
                  let close = detail.range(of: "'", range: open.upperBound..<detail.endIndex),
                  let start = AttributedString.Index(open.upperBound, within: text),
                  let end = AttributedString.Index(close.lowerBound, within: text) {
            text[start..<end].font = .system(size: 11, design: .monospaced)
        }
        return text
    }

    private var icon: (String, Color) {
        switch check.status {
        case .pass: return ("checkmark.circle.fill", .green)
        case .warn: return ("exclamationmark.triangle.fill", .orange)
        case .fail: return ("xmark.circle.fill", .red)
        case .unknown: return ("info.circle", .secondary)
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
                    Text(Self.styledDetail(check.detail))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // The CLI's hint is usually a command; with a button here it would say the same thing.
                if helper == nil, !check.hint.isEmpty {
                    Text(Self.styledDetail(check.hint))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let error = helper?.error, !error.isEmpty {
                    Text(error)
                        .font(.system(size: 11))
                        .foregroundColor(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            if let helper {
                Button(helper.title, action: helper.run)
                    .controlSize(.small)
                    .disabled(helper.busy)
                    .help("Installs or updates the helper. macOS asks for your password once.")
            }
        }
        .padding(.vertical, 3)
    }
}
