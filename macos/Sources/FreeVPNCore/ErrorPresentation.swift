import Foundation

/// Turns what the CLI says when something fails into one sentence a person
/// can act on. Raw tracebacks and shell noise stay out of the popover.
public enum UserFacingError {
    public static func describe(_ error: Error) -> String {
        if let cliError = error as? CLIError {
            switch cliError {
            case .executableNotFound:
                return cliError.errorDescription ?? "The us-proxy command line tool was not found."
            case .timedOut(let command, let seconds):
                return "\(activity(for: command)) took longer than \(seconds) s and was stopped. "
                    + "If this keeps happening, open Settings › Diagnostics."
            case .nonZeroExit(_, let message), .backendError(let message):
                return describe(message: message)
            case .invalidJSON:
                // The decoder's own words ("The data couldn't be read…") help
                // nobody here; Diagnostics keeps them.
                return "The us-proxy tool sent a reply FreeVPN could not read. Try again. "
                    + "If this keeps happening, open Settings › Diagnostics."
            case .emptyOutput:
                return "The us-proxy tool returned nothing. It may have been interrupted; try again."
            case .launchFailed:
                return "FreeVPN could not start its us-proxy tool. Quit and reopen FreeVPN, then try again. "
                    + "If this keeps happening, open Settings › Diagnostics."
            }
        }
        if error is DecodingError {
            return "The us-proxy tool sent a reply FreeVPN could not read. Try again."
        }
        return describe(message: error.localizedDescription)
    }

    /// The technical text behind a failure, for Diagnostics and tooltips.
    /// Never the popover's main line.
    public static func technicalDetail(_ error: Error) -> String {
        if let cliError = error as? CLIError, let text = cliError.errorDescription {
            return text
        }
        let nsError = error as NSError
        return "\(nsError.domain) \(nsError.code): \(nsError.localizedDescription)"
    }

    /// Foundation's and Swift's stock sentences. They name no cause a person
    /// can act on ("The operation couldn't be completed. (NSPOSIXErrorDomain
    /// error 9.)"), so they never reach the popover as they are.
    static func isSystemBoilerplate(_ text: String) -> Bool {
        let lower = text.lowercased().replacingOccurrences(of: "\u{2019}", with: "'")
        let phrases = [
            "the data couldn't be read",
            "isn't in the correct format",
            "the operation couldn't be completed",
            "couldn't be opened",
            "error domain=",
            "nscocoaerrordomain",
            "nsposixerrordomain",
            "nsosstatuserrordomain",
            "swift.decodingerror",
            "decodingerror",
        ]
        return phrases.contains { lower.contains($0) }
    }

    /// The same mapping for an `error` string the CLI put in its JSON.
    public static func describe(message raw: String) -> String {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty {
            return "Something went wrong, but the us-proxy tool gave no details."
        }
        let lower = text.lowercased()

        if isSystemBoilerplate(text) && !lower.contains("traceback (most recent call last)") {
            return "Something went wrong while talking to the us-proxy tool. Try again. "
                + "If this keeps happening, open Settings › Diagnostics."
        }
        if lower.contains("openvpn binary not found") || lower.contains("openvpn is not installed") {
            return "OpenVPN is not installed. In Terminal, run: brew install openvpn"
        }
        if lower.contains("user canceled") || lower.contains("user cancelled") || lower.contains("(-128)") {
            return "The password prompt was cancelled. Turn on One-Click Connect to skip it next time."
        }
        if lower.contains("found 0 candidate") || lower.contains("no servers") || lower.contains("no usable server") {
            return "No servers are available for that country right now. Retry, or try another country or provider."
        }
        if lower.contains("connect cancelled") || lower.contains("a stop was requested") {
            return "The connection was cancelled before it finished."
        }
        if lower.contains("(sigterm)") || lower.contains("was stopped before it finished")
            || lower.contains("was interrupted before it finished") {
            return "The us-proxy tool was stopped before it finished. Try again."
        }
        if lower.contains("is already running") {
            return "Another tunnel is already running. Disconnect it first, then try again."
        }
        if lower.contains("another vpn command is") || lower.contains("lifecycle lock") || lower.contains("busy") {
            return "The tunnel is still finishing another command. Try again in a moment."
        }
        if lower.contains("network is unreachable") || lower.contains("nodename nor servname")
            || lower.contains("temporary failure in name resolution") || lower.contains("no route to host") {
            return "No internet connection. Check your network and try again."
        }
        if lower.contains("egress was") || lower.contains("egress is not") || lower.contains("egress unknown") {
            return "That server did not come up in the right country, so it was disconnected. Try again or pick another server."
        }
        if lower.contains("traceback (most recent call last)") {
            let last = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
                .last(where: { !$0.isEmpty }) ?? ""
            if last.hasPrefix("PermissionError") {
                // Python quotes the path after the last ": ", with ' or " depending on its contents.
                var path = ""
                if let range = last.range(of: ": ", options: .backwards) {
                    path = String(last[range.upperBound...]).trimmingCharacters(in: CharacterSet(charactersIn: "'\" "))
                }
                if path.hasPrefix("[Errno") { path = "" }
                return "The us-proxy tool was denied access to " + (path.isEmpty ? "a file it needs." : "\(clip(path)).")
            }
            return "The us-proxy tool hit an internal error" + (last.isEmpty ? "." : ": \(clip(last))")
        }

        // Otherwise: the first meaningful line, minus the CLI's own prefixes.
        var line = text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .first(where: { !$0.isEmpty && !$0.hasPrefix("Stopping the local HTTP proxy") && !$0.hasPrefix("Proxy is not running")
                && !$0.hasPrefix("System proxy") }) ?? text
        for prefix in ["Error: ", "error: ", "Could not start the tunnel: ", "Could not stop the tunnel: "] where line.hasPrefix(prefix) {
            line = String(line.dropFirst(prefix.count))
        }
        return clip(line)
    }

    private static func activity(for command: String) -> String {
        switch command {
        case "vpn start": return "Connecting"
        case "vpn stop": return "Disconnecting"
        case "vpn rotate": return "Switching servers"
        case "vpn status": return "Checking the tunnel"
        case "vpn speedtest": return "The speed test"
        case "vpn helper": return "Setting up One-Click Connect"
        default: return "The last command"
        }
    }

    private static func clip(_ line: String, limit: Int = 180) -> String {
        guard line.count > limit else { return line }
        return String(line.prefix(limit - 1)).trimmingCharacters(in: .whitespaces) + "…"
    }
}
