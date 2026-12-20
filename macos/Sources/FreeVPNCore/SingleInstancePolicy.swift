import Foundation

/// Decides whether a launch should hand off to a copy already running.
/// Two copies (an installed app and a worktree build share the bundle
/// identifier) share defaults and history and fight over the tunnel.
public enum SingleInstancePolicy {
    public struct Candidate: Equatable, Sendable {
        public let pid: pid_t
        /// `NSRunningApplication.isTerminated`: the copy has exited but the
        /// running-application list has not caught up yet.
        public let isTerminated: Bool

        public init(pid: pid_t, isTerminated: Bool = false) {
            self.pid = pid
            self.isTerminated = isTerminated
        }
    }

    /// The running copy to hand off to, or nil to start normally. A bare
    /// binary (`swift run`) has no bundle identifier and is never matched.
    /// A copy that has already exited is skipped: handing off to it would
    /// leave no FreeVPN running at all after a quick Quit and relaunch.
    public static func instanceToHandOffTo(
        bundleIdentifier: String?,
        candidates: [Candidate],
        currentPID: pid_t
    ) -> pid_t? {
        guard let bundleIdentifier, !bundleIdentifier.isEmpty else { return nil }
        return candidates.first { $0.pid != currentPID && !$0.isTerminated }?.pid
    }
}
