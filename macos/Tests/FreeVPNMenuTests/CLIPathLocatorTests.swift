import XCTest
@testable import FreeVPNCore

final class CLIPathLocatorTests: XCTestCase {
    func testEnvironmentOverrideWins() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            bundleURL: URL(fileURLWithPath: "/Applications/FreeVPN.app"),
            executablePath: "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, "/custom/bin/us-proxy")
    }

    func testAncestorSearchFindsRepoCLI() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app"),
            executablePath: "/repo/macos/build/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            isExecutable: { path in path == "/repo/us-proxy" }
        )
        XCTAssertEqual(resolved, "/repo/us-proxy")
    }

    func testFallbackUsedWhenNoMatch() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/opt/FreeVPN.app"),
            executablePath: nil,
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, "/opt/FreeVPN.app/Contents/Resources/us-proxy")
    }

    func testCurrentDirectoryIsNotSearched() {
        // A planted `us-proxy` in the shell's working directory must never win.
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/opt/FreeVPN.app"),
            executablePath: "/opt/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            isExecutable: { path in path.hasPrefix(FileManager.default.currentDirectoryPath) }
        )
        XCTAssertEqual(resolved, "/opt/FreeVPN.app/Contents/Resources/us-proxy")
    }
}
