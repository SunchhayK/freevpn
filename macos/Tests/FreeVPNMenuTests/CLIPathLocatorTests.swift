import XCTest
@testable import FreeVPNCore

final class CLIPathLocatorTests: XCTestCase {
    func testEnvironmentOverrideWins() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            bundleURL: URL(fileURLWithPath: "/Applications/FreeVPN.app"),
            executablePath: "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            currentDirectory: "/tmp",
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, "/custom/bin/us-proxy")
    }

    func testAncestorSearchFindsRepoCLI() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app"),
            executablePath: "/repo/macos/build/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            currentDirectory: "/tmp",
            isExecutable: { path in path == "/repo/us-proxy" }
        )
        XCTAssertEqual(resolved, "/repo/us-proxy")
    }

    func testFallbackUsedWhenNoMatch() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/opt/FreeVPN.app"),
            executablePath: nil,
            currentDirectory: "/tmp",
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, CLIPathLocator.fallbackPath)
    }
}
