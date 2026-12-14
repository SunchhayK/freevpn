import XCTest
@testable import FreeVPNCore

final class CLIPathLocatorTests: XCTestCase {
    private let bundle = URL(fileURLWithPath: "/Applications/FreeVPN.app")
    private let bundledCLI = "/Applications/FreeVPN.app/Contents/Resources/us-proxy"

    func testBundledCLIWinsOverEnvironmentAndAncestors() {
        for developerBuild in [true, false] {
            let resolved = CLIPathLocator.resolveCLIPath(
                environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
                bundleURL: bundle,
                executablePath: "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
                developerBuild: developerBuild,
                isExecutable: { path in path == self.bundledCLI || path == "/Applications/us-proxy" }
            )
            XCTAssertEqual(resolved, bundledCLI, "developerBuild=\(developerBuild)")
        }
    }

    func testReleaseBuildIgnoresEnvironmentAndAncestors() {
        // A planted /Applications/us-proxy or a hostile environment must not
        // redirect a release app; it sticks to the (missing) bundled path.
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            bundleURL: bundle,
            executablePath: "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            developerBuild: false,
            isExecutable: { path in path == "/Applications/us-proxy" || path == "/custom/bin/us-proxy" }
        )
        XCTAssertEqual(resolved, bundledCLI)
    }

    func testDeveloperBuildEnvironmentOverrideWins() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            bundleURL: bundle,
            executablePath: "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            developerBuild: true,
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, "/custom/bin/us-proxy")
    }

    func testDeveloperBuildAncestorSearchFindsRepoCLI() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app"),
            executablePath: "/repo/macos/build/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            developerBuild: true,
            isExecutable: { path in path == "/repo/us-proxy" }
        )
        XCTAssertEqual(resolved, "/repo/us-proxy")
    }

    func testFallbackIsTheBundledPathWhenNothingMatches() {
        let resolved = CLIPathLocator.resolveCLIPath(
            environment: [:],
            bundleURL: URL(fileURLWithPath: "/opt/FreeVPN.app"),
            executablePath: nil,
            developerBuild: true,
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
            developerBuild: true,
            isExecutable: { path in path.hasPrefix(FileManager.default.currentDirectoryPath) }
        )
        XCTAssertEqual(resolved, "/opt/FreeVPN.app/Contents/Resources/us-proxy")
    }
}
