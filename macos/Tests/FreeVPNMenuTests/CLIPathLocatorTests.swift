import XCTest
@testable import FreeVPNCore

final class CLIPathLocatorTests: XCTestCase {
    private let bundle = URL(fileURLWithPath: "/Applications/FreeVPN.app")
    private let bundledCLI = "/Applications/FreeVPN.app/Contents/Resources/us-proxy"

    private func resolve(
        environment: [String: String] = [:],
        configuredPath: String? = nil,
        bundleURL: URL? = nil,
        executablePath: String? = "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
        developerBuild: Bool,
        isExecutable: @escaping (String) -> Bool
    ) -> String? {
        CLIPathLocator.resolveCLIPath(
            environment: environment,
            configuredPath: configuredPath,
            bundleURL: bundleURL ?? bundle,
            executablePath: executablePath,
            developerBuild: developerBuild,
            homeDirectory: "/Users/nobody",
            isExecutable: isExecutable
        )
    }

    func testBundledCLIWinsOverEnvironmentAndAncestors() {
        for developerBuild in [true, false] {
            let resolved = resolve(
                environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
                developerBuild: developerBuild,
                isExecutable: { path in path == self.bundledCLI || path == "/Applications/us-proxy" }
            )
            XCTAssertEqual(resolved, bundledCLI, "developerBuild=\(developerBuild)")
        }
    }

    func testConfiguredPathIsUsedOnlyWhenItRuns() {
        for developerBuild in [true, false] {
            XCTAssertEqual(
                resolve(
                    configuredPath: "/opt/checkout/us-proxy",
                    developerBuild: developerBuild,
                    isExecutable: { $0 == "/opt/checkout/us-proxy" || $0 == self.bundledCLI }
                ),
                "/opt/checkout/us-proxy",
                "developerBuild=\(developerBuild)"
            )
            // A saved path that no longer runs falls through to the bundle.
            XCTAssertEqual(
                resolve(
                    configuredPath: "/gone/us-proxy",
                    developerBuild: developerBuild,
                    isExecutable: { $0 == self.bundledCLI }
                ),
                bundledCLI
            )
        }
    }

    func testReleaseBuildIgnoresEnvironmentAncestorsAndConventionalPlaces() {
        // A planted /Applications/us-proxy, a hostile environment or a file in
        // a well-known checkout location must not redirect a release app.
        let resolved = resolve(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            developerBuild: false,
            isExecutable: { path in
                path == "/Applications/us-proxy" || path == "/custom/bin/us-proxy"
                    || path == "/Users/nobody/Projects/us-vpn-free/us-proxy" || path == "/usr/local/bin/us-proxy"
            }
        )
        XCTAssertNil(resolved)
    }

    func testDeveloperBuildEnvironmentOverrideWins() {
        let resolved = resolve(
            environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"],
            developerBuild: true,
            isExecutable: { _ in false }
        )
        XCTAssertEqual(resolved, "/custom/bin/us-proxy")
    }

    func testDeveloperBuildAncestorSearchFindsRepoCLI() {
        let resolved = resolve(
            bundleURL: URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app"),
            executablePath: "/repo/macos/build/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            developerBuild: true,
            isExecutable: { path in path == "/repo/us-proxy" }
        )
        XCTAssertEqual(resolved, "/repo/us-proxy")
    }

    func testDeveloperBuildTriesConventionalCheckoutLocations() {
        XCTAssertEqual(
            resolve(developerBuild: true, isExecutable: { $0 == "/Users/nobody/Projects/us-vpn-free/us-proxy" }),
            "/Users/nobody/Projects/us-vpn-free/us-proxy"
        )
    }

    func testNothingFoundIsNil() {
        for developerBuild in [true, false] {
            XCTAssertNil(resolve(executablePath: nil, developerBuild: developerBuild, isExecutable: { _ in false }))
        }
    }

    func testCurrentDirectoryIsNotSearched() {
        // A planted `us-proxy` in the shell's working directory must never win.
        let resolved = resolve(
            bundleURL: URL(fileURLWithPath: "/opt/FreeVPN.app"),
            executablePath: "/opt/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
            developerBuild: true,
            isExecutable: { path in path.hasPrefix(FileManager.default.currentDirectoryPath) }
        )
        XCTAssertNil(resolved)
    }
}
