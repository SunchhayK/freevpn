import XCTest
@testable import FreeVPNCore

final class CLIPathLocatorTests: XCTestCase {
    private func resolve(
        environment: [String: String] = [:],
        configuredPath: String? = nil,
        bundleURL: URL = URL(fileURLWithPath: "/Applications/FreeVPN.app"),
        executablePath: String? = "/Applications/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
        isExecutable: @escaping (String) -> Bool
    ) -> String? {
        CLIPathLocator.resolveCLIPath(
            environment: environment,
            configuredPath: configuredPath,
            bundleURL: bundleURL,
            executablePath: executablePath,
            currentDirectory: "/tmp",
            homeDirectory: "/Users/nobody",
            isExecutable: isExecutable
        )
    }

    func testEnvironmentOverrideWins() {
        XCTAssertEqual(
            resolve(environment: ["US_PROXY_CLI": "/custom/bin/us-proxy"], isExecutable: { _ in false }),
            "/custom/bin/us-proxy"
        )
    }

    func testConfiguredPathIsUsedOnlyWhenItRuns() {
        XCTAssertEqual(
            resolve(configuredPath: "/opt/checkout/us-proxy", isExecutable: { $0 == "/opt/checkout/us-proxy" }),
            "/opt/checkout/us-proxy"
        )
        XCTAssertNil(resolve(configuredPath: "/gone/us-proxy", isExecutable: { _ in false }))
    }

    func testBundledCopyWinsOverTheFoldersAbove() {
        let bundle = URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app")
        XCTAssertEqual(
            resolve(bundleURL: bundle, isExecutable: { $0 == "/repo/macos/build/FreeVPN.app/Contents/Resources/us-proxy" || $0 == "/repo/us-proxy" }),
            "/repo/macos/build/FreeVPN.app/Contents/Resources/us-proxy"
        )
    }

    func testAncestorSearchFindsRepoCLI() {
        XCTAssertEqual(
            resolve(
                bundleURL: URL(fileURLWithPath: "/repo/macos/build/FreeVPN.app"),
                executablePath: "/repo/macos/build/FreeVPN.app/Contents/MacOS/FreeVPNMenu",
                isExecutable: { $0 == "/repo/us-proxy" }
            ),
            "/repo/us-proxy"
        )
    }

    func testConventionalCheckoutLocationsAreTried() {
        XCTAssertEqual(
            resolve(isExecutable: { $0 == "/Users/nobody/Projects/us-vpn-free/us-proxy" }),
            "/Users/nobody/Projects/us-vpn-free/us-proxy"
        )
    }

    func testNothingFoundIsNilNotSomeoneElsesHomeFolder() {
        XCTAssertNil(resolve(executablePath: nil, isExecutable: { _ in false }))
    }
}
