// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "FreeVPNMenu",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "FreeVPNCore",
            targets: ["FreeVPNCore"]
        ),
        .executable(
            name: "FreeVPNMenu",
            targets: ["FreeVPNMenu"]
        ),
    ],
    targets: [
        .target(
            name: "FreeVPNCore",
            path: "Sources/FreeVPNCore"
        ),
        .executableTarget(
            name: "FreeVPNMenu",
            dependencies: ["FreeVPNCore"],
            path: "Sources/FreeVPNMenu"
        ),
        .testTarget(
            name: "FreeVPNMenuTests",
            dependencies: ["FreeVPNCore"],
            path: "Tests/FreeVPNMenuTests"
        ),
    ]
)
