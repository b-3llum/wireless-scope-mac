// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "WirelessScopeMac",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "WirelessScopeMac",
            path: "Sources/WirelessScopeMac"
        ),
        .testTarget(
            name: "CoreTests",
            dependencies: ["WirelessScopeMac"],
            path: "Tests/CoreTests"
        )
    ]
)
