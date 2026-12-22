// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "ComposeHardeningClaimKit",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9)
    ],
    products: [
        .library(name: "ComposeHardeningClaimKit", targets: ["ComposeHardeningClaimKit"]),
        .executable(name: "ComposeHardeningClaimDemo", targets: ["ComposeHardeningClaimDemo"])
    ],
    targets: [
        .target(name: "ComposeHardeningClaimKit"),
        .executableTarget(name: "ComposeHardeningClaimDemo", dependencies: ["ComposeHardeningClaimKit"]),
        .testTarget(name: "ComposeHardeningClaimKitTests", dependencies: ["ComposeHardeningClaimKit"],
                    resources: [.copy("Blind"), .copy("Oracle")])
    ],
    swiftLanguageModes: [.v6]
)
