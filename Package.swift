// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "nist-fips-186",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "NIST FIPS 186", targets: ["NIST FIPS 186"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/nist-fips", branch: "main"),
        .package(
            url: "https://github.com/rule-codes/nist-fips-180",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-2104",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/byte",
            branch: "main"
        ),
        .package(url: "https://github.com/rule-codes/cpu", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8824-1", branch: "main"),
        .package(url: "https://github.com/rule-codes/iso-8825-1", branch: "main"),
    ],
    targets: [
        .target(
            name: "NIST FIPS 186",
            dependencies: [
                .product(name: "NIST FIPS", package: "nist-fips"),
                .product(name: "NIST FIPS 180", package: "nist-fips-180"),
                .product(name: "IETF RFC 2104", package: "ietf-rfc-2104"),
                .product(name: "CPU", package: "cpu"),
            ]
        ),
        .testTarget(
            name: "NIST FIPS 186 Tests",
            dependencies: [
                .target(name: "NIST FIPS 186"),
                .product(name: "NIST FIPS 180", package: "nist-fips-180"),
                .product(name: "Byte", package: "byte"),
                .product(name: "CPU", package: "cpu"),
                .product(name: "ISO 8824-1", package: "iso-8824-1"),
                .product(name: "ISO 8825-1", package: "iso-8825-1"),
            ],
            exclude: ["Fixtures"]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
