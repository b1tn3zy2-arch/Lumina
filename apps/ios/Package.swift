// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Lumina",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(name: "Lumina", targets: ["Lumina"]),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "Lumina",
            dependencies: [],
            path: "Sources/Lumina"
        ),
    ]
)
