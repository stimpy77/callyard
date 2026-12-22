// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CallyardNotifier",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "CallyardNotifier", targets: ["CallyardNotifier"]),
    ],
    targets: [
        .executableTarget(
            name: "CallyardNotifier",
            path: "Sources/CallyardNotifier"
        ),
    ]
)
