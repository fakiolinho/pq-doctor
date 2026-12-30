// swift-tools-version: 5.10
import PackageDescription
let package = Package(
    name: "MobileTests",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "MobileTests", targets: ["MobileTests"])],
    targets: [.testTarget(name: "MobileTests", path: "Tests/MobileTests")]
)
