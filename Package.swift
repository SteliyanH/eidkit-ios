// swift-tools-version: 6.0
//
//  Package.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import PackageDescription

let package = Package(
    name: "EIDKit",
    // iOS 16.4 is the floor inherited from the source application. Not raised:
    // nothing in this library requires a newer API.
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .library(name: "EIDKit", targets: ["EIDKit"])
    ],
    dependencies: [
        // A LIBRARY DECLARES RANGES. It does not pin. The consuming application
        // pins through its own Package.resolved; an exact pin here would only
        // create downstream conflicts.
        //
        // OpenSSL: the BINARY distribution, not the multi-gigabyte source repo.
        // Required for Brainpool curves — CryptoKit has NIST curves only, and
        // BSI TR-03110 makes Brainpool the default for PACE domain parameters.
        .package(url: "https://github.com/krzyzanowskim/OpenSSL-Package.git", from: "3.1.0"),
        // swift-asn1 earns its place: PEM encoding of DER certificate bytes read
        // off the card, and the decoding of EF.CardAccess — which used to be
        // done by scraping the text OpenSSL's `ASN1_parse_dump` prints for
        // humans, and is now real DER parsing.
        //
        // swift-certificates was evaluated and NOT taken: nothing in this library
        // needs certificate validation, only certificate transport and display.
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.0.0")
    ],
    targets: [
        .target(
            name: "EIDKit",
            dependencies: [
                .product(name: "OpenSSL", package: "OpenSSL-Package"),
                .product(name: "SwiftASN1", package: "swift-asn1")
            ],
            resources: [
                .process("Resources")
            ],
            // Swift 6 language mode. The OpenSSL layer needed nothing: it is
            // OpaquePointer-based but every pointer is created, used and freed
            // inside one function. CoreNFC needed one audited transfer, in
            // NFCCardConnection, where a non-Sendable tag is handed from the
            // delegate's queue to the awaiting task; the comment there is the
            // argument. Nothing else in the library is shared mutable state.
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        ),
        .testTarget(
            name: "EIDKitTests",
            // OpenSSL is a TEST dependency as well as a library one, and only
            // for one file: OpenSSLTestKeys.swift, which builds EVP_PKEY values
            // from FIXED scalars so that key-handling functions can be pinned to
            // exact output bytes. Without it every OpenSSL vector would have to
            // come from a randomly generated key and could only be checked for
            // shape. This does not widen the library's dependency surface.
            dependencies: [
                "EIDKit",
                .product(name: "OpenSSL", package: "OpenSSL-Package")
            ],
            resources: [
                .copy("Fixtures")
            ],
            // The test target reached .v6 with NO changes to any test. That is
            // the useful signal: the library's concurrency was made sound
            // without moving the goalposts the tests measure it against.
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
