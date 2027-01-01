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
    // iOS 16 / macOS 13: the floor OSAllocatedUnfairLock needs, and nothing in
    // this library requires a newer API. (The source application targeted
    // 16.4; the library never needed the difference.)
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
        .package(url: "https://github.com/krzyzanowskim/OpenSSL-Package.git", from: "4.1.1000"),
        // swift-asn1 earns its place: PEM encoding of DER certificate bytes read
        // off the card, and the decoding of EF.CardAccess — which used to be
        // done by scraping the text OpenSSL's `ASN1_parse_dump` prints for
        // humans, and is now real DER parsing.
        .package(url: "https://github.com/apple/swift-asn1.git", from: "1.0.0"),
        // swift-certificates is a TEST-ONLY dependency. It is NOT linked into the
        // shipped library — see the target list below.
        //
        // It was evaluated as the certificate reader and REJECTED on a measured
        // fact: `Certificate(derEncoded:)` decodes the subject public key
        // eagerly and throws for any key that is not P-256/384/521, RSA or
        // Ed25519, so a Brainpool certificate does not parse AT ALL. BSI
        // TR-03110 makes Brainpool the default for eID, so its OpenSSL fallback
        // would have been the primary path for every real card — and the two
        // readers render distinguished names differently. A library that renders
        // a card holder's name one way or another depending on which curve their
        // key happens to use is the exact shape of divergence this project
        // exists to eliminate. One reader, one rendering.
        //
        // It stays in the TEST target because it is what FOUND three real bugs.
        // An independent implementation disagreeing with ours is the signal;
        // CertificateParityTests runs it as an oracle against every input it can
        // parse, and asserts the Brainpool refusal so that a future release
        // fixing it will be noticed.
        .package(url: "https://github.com/apple/swift-certificates.git", from: "1.0.0")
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
            // inside one function. CoreNFC needs nothing either, now that the
            // library owns no reader session: NFCCardTransport is handed an
            // NFCISO7816Tag the HOST already holds, so no non-Sendable tag
            // crosses an executor boundary inside this package. Nothing in the
            // library is shared mutable state.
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
                .product(name: "OpenSSL", package: "OpenSSL-Package"),
                // The certificate oracle. Test-only, deliberately: see the
                // dependency note above.
                .product(name: "X509", package: "swift-certificates")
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
