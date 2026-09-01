//
//  Logging.swift
//  EIDKit
//
//  Derived from github.com/AndyQ/NFCPassportReader (MIT), file
//  Sources/NFCPassportReader/Utils/Logging.swift. See NOTICE.
//
//  SPDX-License-Identifier: MIT
//

import Foundation
import OSLog

extension Logger {
    /// The source implementation force-unwrapped `Bundle.main.bundleIdentifier`,
    /// which is nil in an XCTest bundle and in any command-line host — a crash
    /// on the first log line. A library must not depend on its host's bundle
    /// identity, so EIDKit names its own subsystem.
    private static let subsystem = "com.eidkit"

    static let cardSession = Logger(subsystem: subsystem, category: "cardSession")
    static let transport = Logger(subsystem: subsystem, category: "transport")
    static let secureMessaging = Logger(subsystem: subsystem, category: "secureMessaging")
    static let pace = Logger(subsystem: subsystem, category: "pace")
    static let openSSL = Logger(subsystem: subsystem, category: "openSSL")
    static let profile = Logger(subsystem: subsystem, category: "profile")
}
