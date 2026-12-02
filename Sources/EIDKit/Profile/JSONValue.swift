//
//  JSONValue.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

/// A minimal JSON tree.
///
/// The profile is decoded into this first, rather than straight into model
/// types, for one reason: Swift's `Codable` cannot see a key it does not know
/// about, so decoding directly makes "unknown field is a hard failure"
/// impossible to implement. Walking an explicit tree makes it trivial.
enum JSONValue: Equatable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case number(Double)
    case bool(Bool)
    case null

    init(_ any: Any) throws(ProfileError) {
        switch any {
        // Explicit loops, not `mapValues` and `map`. The standard library's
        // higher-order functions are `rethrows`, and calling a `rethrows`
        // function with a typed-throwing closure erases the error back to
        // `any Error` — one `try array.map { }` is enough to defeat
        // `throws(ProfileError)` on the whole enclosing function. The loops say
        // exactly the same thing and keep the error type.
        case let dictionary as [String: Any]:
            var object = [String: JSONValue](minimumCapacity: dictionary.count)
            for (key, value) in dictionary {
                object[key] = try JSONValue(value)
            }
            self = .object(object)
        case let array as [Any]:
            var values = [JSONValue]()
            values.reserveCapacity(array.count)
            for value in array {
                values.append(try JSONValue(value))
            }
            self = .array(values)
        case let string as String:
            self = .string(string)
        case let number as NSNumber:
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                self = .bool(number.boolValue)
            } else {
                self = .number(number.doubleValue)
            }
        case is NSNull:
            self = .null
        default:
            throw ProfileError.notValidJSON("unsupported value of type \(type(of: any))")
        }
    }

    var objectValue: [String: JSONValue]? {
        if case .object(let value) = self { return value }
        return nil
    }

    var arrayValue: [JSONValue]? {
        if case .array(let value) = self { return value }
        return nil
    }

    var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }

    /// The value as an integer, or nil when it is not a whole number that an
    /// `Int` can hold.
    ///
    /// THE RANGE TEST IS NOT DEFENSIVE PADDING; ITS ABSENCE TERMINATED THE
    /// PROCESS. `1e300` is valid JSON, is an integral `Double`, and passed the
    /// integrality test — and `Int(_: Double)` TRAPS outside `Int`'s range.
    /// A card profile is host-supplied data this loader is contracted to
    /// validate rather than trust, so a number in it must produce a
    /// `ProfileError` naming the field, never a crash. `nil` here is exactly
    /// that: every caller turns it into `wrongType(path:expected:)`.
    ///
    /// The non-finite test is the same rule one step further. `Double.infinity`
    /// also satisfies `rounded() == value`. `JSONSerialization` does not
    /// currently produce one — RFC 8259 has no literal for it — but "the parser
    /// happens not to" is not a property this accessor may rest on.
    ///
    /// The Kotlin twin has always done both. This is the mirror.
    var intValue: Int? {
        guard case .number(let value) = self else { return nil }
        // `Int(exactly:)` answers all three questions at once and answers them
        // without a boundary of its own: whole, finite, and inside `Int`. A
        // hand-written range test would have to compare against
        // `Double(Int.max)`, which rounds UP to 2^63 and so admits the one
        // value that still traps.
        return Int(exactly: value)
    }

    var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }
}

/// A cursor into a decoded profile that reports failures with a JSON path.
///
/// Every accessor either produces a value or throws a `ProfileError` naming the
/// exact field, so a bad profile tells its author which line to fix.
struct JSONCursor {
    let value: JSONValue
    let path: String

    init(_ value: JSONValue, path: String = "") {
        self.value = value
        self.path = path
    }

    private func child(_ key: String) -> String {
        path.isEmpty ? key : "\(path).\(key)"
    }

    /// Rejects any key the schema does not define at this level.
    func requireOnly(_ allowed: Set<String>) throws(ProfileError) {
        guard let object = value.objectValue else {
            throw ProfileError.wrongType(path: path.isEmpty ? "<root>" : path, expected: "an object")
        }
        for key in object.keys.sorted() where !allowed.contains(key) {
            throw ProfileError.unknownField(path: child(key))
        }
    }

    func object() throws(ProfileError) -> [String: JSONValue] {
        guard let object = value.objectValue else {
            throw ProfileError.wrongType(path: path.isEmpty ? "<root>" : path, expected: "an object")
        }
        return object
    }

    func cursor(_ key: String) throws(ProfileError) -> JSONCursor {
        guard let child = try object()[key] else {
            throw ProfileError.missingRequiredField(path: self.child(key))
        }
        return JSONCursor(child, path: self.child(key))
    }

    func optionalCursor(_ key: String) throws(ProfileError) -> JSONCursor? {
        guard let child = try object()[key] else { return nil }
        return JSONCursor(child, path: self.child(key))
    }

    func string() throws(ProfileError) -> String {
        guard let string = value.stringValue else {
            throw ProfileError.wrongType(path: path, expected: "a string")
        }
        return string
    }

    /// True when the value is a string, for the few fields that accept a word
    /// OR a number.
    var isString: Bool { value.stringValue != nil }

    func int() throws(ProfileError) -> Int {
        guard let int = value.intValue else {
            throw ProfileError.wrongType(path: path, expected: "an integer")
        }
        return int
    }

    func array() throws(ProfileError) -> [JSONCursor] {
        guard let array = value.arrayValue else {
            throw ProfileError.wrongType(path: path, expected: "an array")
        }
        return array.enumerated().map { JSONCursor($1, path: "\(path)[\($0)]") }
    }

    /// Maps an object's members, giving each child its own cursor.
    /// Maps every member of an object.
    ///
    /// Callers annotate the closure's parameter types and thrown type in full.
    /// That is not decoration: Swift will not INFER `throws(ProfileError)` for a
    /// multi-statement closure literal passed to a generic parameter, and
    /// without the annotation the closure is typed as throwing `any Error`,
    /// which silently defeats the typed throws on every enclosing function.
    func mapObject<T>(_ transform: (String, JSONCursor) throws(ProfileError) -> T) throws(ProfileError) -> [String: T] {
        var result = [String: T]()
        for (key, child) in try object() {
            result[key] = try transform(key, JSONCursor(child, path: self.child(key)))
        }
        return result
    }

    /// spec-cite the hexadecimal byte string shown is an invented example of the syntax, from no card.
    /// Parses a hexadecimal byte string such as `"A1B2"`.
    /// The value at `key` as a string, or nil when the key is absent.
    ///
    /// These three `optional…` accessors exist because
    /// `try optionalCursor(k).map { try $0.string() }` does not survive typed
    /// throws: `Optional.map` is `rethrows` and erases the error type. Folding
    /// the unwrap in here is shorter at every call site as well.
    func optionalString(_ key: String) throws(ProfileError) -> String? {
        guard let cursor = try optionalCursor(key) else { return nil }
        return try cursor.string()
    }

    /// The value at `key` as a single hexadecimal byte, or nil when absent.
    func optionalHexByte(_ key: String) throws(ProfileError) -> UInt8? {
        guard let cursor = try optionalCursor(key) else { return nil }
        return try cursor.hexByte()
    }

    /// The value as an array of strings.
    func stringArray() throws(ProfileError) -> [String] {
        var strings = [String]()
        for entry in try array() {
            strings.append(try entry.string())
        }
        return strings
    }

    /// The value at `key` as an array of strings, or nil when absent.
    func optionalStringArray(_ key: String) throws(ProfileError) -> [String]? {
        guard let cursor = try optionalCursor(key) else { return nil }
        return try cursor.stringArray()
    }

    /// The value at `key` as an integer, or nil when absent.
    func optionalInt(_ key: String) throws(ProfileError) -> Int? {
        guard let cursor = try optionalCursor(key) else { return nil }
        return try cursor.int()
    }

    /// The value as a boolean.
    func bool() throws(ProfileError) -> Bool {
        guard let bool = value.boolValue else {
            throw ProfileError.wrongType(path: path, expected: "a boolean")
        }
        return bool
    }

    /// The value at `key` as a boolean, or nil when the key is ABSENT.
    ///
    /// Absent and mistyped are different answers. This used to return nil for
    /// both, and the loader turned nil into `false` — so a profile written with
    /// `"wholeFile": "true"` was accepted, silently, as `wholeFile: false`,
    /// and the file was then read in chunks by a profile whose author believed
    /// they had asked for a single extended-length read. The loader is strict on
    /// load by contract, and its `throws(ProfileError)` signature advertises
    /// exactly that; leniency here contradicted both.
    func optionalBool(_ key: String) throws(ProfileError) -> Bool? {
        guard let cursor = try optionalCursor(key) else { return nil }
        return try cursor.bool()
    }

    func hexBytes() throws(ProfileError) -> [UInt8] {
        let text = try string()
        guard !text.isEmpty, text.count % 2 == 0 else {
            throw ProfileError.invalidValue(path: path, reason: "expected an even-length hexadecimal string")
        }
        var bytes: [UInt8] = []
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            guard let byte = UInt8(text[index..<next], radix: 16) else {
                throw ProfileError.invalidValue(path: path, reason: "'\(text)' is not hexadecimal")
            }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    /// Parses a single hexadecimal byte such as `"B6"`.
    func hexByte() throws(ProfileError) -> UInt8 {
        let bytes = try hexBytes()
        guard bytes.count == 1 else {
            throw ProfileError.invalidValue(path: path, reason: "expected exactly one hexadecimal byte")
        }
        return bytes[0]
    }
}
