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

    init(_ any: Any) throws {
        switch any {
        case let dictionary as [String: Any]:
            self = .object(try dictionary.mapValues { try JSONValue($0) })
        case let array as [Any]:
            self = .array(try array.map { try JSONValue($0) })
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

    var intValue: Int? {
        if case .number(let value) = self, value.rounded() == value { return Int(value) }
        return nil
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
    func requireOnly(_ allowed: Set<String>) throws {
        guard let object = value.objectValue else {
            throw ProfileError.wrongType(path: path.isEmpty ? "<root>" : path, expected: "an object")
        }
        for key in object.keys.sorted() where !allowed.contains(key) {
            throw ProfileError.unknownField(path: child(key))
        }
    }

    func object() throws -> [String: JSONValue] {
        guard let object = value.objectValue else {
            throw ProfileError.wrongType(path: path.isEmpty ? "<root>" : path, expected: "an object")
        }
        return object
    }

    func cursor(_ key: String) throws -> JSONCursor {
        guard let child = try object()[key] else {
            throw ProfileError.missingRequiredField(path: self.child(key))
        }
        return JSONCursor(child, path: self.child(key))
    }

    func optionalCursor(_ key: String) throws -> JSONCursor? {
        guard let child = try object()[key] else { return nil }
        return JSONCursor(child, path: self.child(key))
    }

    func string() throws -> String {
        guard let string = value.stringValue else {
            throw ProfileError.wrongType(path: path, expected: "a string")
        }
        return string
    }

    func int() throws -> Int {
        guard let int = value.intValue else {
            throw ProfileError.wrongType(path: path, expected: "an integer")
        }
        return int
    }

    func array() throws -> [JSONCursor] {
        guard let array = value.arrayValue else {
            throw ProfileError.wrongType(path: path, expected: "an array")
        }
        return array.enumerated().map { JSONCursor($1, path: "\(path)[\($0)]") }
    }

    /// Maps an object's members, giving each child its own cursor.
    func mapObject<T>(_ transform: (String, JSONCursor) throws -> T) throws -> [String: T] {
        var result = [String: T]()
        for (key, child) in try object() {
            result[key] = try transform(key, JSONCursor(child, path: self.child(key)))
        }
        return result
    }

    /// Parses a hexadecimal byte string such as `"A1B2"`.
    func hexBytes() throws -> [UInt8] {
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
    func hexByte() throws -> UInt8 {
        let bytes = try hexBytes()
        guard bytes.count == 1 else {
            throw ProfileError.invalidValue(path: path, reason: "expected exactly one hexadecimal byte")
        }
        return bytes[0]
    }
}
