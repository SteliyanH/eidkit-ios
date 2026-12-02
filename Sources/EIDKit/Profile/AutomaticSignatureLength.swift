//
//  AutomaticSignatureLength.swift
//  EIDKit
//
//  SPDX-License-Identifier: MIT
//

import Foundation

extension StepInterpreter {

    /// The signature length of a key slot that wrote `"auto"`, read from the
    /// public key of the certificate an earlier step put in the context.
    ///
    /// IT REFUSES RATHER THAN GUESSES. With no certificate yet, or a certificate
    /// whose key is not the kind the caller asked to sign with, there is no
    /// honest length to send, and a wrong one is exactly the failure `"auto"`
    /// exists to remove.
    static func automaticSignatureLength(keyName: String, context: OperationContext) throws -> Int {
        let path = "keys.\(keyName).\(context.keyType.rawValue).signatureLength"
        guard let certificate = context[ContextKey.certificate]?.bytesValue else {
            throw ProfileError.invalidValue(
                path: path,
                reason: "\"auto\" needs the certificate read into '\(ContextKey.certificate)' by an earlier step"
            )
        }
        guard let length = try CardCertificate.signatureLength(derEncoded: certificate, keyType: context.keyType) else {
            throw ProfileError.invalidValue(
                path: path,
                reason: "\"auto\": the certificate's key is not \(context.keyType.rawValue)"
            )
        }
        return length
    }
}
