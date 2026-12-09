import CryptoKit
import Foundation
import LocalAuthentication
import Security

extension SecureEnclave {
    /// CryptoKit-shaped backport for Secure Enclave P-384 signing until CryptoKit exposes `SecureEnclave.P384`.
    /// Uses non-persistent Secure Enclave keys and Security's opaque token object ID (`toid`) so no Keychain item is left behind.
    enum Backport {
        enum P384 {
            static let isAvailable: Bool = {
                guard SecureEnclave.isAvailable,
                      let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                   .privateKeyUsage, nil),
                      let created = try? Signing.PrivateKey(accessControl: access),
                      created.supportsSignature else { return false }
                let context = LAContext()
                context.interactionNotAllowed = true
                defer { context.invalidate() }
                guard let reopened = try? Signing.PrivateKey(dataRepresentation: created.dataRepresentation,
                                                             authenticationContext: context) else { return false }
                return reopened.publicKey.x963Representation == created.publicKey.x963Representation
            }()

            enum Signing {
                struct PrivateKey {
                    private static let signatureAlgorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384
                    // Security uses this attribute for an opaque Secure Enclave token object ID.
                    private static let tokenObjectID = "toid"

                    let publicKey: CryptoKit.P384.Signing.PublicKey
                    let dataRepresentation: Data
                    let secKey: SecKey

                    fileprivate var supportsSignature: Bool {
                        SecKeyIsAlgorithmSupported(secKey, .sign, Self.signatureAlgorithm)
                    }

                    init(accessControl: SecAccessControl, authenticationContext: LAContext? = nil) throws {
                        guard SecureEnclave.isAvailable else { throw VaultError.deviceRequired }
                        let attributes: [String: Any] = [
                            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                            kSecAttrKeySizeInBits as String: 384,
                            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                            kSecPrivateKeyAttrs as String: [
                                kSecAttrIsPermanent as String: false,
                                kSecAttrAccessControl as String: accessControl
                            ]
                        ]
                        var error: Unmanaged<CFError>?
                        guard let created = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
                            if let error { throw error.takeRetainedValue() as Error }
                            throw VaultError.authentication
                        }
                        let createdAttributes = SecKeyCopyAttributes(created) as? [String: Any]
                        guard let tokenID = createdAttributes?[Self.tokenObjectID] as? Data, !tokenID.isEmpty else {
                            throw VaultError.authentication
                        }
                        let createdPublicKey = try Self.extractPublicKey(from: created)
                        if let authenticationContext {
                            let reopened = try Self(dataRepresentation: tokenID, authenticationContext: authenticationContext)
                            guard reopened.publicKey.x963Representation == createdPublicKey.x963Representation else {
                                throw VaultError.authentication
                            }
                            self = reopened
                        } else {
                            secKey = created
                            publicKey = createdPublicKey
                            dataRepresentation = tokenID
                        }
                    }

                    init(dataRepresentation: Data, authenticationContext: LAContext? = nil) throws {
                        guard SecureEnclave.isAvailable, !dataRepresentation.isEmpty else {
                            throw VaultError.deviceRequired
                        }
                        var attributes: [String: Any] = [
                            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                            kSecAttrKeySizeInBits as String: 384,
                            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                            Self.tokenObjectID: dataRepresentation
                        ]
                        if let authenticationContext {
                            attributes[kSecUseAuthenticationContext as String] = authenticationContext
                        }
                        // Supply the reference as a token attribute. An empty external representation carries no private key bytes.
                        guard let restored = SecKeyCreateWithData(Data() as CFData, attributes as CFDictionary, nil) else {
                            throw VaultError.deviceRequired
                        }
                        secKey = restored
                        publicKey = try Self.extractPublicKey(from: restored)
                        self.dataRepresentation = dataRepresentation
                    }

                    func signature<D: DataProtocol>(for data: D) throws -> CryptoKit.P384.Signing.ECDSASignature {
                        try Self.signature(for: Data(data), using: secKey)
                    }

                    static func signature(for data: Data, using key: SecKey) throws -> CryptoKit.P384.Signing.ECDSASignature {
                        var error: Unmanaged<CFError>?
                        guard let der = SecKeyCreateSignature(key, signatureAlgorithm, data as CFData, &error) as Data? else {
                            if let error { throw error.takeRetainedValue() as Error }
                            throw VaultError.authentication
                        }
                        return try CryptoKit.P384.Signing.ECDSASignature(derRepresentation: der)
                    }

                    private static func extractPublicKey(from key: SecKey) throws -> CryptoKit.P384.Signing.PublicKey {
                        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
                              attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
                              let publicKey = SecKeyCopyPublicKey(key),
                              let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
                            throw VaultError.authentication
                        }
                        return try CryptoKit.P384.Signing.PublicKey(x963Representation: point)
                    }
                }
            }
        }
    }
}
