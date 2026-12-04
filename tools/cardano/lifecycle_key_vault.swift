// This helper provisions or audits only the dedicated PassageProof Preprod roles.
// Its only output is public verification keys. It has no signing or export operation.
import CryptoKit
import Foundation
import Security

let service = "org.lunafy.passageproof.preprod-p3.v1"
let roles = ["governance-payment", "issuer-payment-0", "issuer-document-0", "issuer-payment-1", "issuer-document-1"]

enum VaultError: Error {
    case keychain(String, OSStatus)
    case invalidOperation
    case invalidPublicMetadata
}

func loginKeychain() throws -> SecKeychain {
    let path = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Keychains/login.keychain-db").path
    var keychain: SecKeychain?
    let result = path.withCString { SecKeychainOpen($0, &keychain) }
    guard result == errSecSuccess, let keychain else {
        throw VaultError.keychain("Open local login Keychain", result)
    }
    return keychain
}

func identity(_ role: String) -> [String: Any] {
    return [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: role,
        kSecAttrSynchronizable as String: false
    ]
}

func query(_ role: String, _ keychain: SecKeychain) -> [String: Any] {
    var q = identity(role)
    q[kSecMatchSearchList as String] = [keychain]
    return q
}

func audit(_ keychain: SecKeychain) throws -> [String: String] {
    var output: [String: String] = [:]
    for role in roles {
        var q = query(role, keychain)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let result = SecItemCopyMatching(q as CFDictionary, &found)
        guard result == errSecSuccess else { throw VaultError.keychain("Read public role metadata", result) }
        guard let attributes = found as? [String: Any],
              let publicBytes = attributes[kSecAttrGeneric as String] as? Data, publicBytes.count == 32 else {
            throw VaultError.invalidPublicMetadata
        }
        output[role] = publicBytes.map { String(format: "%02x", $0) }.joined()
    }
    guard Set(output.values).count == roles.count else { throw VaultError.invalidPublicMetadata }
    return output
}

func provision(_ keychain: SecKeychain) throws -> [String: String] {
    for role in roles {
        let result = SecItemCopyMatching(query(role, keychain) as CFDictionary, nil)
        guard result == errSecItemNotFound else { throw VaultError.keychain("Preprod role preflight", result) }
    }
    var created: [String] = []
    do {
        for role in roles {
            let key = Curve25519.Signing.PrivateKey()
            var item = identity(role)
            item[kSecUseKeychain as String] = keychain
            item[kSecAttrLabel as String] = "PassageProof Preprod p3 — " + role
            item[kSecAttrGeneric as String] = key.publicKey.rawRepresentation
            item[kSecValueData as String] = key.rawRepresentation
            let result = SecItemAdd(item as CFDictionary, nil)
            guard result == errSecSuccess else { throw VaultError.keychain("Store new Preprod role", result) }
            created.append(role)
        }
        return try audit(keychain)
    } catch {
        // Roll back only items created by this invocation. Existing items are never overwritten.
        for role in created { SecItemDelete(query(role, keychain) as CFDictionary) }
        throw error
    }
}

do {
    guard CommandLine.arguments.count == 2 else { throw VaultError.invalidOperation }
    let keychain = try loginKeychain()
    let output: [String: String]
    switch CommandLine.arguments[1] {
    case "provision": output = try provision(keychain)
    case "audit": output = try audit(keychain)
    default: throw VaultError.invalidOperation
    }
    let bytes = try JSONSerialization.data(withJSONObject: output, options: [.sortedKeys])
    FileHandle.standardOutput.write(bytes)
    FileHandle.standardOutput.write(Data([10]))
} catch VaultError.keychain(let operation, let result) {
    FileHandle.standardError.write(Data("\(operation) failed (OSStatus \(result)).\n".utf8))
    exit(1)
} catch {
    FileHandle.standardError.write(Data("Invalid Preprod vault operation or public metadata.\n".utf8))
    exit(1)
}
