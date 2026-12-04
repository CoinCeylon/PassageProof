// Dedicated local document encryption; never exports the master key.
// Binary stdin: uint32 AAD length, AAD, 12-byte nonce, optional 16-byte tag, payload.
import CryptoKit
import Foundation
import Security

let service = "org.lunafy.passageproof.local-storage.v1"
let maxInput = 11 * 1024 * 1024
enum Failure: Error { case invalid, keychain(OSStatus) }

func identity(_ account: String) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: service,
     kSecAttrAccount as String: account,
     kSecAttrSynchronizable as String: false]
}
func create(_ account: String) throws {
    var item = identity(account)
    var bytes = Data(count: 32)
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    let result = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    guard result == errSecSuccess else { throw Failure.keychain(result) }
    item[kSecValueData as String] = bytes
    item[kSecAttrLabel as String] = "PassageProof local document master key"
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else { throw Failure.keychain(status) }
}
func load(_ account: String) throws -> SymmetricKey {
    var q = identity(account)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var found: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &found)
    guard status == errSecSuccess else { throw Failure.keychain(status) }
    guard var bytes = found as? Data, bytes.count == 32 else { throw Failure.invalid }
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    return SymmetricKey(data: bytes)
}
func transform(_ operation: String, _ key: SymmetricKey, _ source: Data) throws -> Data {
    let input = Data(source)
    guard input.count >= 16 && input.count <= maxInput else { throw Failure.invalid }
    let n = input.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
    guard n > 0 && n <= 4096 && input.count >= 16 + n else { throw Failure.invalid }
    let aad = input.subdata(in: 4..<4+n)
    let nonce = try AES.GCM.Nonce(data: input.subdata(in: 4+n..<16+n))
    let start = 16+n
    if operation == "seal" {
        let box = try AES.GCM.seal(input.subdata(in: start..<input.count), using: key, nonce: nonce, authenticating: aad)
        return box.tag + box.ciphertext
    }
    guard operation == "open", input.count >= start+16 else { throw Failure.invalid }
    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: input.subdata(in: start+16..<input.count), tag: input.subdata(in: start..<start+16))
    return try AES.GCM.open(box, using: key, authenticating: aad)
}
do {
    let a = CommandLine.arguments
    guard a.count == 2 else { throw Failure.invalid }
    #if STORAGE_INTEGRATION_TEST
    let account = "integration-test-v1"
    #else
    let account = "master-v1"
    #endif
    switch a[1] {
    case "provision":
        try create(account)
        print("Provisioned dedicated document encryption key.")
    #if STORAGE_INTEGRATION_TEST
    case "cleanup-test":
        let status = SecItemDelete(identity(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.keychain(status) }
        print("Removed integration-test Keychain item.")
    #endif
    case "seal", "open":
        let input = FileHandle.standardInput.readData(ofLength: maxInput + 1)
        let result = try transform(a[1], load(account), input)
        FileHandle.standardOutput.write(result)
    case "self-test":
        let testAccount = "test-" + UUID().uuidString
        try create(testAccount)
        defer { SecItemDelete(identity(testAccount) as CFDictionary) }
        let aad = Data("synthetic".utf8)
        let header = Data([0,0,0,UInt8(aad.count)]) + aad + Data(repeating: 1, count: 12)
        let plaintext = Data("synthetic document".utf8)
        let sealed = try transform("seal", load(testAccount), header + plaintext)
        guard try transform("open", load(testAccount), header + sealed) == plaintext else { throw Failure.invalid }
        var altered = sealed
        altered[altered.startIndex] ^= 1
        do { _ = try transform("open", load(testAccount), header + altered); throw Failure.invalid }
        catch CryptoKitError.authenticationFailure {}
        print("Dedicated temporary Keychain round trip and tamper rejection passed.")
    default: throw Failure.invalid
    }
} catch {
    // No key bytes, AAD, document bytes or underlying error details in logs.
    FileHandle.standardError.write(Data("Document encryption helper failed.\n".utf8))
    exit(1)
}
