// Secure Enclave helper. See README.md for the private pipe protocol and signing requirements.

import Foundation
import Security
import LocalAuthentication
import Darwin

func reportError(_ msg: String) -> Int32 {
    FileHandle.standardError.write(Data((msg + "\n").utf8))
    return 1
}

func reportError(_ operation: String, _ error: Unmanaged<CFError>?) -> Int32 {
    if let error {
        return reportError("\(operation): \(CFErrorGetCode(error.takeRetainedValue()))")
    }
    return reportError("\(operation): failed")
}

let eciesAlgorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
#if MBW_SE_TEST
let baseKeyLabel = "mbw-ctk-test-\(getuid())"
#else
let baseKeyLabel = "mbw-ctk"
#endif
let userKeySize = 64

func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
        if let address = buffer.baseAddress { _ = memset_s(address, buffer.count, 0, buffer.count) }
    }
}

enum CTKError: Error {
    case commandFailed
    case invalidIdentity
    case lookup(OSStatus)
}

func scAuth(_ args: [String], list: Bool = false) throws -> Data {
    let child = Process()
    child.executableURL = URL(fileURLWithPath: "/usr/sbin/sc_auth")
    child.arguments = args
    child.environment = ["LC_ALL": "C"]
    child.standardInput = FileHandle.nullDevice
    child.standardError = FileHandle.nullDevice
    let output = Pipe()
    child.standardOutput = list ? output : FileHandle.nullDevice
    try child.run()
    let timeout = DispatchWorkItem {
        if child.isRunning { child.terminate() }
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + (list ? 3 : 40), execute: timeout)
    defer { timeout.cancel() }
    let data = list ? output.fileHandleForReading.readDataToEndOfFile() : Data()
    child.waitUntilExit()
    guard child.terminationStatus == 0 else { throw CTKError.commandFailed }
    return data
}

func identityHash() throws -> String? {
    let data = try scAuth(["list-ctk-identities", "-t", "sha1", "-e", "hex"], list: true)
    guard let text = String(data: data, encoding: .utf8) else { throw CTKError.invalidIdentity }
    let rows = text.split(whereSeparator: \.isNewline).map { $0.split(whereSeparator: \.isWhitespace) }
    let matches = rows.filter { $0.count > 3 && $0[3] == keyLabel }
    if matches.isEmpty { return nil }
    guard matches.count == 1, let row = matches.first, row[0] == "p-256-ne", row[2] == "bio",
          row[1].utf8.count == 40,
          row[1].utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
          rows.filter({ $0.count > 1 && $0[1].lowercased() == row[1].lowercased() }).count == 1 else {
        throw CTKError.invalidIdentity
    }
    return String(row[1])
}

func loadIdentity(_ authentication: LAContext) throws -> SecIdentity? {
    let query: [CFString: Any] = [
        kSecClass: kSecClassIdentity,
        kSecUseDataProtectionKeychain: true,
        kSecMatchLimit: kSecMatchLimitAll,
        kSecReturnRef: true,
        kSecReturnAttributes: true,
        kSecUseAuthenticationContext: authentication,
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let items = result as? [[String: Any]] else {
        throw CTKError.lookup(status)
    }
    let matches = items.filter {
        $0[kSecAttrLabel as String] as? String == keyLabel &&
        ($0[kSecAttrTokenID as String] as? String)?.hasPrefix("com.apple.ctkcard") == true
    }
    if matches.isEmpty { return nil }
    guard matches.count == 1, let ref = matches[0][kSecValueRef as String],
          CFGetTypeID(ref as CFTypeRef) == SecIdentityGetTypeID() else { throw CTKError.invalidIdentity }
    return (ref as! SecIdentity)
}

func privateKey(_ authentication: LAContext) throws -> SecKey {
    guard let identity = try loadIdentity(authentication) else { throw CTKError.invalidIdentity }
    var key: SecKey?
    let status = SecIdentityCopyPrivateKey(identity, &key)
    guard status == errSecSuccess, let key else { throw CTKError.lookup(status) }
    return key
}

func removeIdentity() throws {
    if let hash = try identityHash() {
        _ = try scAuth(["delete-ctk-identity", "-h", hash])
        guard try identityHash() == nil else { throw CTKError.invalidIdentity }
    }
    let context = LAContext()
    context.interactionNotAllowed = true
    guard try loadIdentity(context) == nil else { throw CTKError.invalidIdentity }
}

func opWrap() -> Int32 {
    var plaintext = FileHandle.standardInput.readData(ofLength: userKeySize + 1)
    defer { wipe(&plaintext) }
    guard plaintext.count == userKeySize else {
        return reportError("wrap: expected 64 bytes on stdin")
    }
    let context = LAContext()
    context.interactionNotAllowed = true
    var rollback = false
    defer {
        if rollback {
            do { try removeIdentity() }
            catch { _ = reportError("wrap: could not remove newly created key; run reset") }
        }
    }
    let publicKey: SecKey
    do {
        guard try identityHash() == nil, try loadIdentity(context) == nil else {
            return reportError("wrap: key already exists; reset first")
        }
        rollback = true
        _ = try scAuth(["create-ctk-identity", "-l", keyLabel, "-k", "p-256-ne", "-t", "bio", "-N", "mbw SSH signing"])
        guard try identityHash() != nil, let key = SecKeyCopyPublicKey(try privateKey(context)) else {
            return reportError("wrap: created CTK key unavailable")
        }
        publicKey = key
    } catch {
        return reportError("wrap: could not create or load CTK key")
    }
    var error: Unmanaged<CFError>?
    guard let sealed = SecKeyCreateEncryptedData(
        publicKey,
        eciesAlgorithm,
        plaintext as CFData,
        &error
    ) as Data? else {
        return reportError("wrap", error)
    }

    rollback = false
    print(sealed.base64EncodedString())
    return 0
}

func opUnwrap(ciphertextB64: String) -> Int32 {
    guard let ciphertext = Data(base64Encoded: ciphertextB64) else {
        return reportError("unwrap: invalid ciphertext")
    }

    let authentication = LAContext()
    authentication.localizedReason = "Unlock mbw SSH signing keys"
    authentication.localizedFallbackTitle = ""
    authentication.touchIDAuthenticationAllowableReuseDuration = 0
    defer { authentication.invalidate() }
    let key: SecKey
    do {
        key = try privateKey(authentication)
    } catch {
        return reportError("unwrap: CTK key unavailable")
    }

    var error: Unmanaged<CFError>?
    guard var plaintext = SecKeyCreateDecryptedData(
        key,
        eciesAlgorithm,
        ciphertext as CFData,
        &error
    ) as Data? else {
        return reportError("unwrap", error)
    }

    defer { wipe(&plaintext) }
    guard plaintext.count == userKeySize else {
        return reportError("unwrap: bad user key length")
    }
    FileHandle.standardOutput.write(plaintext)
    return 0
}

let args = Array(CommandLine.arguments.dropFirst())
let command = args.first ?? ""
let baseCount = command == "unwrap" ? 2 : 1
let keyLabel: String
switch args.count {
case baseCount: keyLabel = baseKeyLabel
case baseCount + 1:
    let scope = args[baseCount]
    guard scope.utf8.count == 64,
        scope.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
    else { exit(reportError("invalid key scope")) }
    keyLabel = "\(baseKeyLabel)-\(scope)"
default: exit(reportError("usage: mbw-se-helper wrap [scope] | unwrap <ciphertext> [scope] | reset [scope]"))
}
switch command {
case "reset":
    do { try removeIdentity() }
    catch { exit(reportError("reset: could not remove CTK key")) }
case "wrap": exit(opWrap())
case "unwrap": exit(opUnwrap(ciphertextB64: args[1]))
default: exit(reportError("invalid helper command"))
}
