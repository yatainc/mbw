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
let baseKeyLabel = "mbw-user-key-wrap-test-\(getuid())"
#else
let baseKeyLabel = "mbw-user-key-wrap"
#endif
let userKeySize = 64

func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
        if let address = buffer.baseAddress { _ = memset_s(address, buffer.count, 0, buffer.count) }
    }
}

func createSEKey() -> SecKey? {
    var error: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.biometryCurrentSet, .privateKeyUsage],
        &error
    ) else {
        _ = reportError("access-control", error)
        return nil
    }

    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: true,
            kSecAttrLabel as String: keyLabel,
            kSecAttrAccessControl as String: ac,
        ],
    ]

    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
        _ = reportError("create-key", error)
        return nil
    }
    return key
}

func keyQuery() -> [String: Any] {
    [
        kSecClass as String: kSecClassKey,
        kSecAttrLabel as String: keyLabel,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecUseDataProtectionKeychain as String: true,
    ]
}

func loadSEKey(authentication: LAContext? = nil) -> (OSStatus, SecKey?) {
    var query = keyQuery()
    query[kSecReturnRef as String] = true
    if let authentication {
        query[kSecUseAuthenticationContext as String] = authentication
    }

    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess else { return (status, nil) }
    guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else {
        return (errSecDecode, nil)
    }
    return (status, (result as! SecKey))
}

func opReset() -> Int32 {
    let status = SecItemDelete(keyQuery() as CFDictionary)
    return status == errSecSuccess || status == errSecItemNotFound ? 0 : reportError("reset: \(status)")
}

func opWrap() -> Int32 {
    var plaintext = FileHandle.standardInput.readData(ofLength: userKeySize + 1)
    defer { wipe(&plaintext) }
    guard plaintext.count == userKeySize else {
        return reportError("wrap: expected 64 bytes on stdin")
    }
    let (status, existing) = loadSEKey()
    if status != errSecSuccess && status != errSecItemNotFound {
        return reportError("wrap: Keychain lookup failed (\(status))")
    }
    guard let key = existing ?? createSEKey() else { return 1 }
    guard let publicKey = SecKeyCopyPublicKey(key) else { return reportError("wrap: public key unavailable") }
    var error: Unmanaged<CFError>?
    guard let sealed = SecKeyCreateEncryptedData(
        publicKey,
        eciesAlgorithm,
        plaintext as CFData,
        &error
    ) as Data? else {
        return reportError("wrap", error)
    }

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
    defer { authentication.invalidate() }
    let (status, key) = loadSEKey(authentication: authentication)
    guard let privateKey = key else {
        return reportError("unwrap: SE key unavailable (\(status))")
    }

    var error: Unmanaged<CFError>?
    guard var plaintext = SecKeyCreateDecryptedData(
        privateKey,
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
case "reset": exit(opReset())
case "wrap": exit(opWrap())
case "unwrap": exit(opUnwrap(ciphertextB64: args[1]))
default: exit(reportError("invalid helper command"))
}
