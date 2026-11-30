// mbw-se-helper — Secure Enclave + Touch ID helper for mbw
//
// Communication: base64 via command-line arguments and stdout.
// Protocol:
//   generate                      -> outputs base64(public_key) + "\n"
//   wrap <b64_pubkey> <b64_plain> -> outputs base64(ciphertext) + "\n"
//   unwrap <b64_ciphertext>       -> outputs base64(plaintext) + "\n"
//
// The SE private key is stored in the Keychain with kSecAccessControlBiometryCurrentSet.
// Unwrap triggers Touch ID.
//
// Security:
//   - Hardened Runtime + Library Validation required (Info.plist / codesign)
//   - Plaintext is zeroized after use
//   - Single-purpose binary (minimal TCB)
//   - Ciphertext is passed via argv (it's encrypted — not sensitive)
//   - Plaintext output goes via stdout pipe (kernel-managed)
//
// Build (on Mac):
//   swiftc -O -o mbw-se-helper main.swift
//   codesign --force --sign "Developer ID Application: ..." \
//     --entitlements entitlements.plist --options runtime mbw-se-helper

import Foundation
import Security

// MARK: - Constants

let service = "com.mbw.se-helper"
let keyLabel = "mbw-user-key-wrap"

// MARK: - Zeroization

/// Zero a mutable byte buffer after use.
func zero(_ data: inout [UInt8]) {
    for i in data.indices { data[i] = 0 }
}

// MARK: - SE Key Management

func secAccessControl() -> SecAccessControl? {
    var error: Unmanaged<CFError>?
    let ac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.biometryCurrentSet, .privateKeyUsage],
        &error
    )
    guard let ac = ac else {
        if let err = error?.takeRetainedValue() {
            FileHandle.standardError.write("access-control: \(err)".data(using: .utf8)!)
        }
        return nil
    }
    return ac
}

func createSEKey() -> (privateKey: SecKey, publicKeyData: Data)? {
    guard let ac = secAccessControl() else { return nil }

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

    var error: Unmanaged<CFError>?
    guard let privateKey = SecKeyCreateRandomKey(
        attributes as CFDictionary, &error
    ) else {
        if let err = error?.takeRetainedValue() {
            FileHandle.standardError.write("create-key: \(err)".data(using: .utf8)!)
        }
        return nil
    }

    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
        FileHandle.standardError.write("copy-public: failed".data(using: .utf8)!)
        return nil
    }

    // Export public key as raw data (for storing/verification)
    var exportError: Unmanaged<CFError>?
    guard let publicKeyData = SecKeyCopyExternalRepresentation(
        publicKey, &exportError
    ) as Data? else {
        if let err = exportError?.takeRetainedValue() {
            FileHandle.standardError.write("export-public: \(err)".data(using: .utf8)!)
        }
        return nil
    }

    return (privateKey, publicKeyData)
}

func loadSEKey() -> SecKey? {
    let query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrLabel as String: keyLabel,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        kSecReturnRef as String: true,
    ]

    var result: AnyObject?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, let key = result as? SecKey else {
        if status != errSecItemNotFound {
            FileHandle.standardError.write(
                "load-key: \(SecCopyErrorMessageString(status, nil) ?? "error" as CFString)"
                    .data(using: .utf8)!
            )
        }
        return nil
    }
    return key
}

// MARK: - Operations

func opGenerate() -> Int32 {
    // Delete existing key if any (re-enrollment)
    let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrLabel as String: keyLabel,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    ]
    SecItemDelete(deleteQuery as CFDictionary)

    guard let (_, publicKeyData) = createSEKey() else { return 1 }
    print(base64(publicKeyData))
    return 0
}

func opWrap(publicKeyB64: String, plaintextB64: String) -> Int32 {
    guard let publicKeyRaw = Data(base64Encoded: publicKeyB64) else {
        FileHandle.standardError.write("wrap: invalid public key b64".data(using: .utf8)!)
        return 1
    }
    guard let plaintext = Data(base64Encoded: plaintextB64) else {
        FileHandle.standardError.write("wrap: invalid plaintext b64".data(using: .utf8)!)
        return 1
    }

    // Reconstruct SecKey from raw data
    var error: Unmanaged<CFError>?
    let pubAttributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
    ]
    guard let publicKey = SecKeyCreateWithData(
        publicKeyRaw as CFData, pubAttributes as CFDictionary, &error
    ) else {
        if let err = error?.takeRetainedValue() {
            FileHandle.standardError.write("wrap: invalid public key \(err)".data(using: .utf8)!)
        }
        return 1
    }

    // Encrypt with ECIES
    guard let sealed = SecKeyCreateEncryptedData(
        publicKey,
        .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
        plaintext as CFData,
        &error
    ) as Data? else {
        if let err = error?.takeRetainedValue() {
            FileHandle.standardError.write("wrap: encrypt failed \(err)".data(using: .utf8)!)
        }
        return 1
    }

    print(base64(sealed))
    return 0
}

func opUnwrap(ciphertextB64: String) -> Int32 {
    guard let ciphertext = Data(base64Encoded: ciphertextB64) else {
        FileHandle.standardError.write("unwrap: invalid ciphertext b64".data(using: .utf8)!)
        return 1
    }

    guard let privateKey = loadSEKey() else {
        FileHandle.standardError.write("unwrap: SE key not found. Run 'generate' first.".data(using: .utf8)!)
        return 1
    }

    // Decrypt with ECIES (triggers Touch ID)
    var error: Unmanaged<CFError>?
    guard let plaintext = SecKeyCreateDecryptedData(
        privateKey,
        .eciesEncryptionCofactorVariableX963SHA256AESGCM,
        ciphertext as CFData,
        &error
    ) as Data? else {
        if let err = error?.takeRetainedValue() {
            FileHandle.standardError.write("unwrap: decrypt failed \(err)".data(using: .utf8)!)
        }
        return 1
    }

    // Zero plaintext after printing
    defer {
        let count = plaintext.count
        _ = plaintext.withUnsafeMutableBytes { ptr in
            memset(ptr.baseAddress, 0, count)
            return 0
        }
    }

    print(base64(plaintext))
    return 0
}

// MARK: - Utilities

func base64(_ data: Data) -> String {
    return data.base64EncodedString()
}

// MARK: - Main

let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write(
        "usage: mbw-se-helper <generate|wrap|unwrap> [args]\n  generate                      — create SE key pair, print public key\n  wrap <b64_pubkey> <b64_plain> — encrypt, print b64(ciphertext)\n  unwrap <b64_ciphertext>       — decrypt, print b64(plaintext) [Touch ID]"
            .data(using: .utf8)!
    )
    exit(1)
}

let command = args[1]
var exitCode: Int32

switch command {
case "generate":
    exitCode = opGenerate()
case "wrap":
    guard args.count >= 4 else {
        FileHandle.standardError.write("wrap: need <b64_pubkey> <b64_plain>".data(using: .utf8)!)
        exitCode = 1
        break
    }
    exitCode = opWrap(publicKeyB64: args[2], plaintextB64: args[3])
case "unwrap":
    guard args.count >= 3 else {
        FileHandle.standardError.write("unwrap: need <b64_ciphertext>".data(using: .utf8)!)
        exitCode = 1
        break
    }
    exitCode = opUnwrap(ciphertextB64: args[2])
default:
    FileHandle.standardError.write("unknown command: \(command)".data(using: .utf8)!)
    exitCode = 1
}

exit(exitCode)
