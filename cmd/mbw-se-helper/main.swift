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

// MARK: - Error output helper (L-9: dedup 15+ stderr writes)

func err(_ msg: String) {
    FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
}

// MARK: - Constants

let eciesAlgorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
let keyLabel = "mbw-user-key-wrap"

// MARK: - Zeroization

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
            err("access-control: \(err)")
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
            err("create-key: \(err)")
        }
        return nil
    }

    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
        err("copy-public: failed")
        return nil
    }

    // Export public key as raw data (for storing/verification)
    var exportError: Unmanaged<CFError>?
    guard let publicKeyData = SecKeyCopyExternalRepresentation(
        publicKey, &exportError
    ) as Data? else {
        if let err = exportError?.takeRetainedValue() {
            err("export-public: \(err)")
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
            err("load-key: \(SecCopyErrorMessageString(status, nil) ?? "error" as CFString)")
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
        err("wrap: invalid public key b64")
        return 1
    }
    guard let plaintext = Data(base64Encoded: plaintextB64) else {
        err("wrap: invalid plaintext b64")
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
            err("wrap: invalid public key \(err)")
        }
        return 1
    }

    // Encrypt with ECIES
    guard let sealed = SecKeyCreateEncryptedData(
        publicKey,
        eciesAlgorithm,
        plaintext as CFData,
        &error
    ) as Data? else {
        if let err = error?.takeRetainedValue() {
            err("wrap: encrypt failed \(err)")
        }
        return 1
    }

    print(base64(sealed))
    return 0
}

func opUnwrap(ciphertextB64: String) -> Int32 {
    guard let ciphertext = Data(base64Encoded: ciphertextB64) else {
        err("unwrap: invalid ciphertext b64")
        return 1
    }

    guard let privateKey = loadSEKey() else {
        err("unwrap: SE key not found. Run 'generate' first.")
        return 1
    }

    // Decrypt with ECIES (triggers Touch ID)
    var error: Unmanaged<CFError>?
    guard let plaintext = SecKeyCreateDecryptedData(
        privateKey,
        eciesAlgorithm,
        ciphertext as CFData,
        &error
    ) as Data? else {
        if let err = error?.takeRetainedValue() {
            err("unwrap: decrypt failed \(err)")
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
    err("usage: mbw-se-helper <generate|wrap|unwrap> [args]\n  generate                      — create SE key pair, print public key\n  wrap <b64_pubkey> <b64_plain> — encrypt, print b64(ciphertext)\n  unwrap <b64_ciphertext>       — decrypt, print b64(plaintext) [Touch ID]")
    exit(1)
}

let command = args[1]
var exitCode: Int32

switch command {
case "generate":
    exitCode = opGenerate()
case "wrap":
    guard args.count >= 4 else {
        err("wrap: need <b64_pubkey> <b64_plain>")
        exitCode = 1
        break
    }
    exitCode = opWrap(publicKeyB64: args[2], plaintextB64: args[3])
case "unwrap":
    guard args.count >= 3 else {
        err("unwrap: need <b64_ciphertext>")
        exitCode = 1
        break
    }
    exitCode = opUnwrap(ciphertextB64: args[2])
default:
    err("unknown command: \(command)")
    exitCode = 1
}

exit(exitCode)
