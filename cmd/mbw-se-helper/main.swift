// Stateless Secure Enclave enrollment-key wrapper. See README.md for the pipe protocol.
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

struct Envelope: Codable {
    let version: Int
    let scope: String
    let keyBlob: Data // Secure Enclave's opaque, device-bound dataRepresentation
    let ephemeral: Data
    let combined: Data // nonce || ciphertext || tag
}

enum Failure: Error { case invalidInput, unavailable }
let userKeySize = 64
let domain = Data("mbw/se-helper/v2/P256-HKDF-SHA256-AES256GCM".utf8)

func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
        if let address = buffer.baseAddress { _ = memset_s(address, buffer.count, 0, buffer.count) }
    }
}

func isPipe(_ fd: Int32) -> Bool {
    var info = stat()
    return fstat(fd, &info) == 0 && (info.st_mode & S_IFMT) == S_IFIFO
}

func wrappingKey(_ secret: SharedSecret, _ scope: String) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: domain,
                                   sharedInfo: Data(scope.utf8), outputByteCount: 32)
}

func wrap(_ scope: String) throws {
    guard isPipe(STDIN_FILENO) else { throw Failure.invalidInput }
    var plaintext = FileHandle.standardInput.readData(ofLength: userKeySize + 1)
    defer { wipe(&plaintext) }
    guard plaintext.count == userKeySize else { throw Failure.invalidInput }
    guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                     [.privateKeyUsage, .userPresence], nil) else {
        throw Failure.unavailable
    }
    let context = LAContext()
    context.interactionNotAllowed = true // wrap needs only the public key
    defer { context.invalidate() }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl, authenticationContext: context)
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let shared = try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey)
    let box = try AES.GCM.seal(plaintext, using: wrappingKey(shared, scope), authenticating: Data(scope.utf8))
    guard let combined = box.combined else { throw Failure.unavailable }
    let envelope = Envelope(version: 2, scope: scope, keyBlob: key.dataRepresentation,
                            ephemeral: ephemeral.publicKey.x963Representation, combined: combined)
    print(try JSONEncoder().encode(envelope).base64EncodedString())
}

func unwrap(_ text: String, _ scope: String) throws {
    guard isPipe(STDOUT_FILENO), text.utf8.count <= 64 * 1024,
          let bytes = Data(base64Encoded: text) else { throw Failure.invalidInput }
    let envelope = try JSONDecoder().decode(Envelope.self, from: bytes)
    guard envelope.version == 2, envelope.scope == scope, !envelope.keyBlob.isEmpty,
          envelope.ephemeral.count == 65, envelope.combined.count == 12 + userKeySize + 16 else {
        throw Failure.invalidInput
    }
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeral)
    let box = try AES.GCM.SealedBox(combined: envelope.combined)
    let context = LAContext()
    context.localizedReason = "Unlock the saved mbw vault and server session on this Mac"
    context.touchIDAuthenticationAllowableReuseDuration = 0
    defer { context.invalidate() }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: envelope.keyBlob,
                                                             authenticationContext: context)
    let shared = try key.sharedSecretFromKeyAgreement(with: peer)
    var plaintext = try AES.GCM.open(box, using: wrappingKey(shared, scope), authenticating: Data(scope.utf8))
    defer { wipe(&plaintext) }
    guard plaintext.count == userKeySize else { throw Failure.invalidInput }
    FileHandle.standardOutput.write(plaintext)
}

func run(_ args: [String]) throws {
    guard let command = args.first, ["wrap", "unwrap", "reset"].contains(command) else { throw Failure.invalidInput }
    let required = command == "unwrap" ? 2 : 1
    guard args.count == required || args.count == required + 1 else { throw Failure.invalidInput }
    var scope = ""
    if args.count > required {
        scope = args[required]
        guard scope.utf8.count == 64,
              scope.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw Failure.invalidInput
        }
    }
    switch command {
    case "wrap": try wrap(scope)
    case "unwrap": try unwrap(args[1], scope)
    default: break // reset: the enrollment envelope is the only stored state
    }
}

do { try run(Array(CommandLine.arguments.dropFirst())) }
catch {
    FileHandle.standardError.write(Data("mbw-se-helper: operation failed\n".utf8))
    exit(1)
}
