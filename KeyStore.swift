// KeyStore.swift — Secure Enclave key discovery and signing
//
// Part of EnclaveAgent — a minimal SSH agent for sc_auth Secure Enclave keys.
// Keys are created/managed externally via sc_auth:
//   sc_auth create-ctk-identity -l "my-key" -k p-256-ne -t bio
//   sc_auth list-ctk-identities -t ssh
//   sc_auth delete-ctk-identity -h <hash>

import Foundation
import Security
import CryptoKit

// MARK: - Key model

struct EnclaveKey {
    let privateKey: SecKey
    let ecPoint: Data      // 65-byte uncompressed P-256 EC point (0x04 + X + Y)
    let keyBlob: Data      // OpenSSH wire-format key blob
    let label: String
}

// MARK: - Key discovery

/// Query keychain for sc_auth-managed CryptoTokenKit keys and return usable P-256 keys.
/// Returns an empty array if no keys found — caller should print help and exit.
func loadKeys() -> [EnclaveKey] {
    let query: [String: Any] = [
        kSecClass as String:            kSecClassKey,
        kSecAttrKeyType as String:      kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrTokenID as String:      "com.apple.ctkcard:user", // keys created by sc_auth have this token ID
        kSecReturnRef as String:        true,
        kSecReturnAttributes as String: true,
        kSecMatchLimit as String:       kSecMatchLimitAll,
    ]

    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)

    if status == errSecItemNotFound {
        return []
    }
    if status != errSecSuccess {
        print("keychain query error: \(status)")
        return []
    }

    // Normalize result to array of dictionaries
    let items: [[String: Any]]
    if let arr = result as? [[String: Any]] {
        items = arr
    } else if let dict = result as? [String: Any] {
        items = [dict]
    } else {
        return []
    }

    var keys: [EnclaveKey] = []
    for attrs in items {
        let label = attrs[kSecAttrLabel as String] as? String ?? "unknown"
        guard let ref = attrs[kSecValueRef as String] else {
            print("  skip \(label): no key reference")
            continue
        }
        // SecKey is a CFTypeRef — verify the type ID before using it
        guard CFGetTypeID(ref as CFTypeRef) == SecKeyGetTypeID() else {
            print("  skip \(label): invalid key reference")
            continue
        }
        let privateKey = ref as! SecKey

        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            print("  skip \(label): no public key")
            continue
        }

        var error: Unmanaged<CFError>?
        guard let ecPoint = SecKeyCopyExternalRepresentation(pubKey, &error) as Data? else {
            print("  skip \(label): can't export public key")
            continue
        }

        // We only support P-256 uncompressed points: 0x04 + 32-byte X + 32-byte Y = 65 bytes
        guard ecPoint.count == 65, ecPoint[ecPoint.startIndex] == 0x04 else {
            print("  skip \(label): unsupported key format (\(ecPoint.count) bytes, expected 65-byte P-256 point)")
            continue
        }

        let keyBlob = opensshKeyBlob(ecPoint: ecPoint)
        keys.append(EnclaveKey(privateKey: privateKey, ecPoint: ecPoint, keyBlob: keyBlob, label: label))
        print("  loaded key: \(label)")
    }

    return keys
}

// MARK: - OpenSSH key blob

/// Build an OpenSSH wire-format key blob for an ecdsa-sha2-nistp256 key.
func opensshKeyBlob(ecPoint: Data) -> Data {
    var blob = Data()
    blob.append("ecdsa-sha2-nistp256".sshString)
    blob.append("nistp256".sshString)
    blob.append(ecPoint.sshString)
    return blob
}

/// Format an authorized_keys line for a P-256 key.
func authorizedKeysLine(ecPoint: Data, comment: String) -> String {
    let blob = opensshKeyBlob(ecPoint: ecPoint)
    return "ecdsa-sha2-nistp256 \(blob.base64EncodedString()) enclave:\(comment)"
}

// MARK: - Signing

/// Sign data with a Secure Enclave key, returning an OpenSSH-formatted signature.
/// This triggers Touch ID if the key was created with biometric protection.
func signWithKey(_ key: SecKey, data: Data) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let derSig = SecKeyCreateSignature(
        key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error
    ) as Data? else {
        let msg = error.map { String(describing: $0.takeRetainedValue()) } ?? "unknown error"
        throw AgentError.signFailed(msg)
    }

    // Use CryptoKit to parse DER → raw 64-byte r||s
    let signature = try P256.Signing.ECDSASignature(derRepresentation: derSig)
    return opensshSignature(rawRS: signature.rawRepresentation)
}
