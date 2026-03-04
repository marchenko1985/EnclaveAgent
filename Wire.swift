// Wire.swift — SSH wire encoding/decoding, error types
//
// Part of EnclaveAgent — a minimal SSH agent for sc_auth Secure Enclave keys.
// Build: swiftc Wire.swift KeyStore.swift main.swift -o enclave-agent

import Foundation

// MARK: - Errors

enum AgentError: Error, CustomStringConvertible {
    case eof
    case keyNotFound
    case signFailed(String)
    case socketError(String)

    var description: String {
        switch self {
        case .eof:                  return "unexpected end of stream"
        case .keyNotFound:          return "key not found"
        case .signFailed(let msg):  return "sign failed: \(msg)"
        case .socketError(let msg): return "socket error: \(msg)"
        }
    }
}

// MARK: - SSH wire encoding

extension Data {
    /// Encode as SSH string: 4-byte big-endian length prefix + data.
    var sshString: Data {
        var len = UInt32(count).bigEndian
        return Data(bytes: &len, count: 4) + self
    }

    /// Read a big-endian UInt32 at the given byte offset.
    func u32BE(at offset: Int) -> UInt32 {
        withUnsafeBytes { $0.load(fromByteOffset: offset, as: UInt32.self).bigEndian }
    }
}

extension String {
    /// Encode as SSH string: 4-byte length prefix + UTF-8 bytes.
    var sshString: Data { Data(utf8).sshString }
}

/// Encode a UInt32 as 4 big-endian bytes.
func sshUInt32(_ v: UInt32) -> Data {
    var be = v.bigEndian
    return Data(bytes: &be, count: 4)
}

// MARK: - SSH wire decoding

/// Read an SSH string from `data` starting at `offset`, advancing offset past it.
func readSSHString(_ data: Data, offset: inout Int) -> Data? {
    guard offset + 4 <= data.count else { return nil }
    let len = Int(data.u32BE(at: offset))
    offset += 4
    guard offset + len <= data.count else { return nil }
    let result = data[offset..<offset + len]
    offset += len
    return Data(result)
}

/// Read a UInt32 from `data` starting at `offset`, advancing offset past it.
func readUInt32(_ data: Data, offset: inout Int) -> UInt32? {
    guard offset + 4 <= data.count else { return nil }
    let v = data.u32BE(at: offset)
    offset += 4
    return v
}

// MARK: - FileHandle I/O extensions

extension FileHandle {
    /// Read exactly `n` bytes, throwing on premature EOF.
    func readExactly(_ n: Int) throws -> Data {
        var buf = Data()
        buf.reserveCapacity(n)
        while buf.count < n {
            guard let chunk = try self.read(upToCount: n - buf.count), !chunk.isEmpty else {
                throw AgentError.eof
            }
            buf.append(chunk)
        }
        return buf
    }

    /// Read one SSH agent frame (4-byte length header + payload).
    func readFrame() throws -> Data {
        let hdr = try readExactly(4)
        let len = hdr.u32BE(at: 0)
        guard len > 0, len < 1_000_000 else { throw AgentError.eof }
        return try readExactly(Int(len))
    }

    /// Write one SSH agent frame (4-byte length header + payload).
    func writeFrame(_ payload: Data) throws {
        try self.write(contentsOf: sshUInt32(UInt32(payload.count)) + payload)
    }
}

// MARK: - OpenSSH signature encoding

/// Build an OpenSSH-format ECDSA signature blob from raw r||s (64 bytes for P-256).
func opensshSignature(rawRS: Data) -> Data {
    let r = rawRS[rawRS.startIndex..<rawRS.startIndex + 32]
    let s = rawRS[rawRS.startIndex + 32..<rawRS.startIndex + 64]

    func mpint(_ d: Data.SubSequence) -> Data {
        // Strip unnecessary leading zeros
        var trimmed = d[...]
        while trimmed.count > 1 && trimmed.first == 0x00 {
            let next = trimmed[trimmed.startIndex + 1]
            if next & 0x80 != 0 { break }
            trimmed = trimmed.dropFirst()
        }
        // Prepend zero byte if high bit set (so it's not interpreted as negative)
        if let first = trimmed.first, first & 0x80 != 0 {
            return (Data([0x00]) + Data(trimmed)).sshString
        }
        return Data(trimmed).sshString
    }

    var inner = Data()
    inner.append(mpint(r))
    inner.append(mpint(s))

    var sig = Data()
    sig.append("ecdsa-sha2-nistp256".sshString)
    sig.append(inner.sshString)
    return sig
}

// MARK: - SSH agent protocol constants

let SSH_AGENTC_REQUEST_IDENTITIES: UInt8 = 11
let SSH_AGENT_IDENTITIES_ANSWER:   UInt8 = 12
let SSH_AGENTC_SIGN_REQUEST:       UInt8 = 13
let SSH_AGENT_SIGN_RESPONSE:       UInt8 = 14
let SSH_AGENT_FAILURE:             UInt8 = 5
