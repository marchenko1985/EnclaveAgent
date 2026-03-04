// main.swift — SSH agent server: socket handling, client dispatch, entry point
//
// Part of EnclaveAgent — a minimal SSH agent for sc_auth Secure Enclave keys.
//
// Build:  swiftc Wire.swift KeyStore.swift main.swift -o enclave-agent
// Run:    ./enclave-agent                          # default socket path
//         ./enclave-agent /tmp/test-agent.sock     # custom socket path
// Test:   SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock ssh-add -L

import Foundation
import Darwin

// MARK: - Handle one client

func handleClient(_ fh: FileHandle, keys: [EnclaveKey]) {
    while true {
        let frame: Data
        do {
            frame = try fh.readFrame()
        } catch {
            // EOF or read error — client disconnected
            return
        }

        guard let msgType = frame.first else { return }

        switch msgType {

        case SSH_AGENTC_REQUEST_IDENTITIES:
            print("enclave: identities requested")
            var reply = Data([SSH_AGENT_IDENTITIES_ANSWER])
            reply.append(sshUInt32(UInt32(keys.count)))
            for key in keys {
                reply.append(key.keyBlob.sshString)
                reply.append(Data(key.label.utf8).sshString)
            }
            do { try fh.writeFrame(reply) } catch { return }

        case SSH_AGENTC_SIGN_REQUEST:
            var off = 1
            guard let reqBlob = readSSHString(frame, offset: &off),
                  let dataToSign = readSSHString(frame, offset: &off),
                  let flags = readUInt32(frame, offset: &off) else {
                do { try fh.writeFrame(Data([SSH_AGENT_FAILURE])) } catch { return }
                continue
            }

            if flags != 0 {
                print("warning: flags=\(flags) ignored")
            }

            guard let key = keys.first(where: { $0.keyBlob == reqBlob }) else {
                print("sign: unknown key")
                do { try fh.writeFrame(Data([SSH_AGENT_FAILURE])) } catch { return }
                continue
            }

            print("sign request for \"\(key.label)\"")
            do {
                let sig = try signWithKey(key.privateKey, data: dataToSign)
                var reply = Data([SSH_AGENT_SIGN_RESPONSE])
                reply.append(sig.sshString)
                try fh.writeFrame(reply)
                print("sign ok for \"\(key.label)\"")
            } catch {
                print("sign error: \(error)")
                do { try fh.writeFrame(Data([SSH_AGENT_FAILURE])) } catch { return }
            }

        default:
            do { try fh.writeFrame(Data([SSH_AGENT_FAILURE])) } catch { return }
        }
    }
}

// MARK: - Unix socket

func createListenSocket(path: String) throws -> Int32 {
    unlink(path)

    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw AgentError.socketError("socket(): errno \(errno)") }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)

    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard path.utf8.count + 1 <= maxLen else {  // +1 for null terminator
        close(fd)
        throw AgentError.socketError("socket path too long")
    }

    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
            _ = strlcpy(dst, path, maxLen)
        }
    }

    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, addrLen) }
    }
    guard bindResult == 0 else {
        close(fd)
        throw AgentError.socketError("bind(): errno \(errno)")
    }

    chmod(path, 0o600)
    guard listen(fd, 5) == 0 else {
        close(fd)
        throw AgentError.socketError("listen(): errno \(errno)")
    }

    return fd
}

// MARK: - Main

// Restrict socket permissions for safety
umask(0o077)

// Socket path: first CLI argument, or default
let sockPath: String
if CommandLine.arguments.count > 1 {
    sockPath = CommandLine.arguments[1]
} else {
    sockPath = NSHomeDirectory() + "/.ssh/enclave-agent.sock"
}

print("loading sc_auth keys...")
let keys = loadKeys()

if keys.isEmpty {
    print("no keys found!")
    print("")
    print("No Secure Enclave keys found.")
    print("")
    print("Create one with:")
    print("  sc_auth create-ctk-identity -l \"my-key\" -k p-256-ne -t bio")
    print("")
    print("List existing keys:")
    print("  sc_auth list-ctk-identities -t ssh")
    print("")
    exit(1)
}

print("\(keys.count) key(s) loaded")
print("")
for key in keys {
    print("# \(key.label)")
    print(authorizedKeysLine(ecPoint: key.ecPoint, comment: key.label))
    print("")
}
print("SSH_AUTH_SOCK=\(sockPath) ssh-add -L")
print("")

do {
    let listenFD = try createListenSocket(path: sockPath)
    print("listening on \(sockPath)")

    // Accept one client, serve it, then exit.
    // launchd will restart us on the next connection.
    var clientAddr = sockaddr_storage()
    var clientLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
    let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(listenFD, $0, &clientLen) }
    }

    close(listenFD)  // No longer needed after accept

    guard clientFD >= 0 else {
        print("accept error: errno \(errno)")
        exit(1)
    }

    print("client connected")
    let clientHandle = FileHandle(fileDescriptor: clientFD, closeOnDealloc: true)
    handleClient(clientHandle, keys: keys)
    print("client disconnected, exiting")
} catch {
    print("\(error)")
    exit(1)
}
