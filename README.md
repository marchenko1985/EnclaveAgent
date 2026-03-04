# EnclaveAgent

Minimal SSH agent for macOS that uses Secure Enclave keys managed by `sc_auth`. Signing triggers Touch ID.

Designed to be small and easy to understand — three Swift files, no dependencies beyond macOS system frameworks.

## TLDR

create key

```bash
sc_auth create-ctk-identity -l "ssh-touchid" -k p-256-ne -t bio
```

run enclave agent manually

```bash
/path/to/enclave-agent
```

it will print its ssh pubkey

```log
loading sc_auth keys...
  loaded key: ssh-touchid
1 key(s) loaded

# ssh-touchid
ecdsa-sha2-nistp256 AAAA.....= enclave:ssh-touchid

SSH_AUTH_SOCK=/Users/mac/.ssh/enclave-agent.sock ssh-add -L

listening on /Users/mac/.ssh/enclave-agent.sock
```

add your pub key to remove server `~/.ssh/authorized_keys`

on local machine create `~/.ssh/config.d/myserver.config`

```conf
Host myserver
  HostName myserver.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentitiesOnly yes
  User username
```

after adding launchid you will be able to `ssh myserver` with touchid

and our agent will be run on demand while you are connecting and close itself after - so no resource spending

## How it works

When we are calling ssh, by default it looks at SSH_AUTH_SOCK environment variable which points to socket of system ssh-agent, and we can simply override it

The ssh agent itsels does only two things:

- list keys
- sign

Nothing more, nothing less

Our app is going to be launched by launchd when someone (ssh) tries to connect to our socket - e.g. ad-hoc run only when needed without resource waste

Instead of being super smart and also managing the keys our app relies on Security.Framework which allows us to reach built int enclave keys

1. Queries the keychain for P-256 keys created by `sc_auth` (identified by `tokenID: com.apple.ctkcard:user`)
2. Listens on a Unix socket, speaking the [SSH agent protocol](https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent)
3. When an SSH client asks to sign, delegates to the Secure Enclave via `SecKeyCreateSignature` — this triggers Touch ID
4. Accepts one client, serves it, then exits — designed for launchd to restart on the next connection

## Files

| File                  | Purpose                                                                                               |
| --------------------- | ----------------------------------------------------------------------------------------------------- |
| `Wire.swift`          | SSH wire encoding/decoding, `FileHandle` I/O, OpenSSH signature encoding, error types                 |
| `KeyStore.swift`      | Keychain query, key model, OpenSSH key blob building, signing via `SecKeyCreateSignature` + CryptoKit |
| `main.swift`          | Unix socket server, SSH agent message dispatch, CLI entry point                                       |
| `enclave-agent.plist` | launchd plist for running as a background service                                                     |

## Requirements

- macOS 10.15+ (uses CryptoKit, modern FileHandle API)
- A Mac with Secure Enclave (Touch Bar MacBook Pro, M-series Mac, etc.)
- Keys created via `sc_auth`

## Create a key

```sh
sc_auth create-ctk-identity -l "my-key" -k p-256-ne -t bio
```

- `-l` — label (appears as SSH comment)
- `-k p-256-ne` — P-256 key stored in the Secure Enclave (`-ne` = non-extractable)
- `-t bio` — require biometric (Touch ID) for signing

List existing keys:

```sh
sc_auth list-ctk-identities -t ssh
```

Delete a key:

```sh
sc_auth delete-ctk-identity -h <hash>
```

## Build

```sh
swiftc Wire.swift KeyStore.swift main.swift -o enclave-agent
```

> **Note:** Every Mac with Xcode Command Line Tools already has `swiftc`, so building from source is just one command. There's no need to download a prebuilt binary — and building locally avoids Gatekeeper quarantine issues that come with downloading unsigned binaries from the internet.
>
> If needed you might ad-hoc sign binary by running `codesign -s - enclave-agent` which is optional

## Run (manual / testing)

```sh
./enclave-agent
```

On startup the agent prints `authorized_keys` lines for all loaded keys, then starts listening on `~/.ssh/enclave-agent.sock`.

Use a custom socket path to run side-by-side with a launchd-managed instance:

```sh
./enclave-agent /tmp/test-agent.sock
```

## Test

List identities through the agent:

```sh
SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock ssh-add -L
```

SSH to a remote host (will trigger Touch ID):

```sh
SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock ssh user@host
```

## Run as a launchd service

1. Edit `enclave-agent.plist` — update the binary path in `ProgramArguments` and the socket path in `SockPathName` to match your setup.

2. Install and load:

```sh
cp enclave-agent.plist ~/Library/LaunchAgents/com.you.enclave-agent.plist
launchctl load ~/Library/LaunchAgents/com.you.enclave-agent.plist
```

3. Point SSH to use the agent — either per-host or globally:

Per-host (recommended) — add `IdentityAgent` to the host block in `~/.ssh/config`:

```
Host myserver
  HostName myserver.example.com
  IdentityAgent ~/.ssh/enclave-agent.sock
  IdentitiesOnly yes
  User root
```

Globally — set the environment variable in your shell profile (`~/.zshrc` or `~/.bashrc`):

```sh
export SSH_AUTH_SOCK=~/.ssh/enclave-agent.sock
```

4. To unload:

```sh
launchctl unload ~/Library/LaunchAgents/com.you.enclave-agent.plist
```

## Adding the public key to a remote server

When the agent starts, it prints `authorized_keys` lines to stdout. Copy the relevant line to the remote server:

```sh
# On the remote server:
echo "ecdsa-sha2-nistp256 AAAA... enclave:my-key" >> ~/.ssh/authorized_keys
```

## Supported key types

Currently only **P-256** (`ecdsa-sha2-nistp256`) keys are supported. Keys of other types (P-384, P-521) are skipped with a warning.

## Why it was built

While discovering `sc_auth` tool and trying to document it, at the very end i have discovered that it is completelly unusable for my personal use case and wish

So, my goal was to use keys from enclave so i can ssh with touch id, and technically it is possible without using any 3rd party tools like so

create the key

```bash
sc_auth create-ctk-identity -l "ssh-touchid" -k p-256-ne -t bio
```

load it into ssh agent

```bash
ssh-add -K -S /usr/lib/ssh-keychain.dylib
```

Notes:

- `-S /usr/lib/ssh-keychain.dylib` - security provider we are adding
- `-K` - asks agent to load all keys from given provider
- it will ask you to "Enter PIN for authenticator:" which means your local macos password
- it will list ssh pubkeys that you might add to `authorized_keys` on remote server

and here are two things i faced

**1. what if we have more than one key?**

suddenly it becomes quite hard to distinguish which key is which

thankfully it is possible to do something like this:

```bash
sc_auth list-ctk-identities -t ssh | tail -n +2 | while read -r _ hash _ label _
do
  ssh-add -L | grep 'sk-ecdsa-sha2-nistp256@openssh.com' | while read -r pubkey
  do
    pubkey_hash=$(echo "$pubkey" | ssh-keygen -lf - | awk '{print $2}')
    if [[ "$hash" == "$pubkey_hash" ]]
    then
      echo "$pubkey $label"
      break
    fi
  done
done
```

which will print ssh pubkeys and labels from enclave - so the first question is more or less solved

**2. reboot**

After reboot, or simply `killall ssh-agent` our `ssh-add -L` does not see our keys anymore

And the only way to bring them is to call `ssh-add -K -S /usr/lib/ssh-keychain.dylib` once again, which will ask to enter password

Which means we literally will need to do it after every reboot :(

## Alternatives

Mentioned [Secretive](https://github.com/maxgoedjen/secretive) has to be full blown app, with UI, storing keys in keychain and many more features - worse looking if you want something nice

In my case I wanted something dead simple
