# Luksferatu

A Rust and GTK4 desktop application for creating and managing encrypted LUKS containers on Linux.

![Luksferatu screenshot](data/screenshot.webp)

## Features

- Create sparse or preallocated LUKS2 containers.
- Import and mount existing containers in read-only or read-write mode.
- Unlock with passphrases or keyfiles.
- Generate keyfiles and manage LUKS keyslots.
- Back up, verify and restore LUKS headers.
- Expand containers into larger encrypted copies.
- Configure persistent access paths.
- Automatic locking on timeout, screen lock or suspend.
- System tray integration and login autostart.
- GitHub release checks.

## Installation

Download the latest x86_64 AppImage from [GitHub Releases](https://github.com/h0ek/luksferatu/releases).

Requires UDisks2, polkit with an authentication agent, cryptsetup, e2fsprogs, GNU coreutils and D-Bus.

Verify the release signature using a trusted Minisign public key before running the AppImage.

```bash
minisign -V -p /path/to/verified-release.pub -m SHA256SUMS -x SHA256SUMS.minisig &&
sha256sum --check --strict SHA256SUMS &&
chmod +x luksferatu-v1.0.0-x86_64.AppImage &&
./luksferatu-v1.0.0-x86_64.AppImage
```

## Usage

Create or import a container, then mount it using a passphrase or keyfile. Select **Unmount & lock** when finished.

Use **LUKS** to manage credentials and header backups. Configure automatic locking, persistent access paths and tray integration in the application settings.

## Security

- Automatic locking is best effort. Always verify that containers are locked before suspending when data must remain inaccessible.
- Keep independent backups and protect keyfiles and LUKS header backups.
- Test recovered containers in read-only mode.
- Administrator authentication depends on the host's polkit policy.
- In-app update installation is currently disabled.

Report vulnerabilities through GitHub private vulnerability reporting.

## Build from source

Requires Rust, a C toolchain, pkg-config, GTK4 and GLib development libraries.

```bash
cargo build --release --locked
./target/release/luksferatu
```

Build an AppImage using rootless Podman:

```bash
bash packaging/build-portable.sh
```

## License

[MIT](LICENSE)
