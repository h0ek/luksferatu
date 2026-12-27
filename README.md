# Luksferatu

A Rust and GTK4 desktop application for creating and managing encrypted LUKS containers on Linux.

![Luksferatu screenshot](data/screenshot.webp)

## Features

- Create sparse or preallocated LUKS2 containers. Import and mount existing containers in read-only or read-write mode.
- Unlock with passphrases or keyfiles, generate keyfiles, and manage LUKS keyslots.
- Back up and verify LUKS headers, restore a header to a new encrypted copy, or expand an ext4 container into a larger encrypted copy.
- Configure persistent access paths, automatic locking, tray integration, and login autostart.

## Installation

The native x86_64 release targets Debian 12's system library baseline: glibc 2.36, GTK 4.8, and GLib 2.74 or newer. Keyfile mounting requires UDisks2 2.7.1 or newer. Log in to a desktop session with a polkit authentication agent. Tray integration needs a StatusNotifierItem host.

Install the runtime dependencies for your distribution. Python 3 runs the install and uninstall scripts.

| Distribution | Runtime packages |
| --- | --- |
| Fedora | `sudo dnf install gtk4 glib2 udisks2 polkit cryptsetup e2fsprogs coreutils xdg-utils dbus-daemon python3` |
| Debian 12 | `sudo apt install libgtk-4-1 libglib2.0-0 udisks2 polkitd cryptsetup-bin e2fsprogs coreutils xdg-utils dbus python3` |
| Ubuntu 24.04 | `sudo apt install libgtk-4-1 libglib2.0-0t64 udisks2 polkitd cryptsetup-bin e2fsprogs coreutils xdg-utils dbus python3` |
| Arch Linux | `sudo pacman -S gtk4 glib2 udisks2 polkit cryptsetup e2fsprogs coreutils xdg-utils dbus python` |

Download `luksferatu-vVERSION-x86_64-linux.tar.gz` and `SHA256SUMS` from the same [GitHub release](https://github.com/h0ek/luksferatu/releases). Verify the archive's checksum before extracting it.

Replace `VERSION` with the downloaded release version. Run the scripts as your regular user.

```bash
version=VERSION
sha256sum --check --strict SHA256SUMS &&
tar -xzf "luksferatu-v${version}-x86_64-linux.tar.gz" &&
cd "luksferatu-v${version}-x86_64-linux" &&
./install.sh
```

Launch Luksferatu from your application menu or run `~/.local/bin/luksferatu`. If you already use login autostart, launch the installed application once to refresh its entry.

To update, close Luksferatu completely, including its tray process, then download, verify, extract, and install the newer release. To uninstall, close Luksferatu and run `./uninstall.sh` from an extracted release. Uninstallation preserves containers, configuration, keyfiles, and backups.

## Usage and security

Create or import a container, then mount it with a passphrase or keyfile. Select **Unmount & lock** when finished. Use **LUKS** to manage credentials and header backups.

If a mounted container shows **Unavailable** after restarting Luksferatu, select **Verify attachment**. Your desktop may ask you to authenticate again.

- Automatic locking is best effort. Verify that sensitive containers are locked before suspending.
- Keep independent backups, protect keyfiles and LUKS header backups, and test recovered containers in read-only mode.
- Run Luksferatu as a regular user. Administrator authentication depends on the host's polkit policy.

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/h0ek/luksferatu/security/advisories/new).

## Build from source

In addition to the runtime dependencies, use the Rust toolchain pinned in [packaging/rust-version](packaging/rust-version), a C compiler, pkg-config, and the GTK4 and GLib development libraries. On Debian 12 use `build-essential pkg-config libgtk-4-dev libglib2.0-dev`.

```bash
toolchain="$(cat packaging/rust-version)"
rustup toolchain install "$toolchain" --profile minimal
cargo +"$toolchain" build --release --locked
./target/release/luksferatu
```

## License

[MIT](LICENSE)
