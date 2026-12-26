#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ $# -le 1 ]] || { echo "Usage: bash packaging/build-native.sh [OUTPUT_DIRECTORY]" >&2; exit 1; }
for tool in cargo rustc pkg-config readelf ldd desktop-file-validate python3 sha256sum tar gzip realpath; do
    command -v "$tool" >/dev/null || { echo "Missing build dependency: $tool" >&2; exit 1; }
done
source /etc/os-release
[[ "$ID" == debian && "$VERSION_ID" == 12 && "$(uname -m)" == x86_64 ]] || {
    echo 'Build native release archives on Debian 12 x86_64.' >&2
    exit 1
}
rust_version="$(cat packaging/rust-version)"
[[ "$(rustc --version | awk '{print $2}')" == "$rust_version" ]] || {
    echo "Select Rust $rust_version and install its rust-docs component." >&2
    exit 1
}
[[ "$(getconf GNU_LIBC_VERSION)" == 'glibc 2.36' ]] || { echo 'Expected Debian 12 glibc 2.36.' >&2; exit 1; }
gtk_version="$(pkg-config --modversion gtk4)"
glib_version="$(pkg-config --modversion glib-2.0)"
[[ "$gtk_version" == 4.8.* && "$glib_version" == 2.74.* ]] || {
    echo 'Use Debian 12 GTK 4.8 and GLib 2.74 development packages.' >&2
    exit 1
}
version="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable Cargo package version.' >&2; exit 1; }
name="luksferatu-v$version-x86_64-linux"
output="$(realpath -ms -- "${1:-dist}")"
release="$output/v$version"
[[ ! -L "$output" && ! -e "$release" && ! -L "$release" ]] || {
    echo "Choose an output directory without an existing version v$version." >&2
    exit 1
}
work="$(mktemp -d)"
stage=
cleanup() {
    rm -rf -- "$work"
    if [[ -n "$stage" ]]; then rm -rf -- "$stage"; fi
}
trap cleanup EXIT
mkdir -p -- "$work/$name"
desktop=io.github.h0ek.Luksferatu.desktop
desktop-file-validate "data/$desktop"
export CARGO_INCREMENTAL=0
export CARGO_ENCODED_RUSTFLAGS
printf -v CARGO_ENCODED_RUSTFLAGS '%s\x1f%s\x1f%s' \
    "--remap-path-prefix=$PWD=/usr/src/luksferatu" \
    "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/usr/src/cargo" \
    "--remap-path-prefix=$work=/tmp/luksferatu-build"
cargo build --release --locked --target x86_64-unknown-linux-gnu --target-dir "$work/target"
binary="$work/target/x86_64-unknown-linux-gnu/release/luksferatu"
[[ "$(env -i PATH=/usr/bin:/bin "$binary" --version)" == "Luksferatu $version" ]] || {
    echo 'Native executable version smoke test failed.' >&2
    exit 1
}
install -m 755 -- "$binary" "$work/$name/luksferatu"
install -m 755 -- packaging/native/{install.sh,uninstall.sh} "$work/$name/"
install -m 644 -- packaging/native/install-files.py "data/$desktop" "data/${desktop%.desktop}.svg" LICENSE "$work/$name/"
python3 packaging/native/release-info.py "$work/$name" "$version" "$gtk_version" "$glib_version"
mkdir -p -- "$output"
stage="$(mktemp -d "$output/.candidate-$version.XXXXXXXX")"
archive="$name.tar.gz"
tar --sort=name --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -C "$work" -cf - "$name" | gzip -n > "$stage/$archive"
tar -tzf "$stage/$archive" > /dev/null
(
    cd "$stage"
    sha256sum "$archive" > SHA256SUMS
    sha256sum --check --strict SHA256SUMS
)
mv -T --no-clobber -- "$stage" "$release"
[[ ! -e "$stage" ]] || { echo 'Release directory appeared during build. Existing files were kept.' >&2; exit 1; }
stage=
printf 'Built %s/%s\n' "$release" "$archive"
