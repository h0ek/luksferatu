#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ "$(uname -m)" == x86_64 ]] || { echo "Only x86_64 builds are supported." >&2; exit 1; }
: "${LINUXDEPLOY:?Set LINUXDEPLOY to a verified linuxdeploy x86_64 executable}"
: "${APPIMAGETOOL:?Set APPIMAGETOOL to a verified appimagetool x86_64 executable}"
: "${APPIMAGE_RUNTIME:?Set APPIMAGE_RUNTIME to a verified type-2 x86_64 runtime}"
linuxdeploy="$(realpath -e "$LINUXDEPLOY")"
appimagetool="$(realpath -e "$APPIMAGETOOL")"
runtime="$(realpath -e "$APPIMAGE_RUNTIME")"
[[ -f "$linuxdeploy" && -x "$linuxdeploy" && -f "$appimagetool" && -x "$appimagetool" && -f "$runtime" ]]
for command in cargo rustc pkg-config glib-compile-schemas desktop-file-validate sha256sum python3 timeout dpkg-query readelf; do
    command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done
version="$(sed -nE 's/^version = "([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' Cargo.toml)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
asset="luksferatu-v$version-x86_64.AppImage"
source_asset="luksferatu-v$version-corresponding-source.tar.gz"
release_dir="dist/v$version"
license_args=()
if [[ "$version" != 0.* ]]; then
    license_args+=(--require-runtime-source)
fi
[[ ! -L dist && ! -e "$release_dir" && ! -L "$release_dir" ]] || { echo "Target release directory already exists or is a link." >&2; exit 1; }
rust_version="$(cat packaging/rust-version)"
[[ "$rust_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$(rustc --version | awk '{print $2}')" == "$rust_version" ]] || { echo "Use the pinned Rust $rust_version toolchain." >&2; exit 1; }
[[ -f packaging/tools.lock && ! -L packaging/tools.lock ]] || { echo "Missing reviewed packaging/tools.lock" >&2; exit 1; }
verify_tool() {
    local name="$1" path="$2" digest
    digest="$(awk -F '\t' -v name="$name" '$1 == name {print $2}' packaging/tools.lock)"
    [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || { echo "Invalid SHA-256 pin for $name" >&2; exit 1; }
    printf '%s  %s\n' "$digest" "$path" | sha256sum --check --strict
}
verify_tool linuxdeploy "$linuxdeploy"
verify_tool appimagetool "$appimagetool"
verify_tool runtime "$runtime"
id=io.github.h0ek.Luksferatu
cargo build --release --locked
desktop-file-validate "data/$id.desktop"
work="$(mktemp -d)"
stage=
cleanup() {
    rm -rf -- "$work"
    if [[ -n "$stage" ]]; then rm -rf -- "$stage"; fi
}
trap cleanup EXIT
appdir="$work/AppDir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/applications" "$appdir/usr/share/icons/hicolor/scalable/apps" "$appdir/usr/share/glib-2.0/schemas" "$appdir/usr/lib/gdk-pixbuf-2.0/loaders"
install -m 755 target/release/luksferatu "$appdir/usr/bin/luksferatu"
install -m 644 "data/$id.desktop" "$appdir/usr/share/applications/$id.desktop"
install -m 644 "data/$id.svg" "$appdir/usr/share/icons/hicolor/scalable/apps/$id.svg"
for theme in Adwaita hicolor; do
    if [[ -d "/usr/share/icons/$theme" ]]; then
        cp -a "/usr/share/icons/$theme" "$appdir/usr/share/icons/"
    fi
done
install -m 644 "data/$id.svg" "$appdir/usr/share/icons/hicolor/scalable/apps/$id.svg"
shopt -s nullglob
schemas=(/usr/share/glib-2.0/schemas/*.gschema.xml)
(( ${#schemas[@]} ))
cp "${schemas[@]}" "$appdir/usr/share/glib-2.0/schemas/"
glib-compile-schemas "$appdir/usr/share/glib-2.0/schemas"
moduledir="$(pkg-config --variable=gdk_pixbuf_moduledir gdk-pixbuf-2.0)"
query="$(pkg-config --variable=gdk_pixbuf_query_loaders gdk-pixbuf-2.0)"
if [[ ! -x "$query" ]]; then
    query="$(command -v gdk-pixbuf-query-loaders || true)"
fi
[[ -x "$query" ]] || { echo "Missing gdk-pixbuf-query-loaders" >&2; exit 1; }
install -m 755 "$query" "$appdir/usr/bin/gdk-pixbuf-query-loaders"
loaders=("$moduledir"/*.so)
(( ${#loaders[@]} ))
args=()
for loader in "${loaders[@]}"; do
    install -m 755 "$loader" "$appdir/usr/lib/gdk-pixbuf-2.0/loaders/$(basename "$loader")"
    args+=(--library "$loader")
done
APPIMAGE_EXTRACT_AND_RUN=1 "$linuxdeploy" --appdir "$appdir" --executable "$appdir/usr/bin/luksferatu" --executable "$appdir/usr/bin/gdk-pixbuf-query-loaders" --desktop-file "data/$id.desktop" --icon-file "data/$id.svg" "${args[@]}"
rm -f -- "$appdir/AppRun"
install -m 755 packaging/AppRun "$appdir/AppRun"
python3 packaging/collect-licenses.py collect "$appdir" "$runtime" "$work" "$work/$source_asset" "${license_args[@]}"
env -u VERSION ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$appimagetool" --runtime-file "$runtime" "$appdir" "$work/$asset"
python3 - "$work/$asset" <<'PY'
import sys
import os
if not 20 <= os.path.getsize(sys.argv[1]) <= 512 * 1024 * 1024:
    raise SystemExit("AppImage size is outside the updater limits")
with open(sys.argv[1], "rb") as file:
    header = file.read(20)
if header[:6] != b"\x7fELF\x02\x01" or header[8:11] != b"AI\x02" or header[18:20] != b"\x3e\x00":
    raise SystemExit("Expected an x86_64 type-2 AppImage")
PY
chmod 755 "$work/$asset"
mkdir "$work/smoke"
(
    cd "$work/smoke"
    timeout 120 "$work/$asset" --appimage-extract >/dev/null
    output="$(env -u APPDIR -u APPIMAGE -u DISPLAY -u WAYLAND_DISPLAY timeout 30 ./squashfs-root/AppRun --version)"
    [[ "$output" == "Luksferatu $version" ]] || { echo "AppImage startup/version smoke test failed: $output" >&2; exit 1; }
)
python3 packaging/collect-licenses.py verify "$work/smoke/squashfs-root" "$runtime" "$work" "$work/$source_asset"
mkdir -p dist
stage="$(mktemp -d "dist/.candidate-$version.XXXXXXXX")"
install -m 755 "$work/$asset" "$stage/$asset"
(
    cd "$stage"
    sha256sum "$asset" > SHA256SUMS
    sha256sum --check --strict SHA256SUMS
)
if [[ -f "$work/$source_asset" ]]; then
    install -m 644 "$work/$source_asset" "$stage/$source_asset"
    (
        cd "$stage"
        sha256sum "$source_asset" > SHA256SUMS.sources
        sha256sum --check --strict SHA256SUMS.sources
    )
fi
mv -T --no-clobber "$stage" "$release_dir"
[[ ! -e "$stage" ]] || { echo "Release directory appeared during build; no output overwritten." >&2; exit 1; }
stage=
printf 'Built: %s/%s\n' "$release_dir" "$asset"
