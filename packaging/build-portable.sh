#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]] || { echo "Use a normal x86_64 Linux user for a rootless build." >&2; exit 1; }
for command in podman python3 curl sha256sum; do
    command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done
[[ -f Cargo.lock && ! -L Cargo.lock ]] || { echo "Missing Cargo.lock; run cargo check first." >&2; exit 1; }
version="$(sed -nE 's/^version = "([0-9]+\.[0-9]+\.[0-9]+)"$/\1/p' Cargo.toml)"
rust_version="$(cat packaging/rust-version)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$rust_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ ! -L dist && ! -e "dist/v$version" && ! -L "dist/v$version" ]] || { echo "The target release directory already exists or is a link; move it before rebuilding." >&2; exit 1; }
work="$(mktemp -d)"
stage=
cleanup() {
    rm -rf -- "$work"
    if [[ -n "$stage" ]]; then rm -rf -- "$stage"; fi
}
trap cleanup EXIT
bash packaging/fetch-tools.sh "$work/tools"
mkdir "$work/source"
python3 - "$work/source" <<'PY'
from pathlib import Path
import shutil
import sys
destination = Path(sys.argv[1])
paths = [Path("Cargo.toml"), Path("Cargo.lock"), Path("LICENSE")]
paths += list(Path("src").glob("*.rs"))
paths += [p for p in Path("data").iterdir() if p.name.endswith((".desktop", ".svg", ".png", ".argb"))]
paths += [Path("packaging") / n for n in ("AppRun", "build-appimage.sh", "build-portable.sh", "collect-licenses.py", "Containerfile", "fetch-tools.sh", "rust-version", "tools.lock", "tool-specs.tsv")]
runtime = next(line.split()[1] for line in Path("packaging/tools.lock").read_text().splitlines() if line.startswith("runtime\t"))
runtime_inputs = Path("packaging/runtime") / runtime
if runtime_inputs.exists():
    paths.append(runtime_inputs / "source.lock")
    paths.extend((runtime_inputs / "licenses").iterdir())
for path in paths:
    if path.is_symlink() or not path.is_file() or path.parent.resolve() != (Path.cwd() / path.parent):
        raise SystemExit(f"Unsafe build input: {path}")
    output = destination / path
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, output)
PY
image="localhost/luksferatu-build:$rust_version"
mkdir "$work/container"
cp packaging/Containerfile "$work/container/Containerfile"
podman build --pull=missing --build-arg "RUST_VERSION=$rust_version" --tag "$image" --file "$work/container/Containerfile" "$work/container"
podman run --rm --userns=keep-id --user "$(id -u):$(id -g)" \
    --security-opt=no-new-privileges --cap-drop=ALL \
    -v "$work/source:/work:Z" -v "$work/tools:/tools:ro,Z" -w /work \
    -e HOME=/tmp/luksferatu-home -e CARGO_HOME=/tmp/luksferatu-cargo \
    -e LINUXDEPLOY=/tools/linuxdeploy -e APPIMAGETOOL=/tools/appimagetool -e APPIMAGE_RUNTIME=/tools/runtime \
    "$image" bash -c 'mkdir -p "$HOME" "$CARGO_HOME"; bash packaging/build-appimage.sh'
asset="luksferatu-v$version-x86_64.AppImage"
source_asset="luksferatu-v$version-corresponding-source.tar.gz"
(
    cd "$work/source/dist/v$version"
    sha256sum --check --strict SHA256SUMS
    if [[ -f SHA256SUMS.sources ]]; then sha256sum --check --strict SHA256SUMS.sources; fi
)
mkdir -p dist
stage="$(mktemp -d "dist/.candidate-$version.XXXXXXXX")"
install -m 755 "$work/source/dist/v$version/$asset" "$stage/$asset"
install -m 644 "$work/source/dist/v$version/SHA256SUMS" "$stage/SHA256SUMS"
if [[ -f "$work/source/dist/v$version/SHA256SUMS.sources" ]]; then
    install -m 644 "$work/source/dist/v$version/$source_asset" "$work/source/dist/v$version/SHA256SUMS.sources" "$stage/"
fi
mv -T --no-clobber "$stage" "dist/v$version"
[[ ! -e "$stage" ]] || { echo "Release directory appeared during build; no output overwritten." >&2; exit 1; }
stage=
printf '\nBuilt: dist/v%s/%s\n' "$version" "$asset"
