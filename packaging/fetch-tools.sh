#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ $# == 1 ]] || { echo "Usage: bash packaging/fetch-tools.sh NEW_DIRECTORY" >&2; exit 1; }
for command in curl python3 sha256sum realpath; do
    command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done
lock=packaging/tools.lock
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
if [[ ! -e "$lock" && ! -L "$lock" ]]; then
    [[ -t 0 ]] || { echo "Missing packaging/tools.lock. Generate and review it interactively before building in CI." >&2; exit 1; }
    while IFS=$'\t' read -r name repository tag asset; do
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 60 --retry 2 \
            -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$repository/releases/tags/$tag" -o "$work/release.json"
        python3 - "$work/release.json" "$name" "$repository" "$tag" "$asset" >> "$work/tools.lock" <<'PY'
import json
import re
import sys
filename, name, repository, tag, asset = sys.argv[1:]
release = json.load(open(filename, encoding="utf-8"))
expected = f"https://github.com/{repository}/releases/download/{tag}/{asset}"
matches = [a for a in release.get("assets", []) if a.get("name") == asset and a.get("browser_download_url") == expected]
if release.get("tag_name") != tag or release.get("draft") or len(matches) != 1:
    raise SystemExit(f"Could not confirm {asset} in the selected release")
digest = matches[0].get("digest") or ""
if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
    raise SystemExit(f"No published SHA-256 digest for {asset}; review the upstream release and create packaging/tools.lock manually")
print(f"{name}\t{digest[7:]}\t{expected}")
PY
    done < packaging/tool-specs.tsv
    printf '\nSelected packaging tools (review the official release pages and published digests):\n'
    cat "$work/tools.lock"
    printf '\nThese digests come from the upstream GitHub release API, not an independent signature.\n'
    read -r -p 'Save these exact pins and download the tools? Type yes to continue: ' answer
    [[ "$answer" == yes ]] || { echo "Canceled without downloading executables."; exit 1; }
    cp --no-clobber "$work/tools.lock" "$lock"
    cmp "$work/tools.lock" "$lock"
fi
[[ -f "$lock" && ! -L "$lock" ]] || { echo "Invalid packaging/tools.lock" >&2; exit 1; }
python3 - packaging/tool-specs.tsv "$lock" <<'PY'
import re
import sys
spec_path, lock_path = sys.argv[1:]
expected = {}
for line in open(spec_path, encoding="utf-8"):
    name, repository, tag, asset = line.rstrip("\n").split("\t")
    expected[name] = f"https://github.com/{repository}/releases/download/{tag}/{asset}"
seen = set()
for line in open(lock_path, encoding="utf-8"):
    name, digest, url = line.rstrip("\n").split("\t")
    if name in seen or name not in expected or url != expected[name] or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise SystemExit("Invalid packaging tool lock")
    seen.add(name)
if seen != set(expected):
    raise SystemExit("Incomplete packaging tool lock")
PY
out="$(realpath -m "$1")"
[[ ! -e "$out" && ! -L "$out" ]] || { echo "Choose a new tool directory." >&2; exit 1; }
mkdir -m 700 -- "$out"
while IFS=$'\t' read -r name digest url; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 300 --retry 2 --max-filesize 268435456 "$url" -o "$out/$name"
    printf '%s  %s\n' "$digest" "$out/$name" | sha256sum --check --strict
done < "$lock"
chmod 755 "$out/linuxdeploy" "$out/appimagetool"
runtime_digest="$(awk '$1 == "runtime" { print $2 }' "$lock")"
runtime_source="packaging/runtime/$runtime_digest/source.lock"
if [[ -f "$runtime_source" ]]; then
    IFS=$' \t\n' read -r digest url < "$runtime_source"
    [[ "$digest" =~ ^[a-f0-9]{64}$ && "$url" =~ ^https://[^[:space:]]+$ ]] || {
        echo "Invalid runtime source pin: $runtime_source" >&2
        exit 1
    }
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-time 300 --retry 2 --max-filesize 1000000000 "$url" -o "$out/runtime-source.tar.gz"
    printf '%s  %s\n' "$digest" "$out/runtime-source.tar.gz" | sha256sum --check --strict
fi
printf 'Verified packaging tools: %s\n' "$out"
