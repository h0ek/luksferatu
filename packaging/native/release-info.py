import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


TARGET = "x86_64-unknown-linux-gnu"
NOTICE = re.compile(r"(?:licen[cs]e|unlicense|copying|copyright|notice|authors|credits)(?:[._-].*)?$", re.I)
PERMISSIVE = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "LLVM-exception",
    "MIT", "Unicode-3.0", "Unlicense", "Zlib",
}
ABI_LIMITS = {"GLIBC": (2, 36), "GLIBCXX": (3, 4, 30), "CXXABI": (1, 3, 13)}
REPOSITORY = "https://github.com/h0ek/luksferatu"


def command(*args, env=None):
    return subprocess.check_output(args, text=True, env=env)


def copy_notice(source, destination):
    if not source.is_file() or source.stat().st_size == 0:
        raise ValueError(f"Missing license notice: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def normal_dependencies(metadata):
    graph = metadata["resolve"]
    by_id = {node["id"]: node for node in graph["nodes"]}
    pending = [graph["root"]]
    reachable = set()
    while pending:
        package = pending.pop()
        if package in reachable:
            continue
        reachable.add(package)
        pending.extend(
            dep["pkg"] for dep in by_id[package]["deps"]
            if any(kind["kind"] is None for kind in dep["dep_kinds"])
        )
    return sorted(
        (package for package in metadata["packages"]
         if package["id"] in reachable and package["id"] != graph["root"]),
        key=lambda package: (package["name"], package["version"]),
    )


def rust_notices(destination):
    metadata = json.loads(command(
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--filter-platform", TARGET,
    ))
    records = []
    for package in normal_dependencies(metadata):
        name, version = package["name"], package["version"]
        identity = f"{name}-{version}"
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"Review source distribution for non-crates.io dependency: {identity}")
        license_id = package["license"]
        tokens = set(re.findall(r"[\w.+-]+", license_id or "")) - {"AND", "OR", "WITH"}
        if not tokens or not tokens.issubset(PERMISSIVE):
            raise ValueError(f"Review distribution requirements for {identity} ({license_id})")
        crate = Path(package["manifest_path"]).parent.resolve()
        notices = {
            path.relative_to(crate) for path in crate.rglob("*")
            if NOTICE.fullmatch(path.name) and path.is_file() and path.stat().st_size
            and path.resolve().is_relative_to(crate)
        }
        if filename := package["license_file"]:
            notice = crate / filename
            if not notice.resolve().is_relative_to(crate):
                raise ValueError(f"License file outside crate: {identity}")
            notices.add(notice.relative_to(crate))
        if not notices:
            raise ValueError(f"No license notices found for {identity}")
        for notice in sorted(notices):
            copy_notice(crate / notice, destination / "crates" / identity / notice)
        records.append({
            "name": name,
            "version": version,
            "license": license_id,
            "source": f"https://crates.io/api/v1/crates/{name}/{version}/download",
            "notices": [str(Path("crates") / identity / notice) for notice in sorted(notices)],
        })
    sysroot = Path(command("rustc", "--print", "sysroot").strip())
    docs = sysroot / "share/doc/rust"
    standard = destination / "rust"
    copy_notice(docs / "COPYRIGHT-library.html", standard / "COPYRIGHT-library.html")
    for notice in sorted((docs / "licenses").glob("*.txt")):
        copy_notice(notice, standard / "licenses" / notice.name)
    for name in ("MIT.txt", "Apache-2.0.txt"):
        if not (standard / "licenses" / name).is_file():
            raise ValueError(f"Incomplete Rust library license notices: {name}")
    compiler = command("rustc", "--version", "--verbose")
    commit = re.search(r"^commit-hash: ([a-f0-9]{40})$", compiler, re.MULTILINE)
    if not commit:
        raise ValueError("Could not identify exact Rust standard library source")
    return records, f"https://github.com/rust-lang/rust/tree/{commit.group(1)}/library"


def required_abis(version_info):
    versions = {}
    for family, version in re.findall(r"Name: (GLIBCXX|GLIBC|CXXABI)_([A-Za-z0-9_.]+)", version_info):
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version):
            raise ValueError(f"Unsupported GNU symbol version: {family}_{version}")
        required = tuple(map(int, version.split(".")))
        if required > ABI_LIMITS[family]:
            raise ValueError(f"{family}_{version} is newer than the Debian 12 ABI")
        versions[family] = max(required, versions.get(family, ()))
    if "GLIBC" not in versions:
        raise ValueError("No versioned glibc ABI was found")
    return {family: ".".join(map(str, version)) for family, version in sorted(versions.items())}


def dynamic_requirements(binary):
    header = command("readelf", "--wide", "--file-header", str(binary))
    programs = command("readelf", "--wide", "--program-headers", str(binary))
    if (not re.search(r"^\s*Class:\s+ELF64$", header, re.MULTILINE)
            or not re.search(r"^\s*Machine:\s+Advanced Micro Devices X86-64$", header, re.MULTILINE)
            or "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" not in programs):
        raise ValueError("Expected a dynamically linked x86_64 Linux binary")
    dynamic = command("readelf", "--wide", "--dynamic", str(binary))
    if re.search(r"\((?:RPATH|RUNPATH)\)", dynamic):
        raise ValueError("Native release must not carry a private shared-library search path")
    needed = sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)))
    if not {"libc.so.6", "libgtk-4.so.1", "libglib-2.0.so.0"}.issubset(needed):
        raise ValueError("Expected dynamic dependencies on glibc, GTK4 and GLib")
    versions = required_abis(command("readelf", "--wide", "--version-info", str(binary)))
    env = {"PATH": os.defpath, "LC_ALL": "C"}
    linked = subprocess.run(["ldd", "-r", str(binary)], env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)
    if linked.returncode or re.search(r"not found|undefined symbol", linked.stdout, re.IGNORECASE):
        raise ValueError(f"Unresolved shared-library requirement:\n{linked.stdout}")
    return needed, versions


def main():
    directory = Path(sys.argv[1])
    version, gtk, glib = sys.argv[2:]
    try:
        libraries, abis = dynamic_requirements(directory / "luksferatu")
        licenses = directory / "licenses"
        licenses.mkdir()
        dependencies, rust_source = rust_notices(licenses)
        shutil.copyfile("Cargo.lock", licenses / "Cargo.lock")
        manifest = {
            "application_source": f"{REPOSITORY}/tree/v{version}",
            "application_license": "MIT",
            "target": TARGET,
            "system_shared_libraries": libraries,
            "minimum_symbol_versions": abis,
            "build_system": {"distribution": "Debian 12", "glibc": "2.36", "gtk4": gtk, "glib": glib},
            "rust_standard_library_source": rust_source,
            "rust_dependencies": dependencies,
        }
        (licenses / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (licenses / "SOURCE.txt").write_text(
            "Luksferatu is licensed under MIT. See LICENSE at the archive root.\n"
            f"Application source: {manifest['application_source']}\n"
            f"Rust standard library source: {rust_source}\n"
            "Exact crates.io source downloads, license terms and notice locations are in manifest.json.\n"
            "Cargo.lock records the release build's resolved dependencies and their checksums.\n"
            "GTK, GLib and other shared libraries are provided by the system.\n"
        )
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Native release verification failed: {error}") from error


if __name__ == "__main__":
    main()
