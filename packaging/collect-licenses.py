import argparse
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile


LICENSE_PATH = Path("usr/share/doc/luksferatu/licenses")
APP_ICON = Path("usr/share/icons/hicolor/scalable/apps/io.github.h0ek.Luksferatu.svg")
APP_FILES = {
    Path("AppRun"),
    Path("usr/bin/luksferatu"),
    Path("usr/share/applications/io.github.h0ek.Luksferatu.desktop"),
    APP_ICON,
}
SCHEMA_CACHE = Path("usr/share/glib-2.0/schemas/gschemas.compiled")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]*")
DEB_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?")
HEX = re.compile(r"[0-9a-f]{64}")
NOTICE = re.compile(r"(?:licen[cs]e|unlicense|copying|copyright|notice|authors|credits)(?:[._-].*)?$", re.I)


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def required_file(path):
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Missing or empty licensing file: {path}")
    return path


@lru_cache(maxsize=None)
def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


@lru_cache(maxsize=None)
def build_id(path):
    with path.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            return None
    match = re.search(
        r"Build ID: ([0-9a-f]+)", command("readelf", "--notes", "--wide", str(path))
    )
    return match.group(1) if match else None


def payload(directory):
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if relative == LICENSE_PATH or LICENSE_PATH in relative.parents:
            continue
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode) or stat.S_ISREG(mode):
            yield relative, path
        elif not stat.S_ISDIR(mode):
            raise ValueError(f"Unexpected payload file type: {relative}")


def remove_icon_caches(appdir):
    icons = appdir / "usr/share/icons"
    if not icons.is_dir():
        return
    if not icons.resolve().is_relative_to(appdir.resolve()):
        raise ValueError(f"Icons directory is outside the AppDir: {icons}")
    for theme in icons.iterdir():
        if theme.is_dir() and not theme.is_symlink():
            (theme / "icon-theme.cache").unlink(missing_ok=True)


def prepare_appimage_icon(appdir):
    icon = required_file(appdir / APP_ICON)
    if icon.is_symlink() or not icon.resolve().is_relative_to(appdir.resolve()):
        raise ValueError(f"Expected a bundled regular icon: {APP_ICON}")
    for name, target in ((APP_ICON.name, APP_ICON), (".DirIcon", APP_ICON.name)):
        alias = appdir / name
        alias.unlink(missing_ok=True)
        alias.symlink_to(target)


def package_index(payload_paths):
    fmt = "${db:Status-Status}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n"
    packages = {}
    candidates = defaultdict(list)
    for line in command("dpkg-query", "-W", "-f=" + fmt).splitlines():
        installed, name, version, source, source_version = line.split("\t")
        if installed != "installed":
            continue
        if not (DEB_NAME.fullmatch(name) and DEB_NAME.fullmatch(source)
                and VERSION.fullmatch(version) and VERSION.fullmatch(source_version)):
            raise ValueError(f"Invalid dpkg package metadata: {name}")
        packages[name] = (version, source, source_version)
        files = Path("/var/lib/dpkg/info") / (name + ".list")
        if not files.is_file():
            raise ValueError(f"Missing installed package file list: {name}")
        for entry in files.read_text().splitlines():
            if entry.startswith("/") and (path := Path(entry)).name in payload_paths:
                candidates[path.name].append((name, path))
    return packages, candidates


def match_owner(relative, path, candidates):
    available = [
        (name, original)
        for name, original in candidates.get(path.name, [])
        if original.is_file()
    ]
    match = [
        (name, original)
        for name, original in available
        if digest(path) == digest(original.resolve())
    ]
    if not match:
        identity = build_id(path)
        if identity:
            match = [
                (name, original)
                for name, original in available
                if build_id(original.resolve()) == identity
            ]
    exact = [entry for entry in match if entry[1] == Path("/") / relative]
    match = exact or match
    owners = {(name, original.resolve()) for name, original in match}
    if len(owners) != 1:
        raise ValueError(f"No unique installed package for bundled file: {relative}")
    return owners.pop()[0]


def bundled_files(appdir, candidates):
    records = []
    owners = set()
    for relative, path in payload(appdir):
        if path.is_symlink():
            records.append(dict(path=str(relative), link=os.readlink(path)))
            continue
        if relative in APP_FILES:
            owner = "Luksferatu"
        elif relative == SCHEMA_CACHE:
            owner = "Generated from the bundled schema XML files"
        elif relative == Path("io.github.h0ek.Luksferatu.desktop") and digest(path) == digest(
            appdir / "usr/share/applications/io.github.h0ek.Luksferatu.desktop"
        ):
            owner = "Luksferatu"
        else:
            owner = match_owner(relative, path, candidates)
            owners.add(owner)
        records.append(dict(path=str(relative), sha256=digest(path), owner=owner))
    return records, owners


def copy_notice(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(required_file(source), destination)


def distro_notices(packages, owners, destination):
    result = []
    for package in sorted(owners):
        version, source, source_version = packages[package]
        basename = package.split(":")[0]
        notice = Path("/usr/share/doc") / basename / "copyright"
        local_notice = Path("distribution") / package / "copyright"
        copy_notice(notice, destination / local_notice)
        result.append(dict(
            binary_package=package,
            binary_version=version,
            source_package=source,
            source_version=source_version,
            notice=str(local_notice),
        ))
    common = list(Path("/usr/share/common-licenses").iterdir())
    if not common:
        raise ValueError("No distribution common licenses were installed")
    for path in sorted(common):
        if path.is_file():
            copy_notice(path, destination / "distribution" / "common-licenses" / path.name)
    return result


def rust_notices(destination):
    metadata = json.loads(command(
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--filter-platform", "x86_64-unknown-linux-gnu",
    ))
    resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
    records = []
    for package in sorted(metadata["packages"], key=lambda item: (item["name"], item["version"])):
        if package["id"] not in resolved or not package["source"]:
            continue
        name = f'{package["name"]}-{package["version"]}'
        root = Path(package["manifest_path"]).parent.resolve()
        notices = {
            path.relative_to(root)
            for path in root.rglob("*")
            if NOTICE.fullmatch(path.name) and path.is_file() and path.stat().st_size
            and path.resolve().is_relative_to(root)
        }
        if filename := package["license_file"]:
            path = root / filename
            if not path.resolve().is_relative_to(root):
                raise ValueError(f"License file outside crate: {name}")
            required_file(path)
            notices.add(path.relative_to(root))
        license_id = package["license"]
        if not notices:
            raise ValueError(f"Missing Rust dependency license or notice files: {name}")
        for notice in sorted(notices):
            copy_notice(root / notice, destination / "rust-crates" / name / notice)
        records.append(dict(
            name=package["name"], version=package["version"],
            license=license_id, repository=package["repository"], notices=sorted(map(str, notices)),
        ))
    sysroot = Path(command("rustc", "--print", "sysroot").strip())
    docs = sysroot / "share/doc/rust"
    copy_notice(docs / "COPYRIGHT-library.html", destination / "rust-standard-library/COPYRIGHT.html")
    for license_text in sorted((docs / "licenses").glob("*.txt")):
        copy_notice(license_text, destination / "rust-standard-library/licenses" / license_text.name)
    required_file(destination / "rust-standard-library/licenses/MIT.txt")
    required_file(destination / "rust-standard-library/licenses/Apache-2.0.txt")
    compiler = command("rustc", "--version", "--verbose")
    return records, sysroot, compiler


def runtime_materials(runtime, destination, required):
    inputs = Path("packaging/runtime") / digest(runtime)
    if not inputs.exists() and not required:
        return None
    pin = required_file(inputs / "source.lock")
    expected_sha, url = pin.read_text().split()
    if not HEX.fullmatch(expected_sha) or not url.startswith("https://"):
        raise ValueError(f"Invalid runtime source pin: {pin}")
    archive = required_file(runtime.with_name("runtime-source.tar.gz"))
    if digest(archive) != expected_sha:
        raise ValueError("AppImage runtime source does not match its SHA-256 pin")
    with tarfile.open(archive, "r:gz") as bundle:
        if not any(member.isfile() and member.size for member in bundle):
            raise ValueError("AppImage runtime source archive is empty")
    licenses = inputs / "licenses"
    notices = sorted(licenses.iterdir())
    if not notices:
        raise ValueError(f"Missing AppImage runtime license notices: {licenses}")
    for notice in notices:
        if notice.is_symlink():
            raise ValueError(f"Runtime notice must be a regular file: {notice}")
        copy_notice(notice, destination / notice.name)
    return archive


def source_archive(source, packages, archive, runtime, runtime_archive, sysroot, notices):
    source.mkdir()
    distribution = source / "distribution"
    distribution.mkdir()
    for name, version in sorted({(pkg["source_package"], pkg["source_version"]) for pkg in packages}):
        directory = distribution / f"{name}_{version}"
        directory.mkdir()
        subprocess.run(["apt-get", "--download-only", "source", f"{name}={version}"],
                       cwd=directory, check=True)
        descriptors = list(directory.glob("*.dsc"))
        if len(descriptors) != 1 or len(list(directory.iterdir())) < 2:
            raise ValueError(f"Incomplete distribution source for {name}={version}")
        control = descriptors[0].read_text()
        if not (f"\nSource: {name}\n" in control and f"\nVersion: {version}\n" in control):
            raise ValueError(f"Wrong distribution source version for {name}={version}")

    app = source / "luksferatu"
    app.mkdir()
    files = [Path(name) for name in ("Cargo.toml", "Cargo.lock", "LICENSE")]
    files.extend(Path("src").glob("*.rs"))
    files.extend(path for path in Path("data").iterdir()
                 if path.suffix in (".desktop", ".svg", ".png", ".argb"))
    files.extend(Path("packaging") / name for name in (
        "AppRun", "build-appimage.sh", "build-portable.sh", "collect-licenses.py",
        "Containerfile", "fetch-tools.sh", "rust-version", "tools.lock", "tool-specs.tsv",
    ))
    runtime_inputs = Path("packaging/runtime") / digest(runtime)
    files.append(runtime_inputs / "source.lock")
    files.extend((runtime_inputs / "licenses").iterdir())
    for path in files:
        if path.is_symlink() or path.parent.resolve() != Path.cwd() / path.parent:
            raise ValueError(f"Unsafe application source file: {path}")
        copy_notice(path, app / path)
    cargo_config = app / ".cargo"
    cargo_config.mkdir()
    configuration = command("cargo", "vendor", "--locked", "--versioned-dirs", "vendor", cwd=app)
    (cargo_config / "config.toml").write_text(configuration)
    rust_library = sysroot / "lib/rustlib/src/rust/library"
    if not rust_library.is_dir():
        raise ValueError("Install the pinned toolchain's rust-src component")
    shutil.copytree(rust_library, source / "rust-standard-library")
    shutil.copytree(notices, source / "licenses")
    shutil.copyfile(runtime_archive, source / "appimage-runtime-source.tar.gz")
    with tarfile.open(archive, "x:gz", compresslevel=4) as bundle:
        bundle.add(source, arcname="corresponding-source")
    if archive.stat().st_size > 2_000_000_000:
        raise ValueError("Corresponding source archive exceeds the release asset size limit")


def notice_inventory(directory):
    return {
        str(path.relative_to(directory)): digest(path)
        for path in sorted(directory.rglob("*"))
        if path.is_file() and not path.is_symlink() and path != directory / "inventory.json"
    }


def collect(args):
    appdir, runtime, work = args.appdir, args.runtime, args.work
    remove_icon_caches(appdir)
    prepare_appimage_icon(appdir)
    packages, candidates = package_index({name.name for name, _ in payload(appdir)})
    records, owners = bundled_files(appdir, candidates)
    notices = appdir / LICENSE_PATH
    notices.mkdir(parents=True)
    copy_notice(Path("LICENSE"), notices / "luksferatu-MIT.txt")
    distro = distro_notices(packages, owners, notices)
    crates, sysroot, compiler = rust_notices(notices)
    runtime_archive = runtime_materials(runtime, notices / "appimage-runtime", args.require_runtime_source)
    inventory = {
        "files": records,
        "distribution_packages": distro,
        "rust_target_dependency_graph": crates,
        "rust_target_dependency_graph_scope": "Includes build and development dependencies.",
        "rustc": compiler.splitlines(),
        "appimage_runtime": {
            "sha256": digest(runtime),
            "source_sha256": digest(runtime_archive) if runtime_archive else None,
        },
        "corresponding_source_asset": args.archive.name if runtime_archive else None,
    }
    (notices / "SOURCE.txt").write_text(
        f"The corresponding source is distributed beside this AppImage as {args.archive.name}.\n"
        "Verify it with SHA256SUMS.sources and its Minisign signature for a public release.\n"
        "Extract the AppImage to replace a compatible shared library in usr/lib.\n"
        "The runtime source and static relinking instructions are in appimage-runtime-source.tar.gz.\n"
        if runtime_archive else
        "Local validation build. Runtime notices and complete corresponding source were not supplied.\n"
        "Do not redistribute this build.\n"
    )
    inventory["notices"] = notice_inventory(notices)
    if runtime_archive:
        source_archive(work / "sources", distro, args.archive, runtime, runtime_archive, sysroot, notices)
        inventory["corresponding_source_sha256"] = digest(args.archive)
    (notices / "inventory.json").write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n")


def verify(args):
    notices = args.appdir / LICENSE_PATH
    inventory = json.loads(required_file(notices / "inventory.json").read_text())
    if inventory["notices"] != notice_inventory(notices):
        raise ValueError("The AppImage licensing materials do not match the inventory")
    expected = {entry["path"]: entry for entry in inventory["files"]}
    for relative, path in payload(args.appdir):
        record = expected.pop(str(relative), {})
        if path.is_symlink():
            valid = record.get("link") == os.readlink(path)
        else:
            valid = record.get("sha256") == digest(path)
        if not valid:
            raise ValueError(f"Extracted AppImage payload does not match its inventory: {relative}")
    if expected:
        raise ValueError(f"AppImage payload files are missing: {', '.join(expected)}")
    if inventory["appimage_runtime"]["sha256"] != digest(args.runtime):
        raise ValueError("AppImage runtime inventory does not match the pinned runtime")
    if expected_materials := inventory["corresponding_source_asset"]:
        if expected_materials != args.archive.name:
            raise ValueError("AppImage corresponding source name does not match the release asset")
        if inventory["corresponding_source_sha256"] != digest(required_file(args.archive)):
            raise ValueError("AppImage corresponding source checksum does not match the inventory")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("collect", "verify"))
    parser.add_argument("appdir", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--require-runtime-source", action="store_true")
    args = parser.parse_args()
    try:
        if args.operation == "collect":
            collect(args)
        else:
            verify(args)
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f"Licensing verification failed: {error}\n")


if __name__ == "__main__":
    main()
