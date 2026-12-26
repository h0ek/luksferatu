import configparser
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import sys
import unicodedata


APP_ID = "io.github.h0ek.Luksferatu"
ENTRY = f"{APP_ID}.desktop"
ICON = f"{APP_ID}.svg"
RECEIPT = "luksferatu-installation.json"
TOOLS_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
RENAME_NOREPLACE = 1
LIMIT = 128 * 1024 * 1024
DATA_LIMIT = 64 * 1024


def absolute_path(value, description):
    path = Path(value)
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
        raise ValueError(f"{description} must be an absolute path without parent segments.")
    return path


def xdg_path(environment, default):
    value = os.environ.get(environment, "")
    return absolute_path(value, environment) if value.startswith("/") else default


@contextmanager
def directory(path, create):
    uid = os.geteuid()
    with ExitStack() as opened:
        anchor = os.open("/", DIR_FLAGS)
        opened.callback(os.close, anchor)
        current = Path("/")
        for component in path.parts[1:]:
            current /= component
            try:
                child = os.open(component, DIR_FLAGS, dir_fd=anchor)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                if os.fstat(anchor).st_uid != uid:
                    raise ValueError(f"Create {current} in a directory you own before retrying.")
                try:
                    os.mkdir(component, 0o700, dir_fd=anchor)
                except FileExistsError:
                    pass
                child = os.open(component, DIR_FLAGS, dir_fd=anchor)
            opened.callback(os.close, child)
            info = os.fstat(child)
            if info.st_uid not in (0, uid) or info.st_mode & 0o022:
                raise ValueError(f"Unsafe destination directory {current}. Use directories owned by you or root without group or other write access.")
            anchor = child
        if os.fstat(anchor).st_uid != uid:
            raise ValueError(f"Destination directory {path} must be owned by your user.")
        yield anchor


def identity(info):
    return [info.st_dev, info.st_ino, stat.S_IMODE(info.st_mode)]


def read_file(anchor, name, limit=LIMIT):
    if anchor is None:
        return None, None
    try:
        fd = os.open(name, READ_FLAGS, dir_fd=anchor)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o7022 or info.st_size > limit):
            raise ValueError(f"{name} must be a trusted, user-owned regular file without links.")
        data = stream.read(limit + 1)
        if len(data) > limit or len(data) != info.st_size:
            raise ValueError(f"{name} changed while it was inspected.")
        return [*identity(info), hashlib.sha256(data).hexdigest()], data


def write_file(anchor, name, data, mode, previous, prepare=None):
    temporary = f".luksferatu-{secrets.token_hex(16)}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=anchor)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            created = [*identity(os.fstat(stream.fileno())), hashlib.sha256(data).hexdigest()]
        if prepare is not None:
            prepare(created)
        if read_file(anchor, name)[0] != previous:
            raise ValueError(f"{name} changed during installation. Resolve the file and retry.")
        if previous is None:
            libc = ctypes.CDLL(None, use_errno=True)
            result = libc.renameat2(anchor, os.fsencode(temporary), anchor, os.fsencode(name), RENAME_NOREPLACE)
            if result != 0:
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error), name)
        else:
            os.replace(temporary, name, src_dir_fd=anchor, dst_dir_fd=anchor)
        os.fsync(anchor)
        return created
    finally:
        try:
            os.unlink(temporary, dir_fd=anchor)
        except FileNotFoundError:
            pass


def desktop_exec(path):
    if any(unicodedata.category(char) in ("Cc", "Cs") or char in "=%" for char in str(path)):
        raise ValueError("The executable path contains characters unsupported by desktop entries.")
    quoted = '"' + "".join(("\\" if char in '"`$\\' else "") + char for char in str(path)) + '"'
    return quoted.replace("\\", "\\\\")


def validate_record(record):
    return (isinstance(record, list) and len(record) == 4
            and all(type(value) is int and value >= 0 for value in record[:3])
            and record[2] in (0o644, 0o755)
            and isinstance(record[3], str) and re.fullmatch(r"[a-f0-9]{64}", record[3]))


def load_receipt(anchor, default_data_home):
    record, raw = read_file(anchor, RECEIPT, DATA_LIMIT)
    if record is None:
        return {"format": 1, "data_home": str(default_data_home), "files": {}}, None
    if record[2] != 0o600:
        raise ValueError(f"{RECEIPT} must have permissions 0600.")
    receipt = json.loads(raw)
    if (not isinstance(receipt, dict) or set(receipt) != {"format", "data_home", "files"}
            or receipt["format"] != 1 or not isinstance(receipt["data_home"], str)
            or not isinstance(receipt["files"], dict)
            or not receipt["files"].keys() <= {"luksferatu", ENTRY, ICON}
            or any(not isinstance(records, list) or not 1 <= len(records) <= 2
                   or not all(validate_record(item) for item in records)
                   for records in receipt["files"].values())):
        raise ValueError(f"{RECEIPT} is not a valid installation receipt.")
    absolute_path(receipt["data_home"], "Recorded XDG_DATA_HOME")
    return receipt, record


def check_dependencies():
    missing = []
    for program, package in (
        ("cryptsetup", "cryptsetup / cryptsetup-bin"), ("timeout", "coreutils"),
        ("mkfs.ext4", "e2fsprogs"), ("e2fsck", "e2fsprogs"),
        ("resize2fs", "e2fsprogs"), ("xdg-open", "xdg-utils"),
    ):
        if not any((path := Path(root) / program).is_file() and os.access(path, os.X_OK)
                   for root in TOOLS_PATH.split(":")):
            missing.append(f"{program} ({package})")
    for service, package in (("org.freedesktop.UDisks2", "udisks2"),
                             ("org.freedesktop.PolicyKit1", "polkit / polkitd")):
        if not any((root / "dbus-1/system-services" / f"{service}.service").is_file()
                   for root in (Path("/usr/share"), Path("/usr/local/share"))):
            missing.append(package)
    libraries = (
        ("libc.so.6", "glibc 2.36+", ("gnu_get_libc_version",), (2, 36)),
        ("libgtk-4.so.1", "GTK 4.8+", ("gtk_get_major_version", "gtk_get_minor_version"), (4, 8)),
        ("libglib-2.0.so.0", "GLib 2.74+", ("glib_major_version", "glib_minor_version"), (2, 74)),
    )
    for soname, package, symbols, minimum in libraries:
        try:
            library = ctypes.CDLL(soname)
            if soname == "libc.so.6":
                version = library.gnu_get_libc_version
                version.restype = ctypes.c_char_p
                current = tuple(int(field) for field in version().decode().split(".")[:2])
            elif soname == "libgtk-4.so.1":
                current = tuple(getattr(library, name)() for name in symbols)
            else:
                current = tuple(ctypes.c_uint.in_dll(library, name).value for name in symbols)
            if current < minimum:
                missing.append(package)
        except (OSError, ValueError, AttributeError):
            missing.append(package)
    if missing:
        raise ValueError("Install the required runtime dependencies with your distribution package manager: "
                         + ", ".join(missing) + ".")


def check_executable(binary):
    try:
        result = subprocess.run(
            [binary, "--version"], env={"PATH": TOOLS_PATH, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError("The release executable did not respond to --version within 10 seconds.") from error
    except OSError as error:
        raise ValueError(f"Unable to run the release executable. Check its permissions and system loader: {error}") from error
    if result.returncode or not re.fullmatch(rb"Luksferatu [0-9]+\.[0-9]+\.[0-9]+\n", result.stdout):
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError("The release executable failed to load. Check its system library requirements."
                         + (f" {detail}" if detail else ""))


def deny_running(anchor, name, known):
    try:
        fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=anchor)
    except OSError as error:
        if error.errno == errno.ETXTBSY:
            raise ValueError("Luksferatu is running. Close it completely, including its tray process, then retry.") from error
        raise
    info = os.fstat(fd)
    if identity(info) != known[:3] or info.st_nlink != 1:
        os.close(fd)
        raise ValueError("The installed executable changed. Retry when no other installation is running.")
    return fd


def remove_autostart(path, executable):
    try:
        with directory(path, False) as anchor:
            recorded, data = read_file(anchor, ENTRY, DATA_LIMIT)
            if recorded is None:
                return
            entry = configparser.ConfigParser(interpolation=None, delimiters=("=",))
            entry.optionxform = str
            entry.read_string(data.decode("utf-8"))
            fields = entry["Desktop Entry"]
            if (entry.defaults() or fields.get("X-Luksferatu-Managed") != "true"
                    or fields.get("Exec") != f"{desktop_exec(executable)} --autostart"):
                return
            if read_file(anchor, ENTRY, DATA_LIMIT)[0] != recorded:
                raise ValueError("The autostart entry changed.")
            os.unlink(ENTRY, dir_fd=anchor)
            os.fsync(anchor)
    except (OSError, ValueError, configparser.Error, KeyError) as error:
        print(f"Preserved the existing autostart entry at {path / ENTRY}: {error}", file=sys.stderr)


def manage(operation, bundle, home):
    install = operation == "install"
    data_home = xdg_path("XDG_DATA_HOME", home / ".local/share")
    config_home = xdg_path("XDG_CONFIG_HOME", home / ".config")
    executable = home / ".local/bin/luksferatu"
    payload = {}
    if install:
        check_dependencies()
        check_executable(bundle / "luksferatu")
        template = (bundle / ENTRY).read_text(encoding="utf-8")
        if template.splitlines().count("Exec=luksferatu") != 1:
            raise ValueError("Unexpected desktop entry template.")
        payload = {
            "luksferatu": ((bundle / "luksferatu").read_bytes(), 0o755),
            ENTRY: (template.replace("Exec=luksferatu\n", f"Exec={desktop_exec(executable)}\n").encode(), 0o644),
            ICON: ((bundle / ICON).read_bytes(), 0o644),
        }
    with ExitStack() as opened:
        state = opened.enter_context(directory(home / ".local/state", install))
        if state is None:
            print("Luksferatu is already uninstalled.")
            return
        fcntl.flock(state, fcntl.LOCK_EX)
        receipt, state_record = load_receipt(state, data_home)
        if not install and state_record is None:
            print("Luksferatu is already uninstalled.")
            return
        previous_data_home = Path(receipt["data_home"])
        if install and previous_data_home != data_home:
            raise ValueError(f"This installation uses XDG_DATA_HOME={previous_data_home}. Uninstall it before changing the data directory.")
        targets = {
            ENTRY: previous_data_home / "applications",
            ICON: previous_data_home / "icons/hicolor/scalable/apps",
            "luksferatu": executable.parent,
        }
        active = {}
        for name, parent in targets.items():
            anchor = opened.enter_context(directory(parent, install))
            present, _ = read_file(anchor, name)
            if present is not None and present not in receipt["files"].get(name, []):
                raise ValueError(f"Refusing to {'replace' if install else 'remove'} an unrelated or modified file: {parent / name}")
            active[name] = (anchor, present)
        anchor, installed = active["luksferatu"]
        if installed is not None:
            opened.callback(os.close, deny_running(anchor, "luksferatu", installed))
        if install:
            def save_state():
                nonlocal state_record
                data = (json.dumps(receipt, sort_keys=True) + "\n").encode()
                state_record = write_file(state, RECEIPT, data, 0o600, state_record)

            for name, (anchor, present) in active.items():
                data, mode = payload[name]
                if (present is not None and present[2] == mode
                        and present[3] == hashlib.sha256(data).hexdigest()):
                    receipt["files"][name] = [present]
                    continue

                def prepare(created):
                    receipt["files"][name] = [present, created] if present is not None else [created]
                    save_state()

                created = write_file(anchor, name, data, mode, present, prepare)
                receipt["files"][name] = [created]
            save_state()
            print(f"Installed Luksferatu at {executable}")
        else:
            for name, (anchor, present) in active.items():
                if present is not None:
                    if read_file(anchor, name)[0] != present:
                        raise ValueError(f"{name} changed during uninstallation.")
                    os.unlink(name, dir_fd=anchor)
                    os.fsync(anchor)
            remove_autostart(config_home / "autostart", executable)
            if read_file(state, RECEIPT, DATA_LIMIT)[0] != state_record:
                raise ValueError("The installation receipt changed during uninstallation.")
            os.unlink(RECEIPT, dir_fd=state)
            os.fsync(state)
            print("Uninstalled Luksferatu. Containers, configuration, keyfiles and backups were preserved.")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("install", "uninstall"):
        raise ValueError("Run install.sh or uninstall.sh from the extracted release archive.")
    if os.geteuid() == 0:
        raise ValueError("Run the installer as your regular user without sudo.")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("This release requires x86_64 Linux.")
    home = absolute_path(os.environ.get("HOME", ""), "HOME")
    manage(sys.argv[1], Path(__file__).parent, home)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"Luksferatu: {error}")
