use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin";

pub fn system_tool(program: &str) -> Result<PathBuf> {
    std::env::split_paths(SYSTEM_PATH)
        .map(|directory| directory.join(program))
        .find(|path| {
            std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
                && CString::new(path.as_os_str().as_bytes()).is_ok_and(|name| unsafe {
                    libc::faccessat(libc::AT_FDCWD, name.as_ptr(), libc::X_OK, libc::AT_EACCESS)
                        == 0
                })
        })
        .with_context(|| {
            format!("{program} was not found in the standard system directories ({SYSTEM_PATH})")
        })
}

pub fn system_command(path: &Path) -> Command {
    let mut command = command(path);
    command.env("PATH", SYSTEM_PATH);
    command
}

fn command(program: &Path) -> Command {
    let mut command = Command::new(program);
    for name in ["LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"] {
        command.env_remove(name);
    }
    command
}

pub fn open_desktop(directory: &Path) -> Result<Child> {
    let opener = system_tool("xdg-open").context("Install the host xdg-utils package.")?;
    desktop_command(&opener, directory)?
        .spawn()
        .with_context(|| {
            format!(
                "Could not start the desktop opener at {}.",
                opener.display()
            )
        })
}

fn desktop_command(opener: &Path, directory: &Path) -> Result<Command> {
    if !directory.is_absolute() {
        bail!("The mounted directory must have an absolute path.");
    }
    let mut launch = command(opener);
    launch
        .arg(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(launch)
}

pub fn desktop_open_failure(raw_status: i32) -> Option<String> {
    let status = ExitStatus::from_raw(raw_status);
    if status.success() {
        return None;
    }
    let message = match status.code() {
        Some(1) => "The desktop opener rejected the request.".into(),
        Some(2) => "The requested file or directory is no longer available.".into(),
        Some(3) => "A desktop helper is missing. Check that your file manager is installed.".into(),
        Some(4) => {
            "The desktop could not open this directory. Check your default file manager.".into()
        }
        _ => format!("The desktop opener stopped with {status}."),
    };
    Some(message)
}

pub(crate) fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(crate) fn private_tempdir(parent: &Path, prefix: &str) -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

pub(crate) fn private_tempfile(
    parent: &Path,
    prefix: &str,
) -> std::io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(parent)
}

pub(crate) fn check_private_directory(directory: &File, final_parent: bool) -> Result<()> {
    let metadata = directory.metadata()?;
    let user = unsafe { libc::geteuid() };
    let path = descriptor_path(directory);
    let display = fs::read_link(&path).unwrap_or(path);
    let mode = metadata.mode() & 0o7777;
    if user == 0 || !metadata.is_dir() {
        bail!(
            "{} (mode {mode:04o}) must be a directory inspected by a regular user",
            display.display()
        );
    }
    if (metadata.uid() != 0 && metadata.uid() != user) || (final_parent && metadata.uid() != user) {
        bail!("{} (mode {mode:04o}, owner UID {}) has an unexpected owner. Choose a directory you own with ancestors owned by you or root.", display.display(), metadata.uid());
    }
    if mode & 0o022 != 0 {
        bail!("{} (mode {mode:04o}) is writable by group or others. Choose a private path, or remove group and other write access (chmod go-w) if you own the directory and it is safe to do so.", display.display());
    }
    Ok(())
}

pub(crate) fn private_parent(path: &Path) -> Result<File> {
    trusted_parent(path, true)
}

pub(crate) fn trusted_parent(path: &Path, owner_required: bool) -> Result<File> {
    if !path.is_absolute() {
        bail!("The destination path must be absolute");
    }
    let parent = path.parent().context("Missing destination directory")?;
    let mut directory = File::open("/")?;
    let mut resolved = PathBuf::from("/");
    check_private_directory(&directory, false)?;
    for component in parent.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                resolved.push(name);
                let next = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(descriptor_path(&directory).join(name))
                    .with_context(|| format!("Open trusted directory {}", resolved.display()))?;
                check_private_directory(&next, false)?;
                directory = next;
            }
            _ => bail!("Unsupported destination directory path"),
        }
    }
    check_private_directory(&directory, owner_required)?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn desktop_opener_passes_absolute_paths_as_one_argument() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let opener = fixture.path().join("mock xdg-open");
        fs::write(
            &opener,
            "#!/bin/sh\n[ \"$#\" -eq 1 ] || exit 1\nprintf '%s' \"$1\"\n",
        )?;
        fs::set_permissions(&opener, Permissions::from_mode(0o700))?;
        let directory = fixture.path().join("Zażółć dane; $(literal) 'files'");
        let non_utf8 = fixture
            .path()
            .join(OsString::from_vec(b"directory \xff".to_vec()));
        for path in [directory, non_utf8] {
            fs::create_dir(&path)?;
            let output = desktop_command(&opener, &path)?
                .stdout(Stdio::piped())
                .output()?;
            assert!(output.status.success());
            assert_eq!(output.stdout, path.as_os_str().as_bytes());
        }
        assert!(desktop_command(&opener, Path::new("-option")).is_err());
        Ok(())
    }

    #[test]
    fn host_commands_preserve_desktop_context_and_drop_loader_overrides() -> Result<()> {
        let tool = Path::new("/usr/bin/env");
        let system = system_command(tool);
        let opener = desktop_command(tool, Path::new("/test/mount"))?;
        for (command, path) in [(system, Some(OsStr::new(SYSTEM_PATH))), (opener, None)] {
            let overrides: BTreeMap<_, _> = command.get_envs().collect();
            for name in ["LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"] {
                assert_eq!(overrides.get(OsStr::new(name)), Some(&None));
            }
            assert_eq!(overrides.get(OsStr::new("PATH")).copied().flatten(), path);
            for name in [
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "DBUS_SESSION_BUS_ADDRESS",
                "XDG_RUNTIME_DIR",
                "XDG_CONFIG_HOME",
                "XDG_DATA_DIRS",
                "XDG_CACHE_HOME",
                "XAUTHORITY",
            ] {
                assert!(!overrides.contains_key(OsStr::new(name)));
            }
        }
        Ok(())
    }

    #[test]
    fn desktop_opener_reports_handler_failures() {
        assert!(desktop_open_failure(0).is_none());
        assert!(desktop_open_failure(2 << 8).unwrap().contains("no longer"));
        assert!(desktop_open_failure(3 << 8).unwrap().contains("missing"));
        assert!(desktop_open_failure(4 << 8).unwrap().contains("default"));
        assert!(desktop_open_failure(libc::SIGTERM).is_some());
    }
}
