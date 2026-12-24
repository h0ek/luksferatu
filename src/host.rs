use anyhow::{bail, Context, Result};
use std::ffi::{CString, OsStr, OsString};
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

pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    sanitize(&mut command, |name| std::env::var_os(name));
    command
}

fn sanitize(command: &mut Command, var: impl Fn(&str) -> Option<OsString>) {
    if var("APPIMAGE").is_some() || var("LUKSFERATU_APPIMAGE_BUNDLE").is_some() {
        if let (Some(appdir), Some(path)) = (var("APPDIR"), var("PATH")) {
            let appdir = PathBuf::from(appdir);
            if appdir.is_absolute() {
                let resolved_appdir = appdir.canonicalize().unwrap_or_else(|_| appdir.clone());
                let entries: Vec<_> = std::env::split_paths(&path)
                    .filter(|entry| {
                        let directory = if entry.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            entry.as_path()
                        };
                        !entry.starts_with(&appdir)
                            && !directory
                                .canonicalize()
                                .is_ok_and(|resolved| resolved.starts_with(&resolved_appdir))
                    })
                    .collect();
                if entries.is_empty() {
                    command.env("PATH", SYSTEM_PATH);
                } else if let Ok(path) = std::env::join_paths(entries) {
                    command.env("PATH", path);
                }
            }
        }
        for name in [
            "APPIMAGE",
            "APPDIR",
            "ARGV0",
            "LUKSFERATU_APPIMAGE_BUNDLE",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "GDK_PIXBUF_MODULE_FILE",
            "GDK_PIXBUF_MODULEDIR",
            "GSETTINGS_SCHEMA_DIR",
            "GTK_PATH",
            "GTK_EXE_PREFIX",
            "GTK_DATA_PREFIX",
            "GIO_MODULE_DIR",
            "GIO_EXTRA_MODULES",
        ] {
            command.env_remove(name);
        }
        match var("LUKSFERATU_HOST_XDG_DATA_DIRS") {
            Some(value) => {
                command.env("XDG_DATA_DIRS", value);
            }
            None => {
                command.env_remove("XDG_DATA_DIRS");
            }
        }
        command.env_remove("LUKSFERATU_HOST_XDG_DATA_DIRS");
    }
}

pub enum DesktopTarget {
    Directory(PathBuf),
    Url(&'static str),
}

impl DesktopTarget {
    fn argument(&self) -> Result<&OsStr> {
        match self {
            Self::Directory(path) if path.is_absolute() => Ok(path.as_os_str()),
            Self::Directory(_) => bail!("The mounted directory must have an absolute path."),
            Self::Url(url) if url.starts_with("https://") || url.starts_with("http://") => {
                Ok(OsStr::new(url))
            }
            Self::Url(_) => bail!("The external URL must use HTTP or HTTPS."),
        }
    }
}

pub fn open_desktop(target: DesktopTarget) -> Result<Child> {
    let opener = system_tool("xdg-open").context("Install the host xdg-utils package.")?;
    desktop_command(&opener, target)?.spawn().with_context(|| {
        format!(
            "Could not start the desktop opener at {}.",
            opener.display()
        )
    })
}

fn desktop_command(opener: &Path, target: DesktopTarget) -> Result<Command> {
    let mut launch = command(opener);
    launch
        .arg(target.argument()?)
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
        Some(3) => {
            "A desktop helper is missing. Check that your file manager or browser is installed."
                .into()
        }
        Some(4) => {
            "The desktop could not open this item. Check your default file manager or browser."
                .into()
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
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn desktop_opener_passes_paths_and_urls_as_one_argument() -> Result<()> {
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
            let output = desktop_command(&opener, DesktopTarget::Directory(path.clone()))?
                .stdout(Stdio::piped())
                .output()?;
            assert!(output.status.success());
            assert_eq!(output.stdout, path.as_os_str().as_bytes());
        }
        let url = "https://example.invalid/release?q=space%20here&tag=0.9.9";
        let output = desktop_command(&opener, DesktopTarget::Url(url))?
            .stdout(Stdio::piped())
            .output()?;
        assert!(output.status.success());
        assert_eq!(output.stdout, url.as_bytes());
        assert!(desktop_command(&opener, DesktopTarget::Directory("-option".into())).is_err());
        assert!(desktop_command(&opener, DesktopTarget::Url("file:///tmp")).is_err());
        Ok(())
    }

    #[test]
    fn appimage_commands_keep_desktop_context_and_drop_bundled_paths() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let appdir = fixture.path().join("extracted AppDir");
        let bundled_path = appdir.join("usr/bin");
        fs::create_dir_all(&bundled_path)?;
        let linked_bin = fixture.path().join("linked-bin");
        std::os::unix::fs::symlink(&bundled_path, &linked_bin)?;
        let host_path = fixture.path().join("desktop applications");
        let path = std::env::join_paths([&bundled_path, &host_path, &linked_bin])?;
        let host_vars = [
            ("DISPLAY", ":9"),
            ("WAYLAND_DISPLAY", "wayland-7"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/desktop-bus"),
            ("XDG_RUNTIME_DIR", "/user-runtime"),
            ("XDG_CONFIG_HOME", "/user-config"),
            ("XDG_CACHE_HOME", "/user-cache"),
            ("XAUTHORITY", "/desktop-auth"),
        ];
        let mut launch = Command::new("/usr/bin/env");
        for (name, value) in host_vars {
            launch.env(name, value);
        }
        sanitize(&mut launch, |name| match name {
            "LUKSFERATU_APPIMAGE_BUNDLE" => Some("1".into()),
            "APPDIR" => Some(appdir.clone().into_os_string()),
            "PATH" => Some(path.clone()),
            "LUKSFERATU_HOST_XDG_DATA_DIRS" => Some("/desktop-data".into()),
            _ => None,
        });
        let overrides: BTreeMap<_, _> = launch.get_envs().collect();
        for name in [
            "APPIMAGE",
            "APPDIR",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "GTK_PATH",
            "GDK_PIXBUF_MODULE_FILE",
            "GDK_PIXBUF_MODULEDIR",
            "GIO_MODULE_DIR",
            "GIO_EXTRA_MODULES",
            "GSETTINGS_SCHEMA_DIR",
        ] {
            assert_eq!(overrides.get(OsStr::new(name)), Some(&None));
        }
        assert_eq!(overrides[OsStr::new("PATH")], Some(host_path.as_os_str()));
        assert_eq!(
            overrides[OsStr::new("XDG_DATA_DIRS")],
            Some(OsStr::new("/desktop-data"))
        );
        for (name, value) in host_vars {
            assert_eq!(overrides[OsStr::new(name)], Some(OsStr::new(value)));
        }
        let mut native = Command::new("/usr/bin/env");
        sanitize(&mut native, |_| None);
        assert!(native.get_envs().next().is_none());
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
