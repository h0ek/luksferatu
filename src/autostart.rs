use crate::{config, host};
use anyhow::{bail, Context, Result};
use gtk::glib;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const NAME: &str = "io.github.h0ek.Luksferatu.desktop";
const GROUP: &str = "Desktop Entry";
const MARKER: &str = "X-Luksferatu-Managed";
const MAX_BYTES: u64 = 16 * 1024;

fn directory(create: bool) -> Result<Option<File>> {
    let path = config::xdg_base()?.join("autostart");
    if !create {
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
    }
    let base = host::private_parent(&path).with_context(|| {
        format!(
            "Check ownership and permissions of the parent directories of {}",
            path.display()
        )
    })?;
    let anchored = host::descriptor_path(&base).join("autostart");
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&anchored) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Some(open_autostart_directory(&anchored, &path)?))
}

fn open_autostart_directory(anchored: &Path, display: &Path) -> Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(anchored)
        .with_context(|| format!("Open the autostart directory at {}", display.display()))?;
    let metadata = directory.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "The autostart directory {} must be owned by your user",
            display.display()
        );
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "The autostart directory {} has permissions {:04o}. Remove group and other write access on that directory (chmod go-w), then reopen Settings.",
            display.display(), metadata.mode() & 0o7777
        );
    }
    host::check_private_directory(&directory, true)?;
    Ok(directory)
}

fn read_owned(path: &Path) -> Result<Option<String>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
        || metadata.len() > MAX_BYTES
    {
        bail!("The autostart entry is not a trusted user-owned file");
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BYTES {
        bail!("The autostart entry exceeds its size limit");
    }
    managed_entry(&text)?;
    Ok(Some(text))
}

fn managed_entry(text: &str) -> Result<glib::KeyFile> {
    let entry = glib::KeyFile::new();
    entry
        .load_from_data(
            text,
            glib::KeyFileFlags::KEEP_COMMENTS | glib::KeyFileFlags::KEEP_TRANSLATIONS,
        )
        .context("The existing autostart entry is malformed")?;
    if entry.boolean(GROUP, MARKER).ok() != Some(true) {
        bail!("An existing unmanaged autostart entry was found. Manage it in the desktop startup settings.");
    }
    Ok(entry)
}

fn entry_enabled(text: &str) -> Result<bool> {
    let entry = managed_entry(text)?;
    Ok(!entry.has_key(GROUP, "Hidden")? || !entry.boolean(GROUP, "Hidden")?)
}

fn enabled() -> Result<bool> {
    let Some(directory) = directory(false)? else {
        return Ok(false);
    };
    read_owned(&host::descriptor_path(&directory).join(NAME))?
        .map_or(Ok(false), |text| entry_enabled(&text))
}

pub fn status() -> Result<bool> {
    let enabled = enabled()?;
    if !enabled {
        exec_value(&executable()?)?;
    }
    Ok(enabled)
}

fn executable() -> Result<PathBuf> {
    let bundled = std::env::var_os("LUKSFERATU_APPIMAGE_BUNDLE").is_some();
    let image = std::env::var_os("APPIMAGE").map(PathBuf::from);
    let appdir = std::env::var_os("APPDIR").map(PathBuf::from);
    let path = if bundled || image.is_some() || appdir.is_some() {
        persistent_image(image.as_deref(), appdir.as_deref())?
    } else {
        std::env::current_exe()?.canonicalize()?
    };
    let directory = host::trusted_parent(&path, false)
        .context("Autostart requires an executable in a trusted directory")?;
    let name = path.file_name().context("Missing executable filename")?;
    let metadata = fs::symlink_metadata(host::descriptor_path(&directory).join(name))?;
    let user = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.mode() & 0o7022 != 0
        || metadata.mode() & 0o111 == 0
        || (metadata.uid() != user && metadata.uid() != 0)
    {
        bail!("The executable is not a trusted regular executable file");
    }
    Ok(path)
}

fn persistent_image(image: Option<&Path>, appdir: Option<&Path>) -> Result<PathBuf> {
    let image = image
        .filter(|path| path.is_absolute())
        .context("Launch the original AppImage file to configure autostart")?
        .canonicalize()
        .context("The original AppImage path is unavailable. Reopen the AppImage from its current location")?;
    if let Some(appdir) = appdir {
        if image.starts_with(appdir.canonicalize()?) {
            bail!("Autostart requires the original AppImage outside the temporary bundle");
        }
    }
    Ok(image)
}

fn exec_value(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .context("Autostart requires a UTF-8 executable path")?;
    if !path.is_absolute()
        || text
            .chars()
            .any(|character| character.is_control() || matches!(character, '=' | '%'))
    {
        bail!("Unsupported characters in the autostart executable path");
    }
    let mut quoted = String::from("\"");
    for character in text.chars() {
        if matches!(character, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted.replace('\\', "\\\\"))
}

fn entry(path: &Path) -> Result<String> {
    Ok(format!("[Desktop Entry]\nType=Application\nName=Luksferatu\nExec={} --autostart\nTerminal=false\nHidden=false\nIcon=io.github.h0ek.Luksferatu\n{MARKER}=true\n", exec_value(path)?))
}

pub fn set_enabled(value: bool) -> Result<()> {
    let executable = value.then(executable).transpose()?;
    let Some(directory) = directory(value)? else {
        return Ok(());
    };
    update_entry(&directory, executable.as_deref())
}

fn update_entry(directory: &File, executable: Option<&Path>) -> Result<()> {
    let parent = host::descriptor_path(directory);
    let path = parent.join(NAME);
    let existing = read_owned(&path)?;
    let Some(executable) = executable else {
        if existing.is_some() {
            if read_owned(&path)? != existing {
                bail!("The autostart entry changed; try again");
            }
            fs::remove_file(&path)?;
            directory.sync_all()?;
        }
        return Ok(());
    };
    let desired = if let Some(existing) = &existing {
        let entry = managed_entry(existing)?;
        let command = format!("{} --autostart", exec_value(executable)?);
        let had_try_exec = entry.has_key(GROUP, "TryExec")?;
        let has_dbus_activation = entry.has_key(GROUP, "DBusActivatable")?;
        let uses_dbus = has_dbus_activation && entry.boolean(GROUP, "DBusActivatable")?;
        if entry_enabled(existing)?
            && !uses_dbus
            && entry.value(GROUP, "Exec").ok().as_deref() == Some(command.as_str())
            && (!had_try_exec
                || entry.string(GROUP, "TryExec").ok().as_deref() == executable.to_str())
        {
            return Ok(());
        }
        entry.set_value(GROUP, "Exec", &command);
        if has_dbus_activation {
            entry.set_boolean(GROUP, "DBusActivatable", false);
        }
        if had_try_exec {
            entry.set_string(
                GROUP,
                "TryExec",
                executable.to_str().context("Unsupported executable path")?,
            );
        }
        entry.set_boolean(GROUP, "Hidden", false);
        entry.to_data().to_string()
    } else {
        entry(executable)?
    };
    let mut temporary = host::private_tempfile(&parent, ".tmp")?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temporary.write_all(desired.as_bytes())?;
    temporary.as_file().sync_all()?;
    if existing.is_some() {
        if read_owned(&path)? != existing {
            bail!("The autostart entry changed; try again");
        }
        temporary.persist(&path).map_err(|error| error.error)?;
    } else {
        temporary
            .persist_noclobber(&path)
            .map_err(|error| error.error)?;
    }
    directory.sync_all()?;
    Ok(())
}

pub fn refresh_existing() -> Result<()> {
    if enabled()? {
        set_enabled(true)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_entry_quotes_an_executable_without_shell() {
        assert_eq!(
            exec_value(Path::new("/home/user/My App.AppImage")).unwrap(),
            "\"/home/user/My App.AppImage\""
        );
        assert!(exec_value(Path::new("/home/user/my%F")).is_err());
        assert!(exec_value(Path::new("/home/user/a=b")).is_err());
        assert!(exec_value(Path::new("/home/user/a\nb")).is_err());
        assert!(entry(Path::new("/home/user/AppImage"))
            .unwrap()
            .contains(" --autostart\n"));
    }

    #[test]
    fn unmanaged_entries_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(NAME);
        fs::write(&path, "[Desktop Entry]\nExec=other\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_owned(&path).is_err());
        fs::write(&path, entry(Path::new("/home/user/AppImage")).unwrap()).unwrap();
        assert!(read_owned(&path).unwrap().is_some());
    }

    #[test]
    fn autostart_directory_reports_group_write_even_inside_a_private_parent() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("autostart");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o775)).unwrap();
        let parent = File::open(parent.path()).unwrap();
        let anchored = host::descriptor_path(&parent).join("autostart");
        let error = open_autostart_directory(&anchored, &path).unwrap_err();
        assert!(error
            .to_string()
            .contains(&format!("{} has permissions 0775", path.display())));
        assert!(error.to_string().contains("chmod go-w"));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o775);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_autostart_directory(&anchored, &path).is_ok());
    }

    #[test]
    fn generated_desktop_entry_has_private_permissions() {
        let directory = host::private_tempdir(&std::env::temp_dir(), ".autostart-test-").unwrap();
        let dir = File::open(directory.path()).unwrap();
        update_entry(&dir, Some(Path::new("/test/Example App.AppImage"))).unwrap();
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(directory.path().join(NAME)).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn refresh_updates_managed_entries_with_spaces_and_preserves_desktop_fields() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(NAME);
        let directory = File::open(root.path()).unwrap();
        let old = "# Xfce settings\r\n[Desktop Entry]\r\nType=Application\r\nName=Luksferatu\r\nExec=/old.AppImage --autostart\r\nTryExec=/old.AppImage\r\nHidden = true\r\nDBusActivatable=true\r\nX-Luksferatu-Managed=true\r\nX-XFCE-Autostart-Override=true\r\n";
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(old.as_bytes())
            .unwrap();
        assert!(!entry_enabled(&read_owned(&path).unwrap().unwrap()).unwrap());
        let image = root.path().join("Moved App.AppImage");
        fs::write(&image, b"#!/bin/sh\nprintf '%s' \"$1\" > \"$0.args\"\n").unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o700)).unwrap();
        update_entry(&directory, Some(&image)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let entry = managed_entry(&text).unwrap();
        assert!(entry_enabled(&text).unwrap());
        assert_eq!(
            entry.value(GROUP, "Exec").unwrap().as_str(),
            format!("\"{}\" --autostart", image.display())
        );
        assert_eq!(
            entry.string(GROUP, "TryExec").unwrap().as_str(),
            image.to_str().unwrap()
        );
        assert!(entry.boolean(GROUP, "X-XFCE-Autostart-Override").unwrap());
        assert!(!entry.boolean(GROUP, "DBusActivatable").unwrap());
        use gtk::gio::prelude::AppInfoExt;
        let desktop = gtk::gio::DesktopAppInfo::from_filename(&path).unwrap();
        desktop
            .launch(&[], None::<&gtk::gio::AppLaunchContext>)
            .unwrap();
        let output = root.path().join("Moved App.AppImage.args");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if fs::read_to_string(&output).ok().as_deref() == Some("--autostart") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "The desktop launch did not reach the executable with --autostart"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        update_entry(&directory, Some(&image)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text);

        fs::write(&path, "[Desktop Entry]\nExec=other\n").unwrap();
        assert!(update_entry(&directory, Some(&image)).is_err());
        assert!(update_entry(&directory, None).is_err());
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "[Desktop Entry]\nExec=other\n"
        );
    }

    #[test]
    fn appimage_autostart_resolves_the_original_even_when_launched_through_a_link() {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join(".mount_Luksferatu");
        fs::create_dir(&bundle).unwrap();
        let internal = bundle.join("luksferatu");
        fs::write(&internal, b"temporary launcher").unwrap();
        let image = root.path().join("Moved App.AppImage");
        fs::write(&image, b"original executable").unwrap();
        let alias = root.path().join("shortcut");
        std::os::unix::fs::symlink(&image, &alias).unwrap();
        assert_eq!(
            persistent_image(Some(&alias), Some(&bundle)).unwrap(),
            image
        );
        assert!(persistent_image(Some(&internal), Some(&bundle)).is_err());
        assert!(persistent_image(None, Some(&bundle)).is_err());
    }
}
