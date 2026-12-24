use crate::{
    config::{self, AccessPath, FileIdentity},
    host,
};
use anyhow::{bail, Context, Result};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const LOCKED: &str = "/dev/null/luksferatu-locked";
static OPERATIONS: Mutex<()> = Mutex::new(());

pub fn guard() -> Result<MutexGuard<'static, ()>> {
    OPERATIONS
        .lock()
        .map_err(|_| anyhow::anyhow!("Access path coordination failed"))
}

fn root() -> Result<PathBuf> {
    Ok(config::directory()?.join("access-paths"))
}

fn ensure_root() -> Result<(PathBuf, File)> {
    let path = root()?;
    let parent = host::private_parent(&path)?;
    let anchored = host::descriptor_path(&parent).join("access-paths");
    match fs::DirBuilder::new().mode(0o700).create(&anchored) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let directory = open_root(&path)?;
    Ok((path, directory))
}

fn private_mode(directory: &File, path: &Path) -> Result<()> {
    let mode = directory.metadata()?.mode() & 0o7777;
    if mode != 0o700 {
        bail!("{} (mode {mode:04o}) must be private (0700). Verify that it belongs to you and is the intended Luksferatu directory before correcting its permissions (chmod 700).", path.display());
    }
    Ok(())
}

fn open_root(path: &Path) -> Result<File> {
    let directory = host::private_parent(&path.join("entry"))?;
    private_mode(&directory, path)?;
    Ok(directory)
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.starts_with("entry-")
        && (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn internal(access: &AccessPath) -> Result<PathBuf> {
    if !valid_id(&access.id) {
        bail!("Invalid managed access path identifier");
    }
    Ok(root()?.join(&access.id).join("current"))
}

fn owned_link(path: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_symlink() || metadata.uid() != unsafe { libc::geteuid() } {
        bail!("The managed access path was replaced; no changes were made");
    }
    Ok(fs::read_link(path)?)
}

fn set_target(link: &Path, target: &Path) -> Result<()> {
    if owned_link(link)? == target {
        return Ok(());
    }
    let parent = link.parent().context("Missing managed link directory")?;
    let temporary = host::private_tempdir(parent, ".target-")?;
    let staged = temporary.path().join("link");
    symlink(target, &staged)?;
    owned_link(link)?;
    fs::rename(staged, link)?;
    Ok(())
}

pub struct Destination {
    path: PathBuf,
    parent: File,
    original: Option<File>,
}

impl Destination {
    pub fn replaces_directory(&self) -> bool {
        self.original.is_some()
    }
}

fn open_directory(path: &Path) -> Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("The access path must be unused or an empty directory")?;
    host::check_private_directory(&directory, true)?;
    Ok(directory)
}

fn mount_id(file: &File) -> Result<u64> {
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stat,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("Check the access directory mount ID");
    }
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        bail!("The kernel did not provide the access directory mount ID");
    }
    Ok(stat.stx_mnt_id)
}

fn directory_identity(file: &File) -> Result<FileIdentity> {
    Ok(FileIdentity::from_metadata(&file.metadata()?))
}

fn check_parent(path: &Path, parent: &File) -> Result<()> {
    if directory_identity(&host::private_parent(path)?)? != directory_identity(parent)? {
        bail!("The access path parent changed after confirmation");
    }
    Ok(())
}

fn checked_directory(path: &Path, parent: &File, empty: bool) -> Result<File> {
    let directory = open_directory(path)?;
    if mount_id(&directory)? != mount_id(parent)? {
        bail!("The access path is a mount point");
    }
    if empty
        && fs::read_dir(host::descriptor_path(&directory))?
            .next()
            .transpose()?
            .is_some()
    {
        bail!("The access path directory must be empty");
    }
    Ok(directory)
}

pub fn prepare(path: &Path) -> Result<Destination> {
    let name = path
        .file_name()
        .context("Select a persistent access path")?;
    let parent = host::private_parent(path)?;
    let canonical = path
        .parent()
        .context("Missing access path directory")?
        .canonicalize()?
        .join(name);
    if canonical != path || canonical.starts_with(config::directory()?) {
        bail!("Select an absolute path outside the Luksferatu configuration directory");
    }
    let destination = host::descriptor_path(&parent).join(name);
    let original = match fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.is_dir() => Some(checked_directory(&destination, &parent, true)?),
        Ok(_) => bail!("The access path already contains a file or symbolic link"),
    };
    Ok(Destination {
        path: canonical,
        parent,
        original,
    })
}

const ORIGINAL: &str = "original";

fn backup_name(id: &str) -> String {
    format!(".luksferatu-{id}")
}

fn rename_at(from: &File, old: &OsStr, to: &File, new: &OsStr, flags: libc::c_uint) -> Result<()> {
    let old = CString::new(old.as_bytes())?;
    let new = CString::new(new.as_bytes())?;
    if unsafe {
        libc::renameat2(
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            flags,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("Rename the access path safely");
    }
    Ok(())
}

fn replace_directory(
    parent: &File,
    name: &OsStr,
    backup: &File,
    target: &Path,
    identity: FileIdentity,
) -> Result<()> {
    let destination = host::descriptor_path(parent).join(name);
    let staged = host::descriptor_path(backup).join(ORIGINAL);
    let observed = checked_directory(&destination, parent, true)?;
    if directory_identity(&observed)? != identity {
        bail!("The selected directory changed after confirmation");
    }
    symlink(target, &staged)?;
    if let Err(error) = rename_at(
        backup,
        OsStr::new(ORIGINAL),
        parent,
        name,
        libc::RENAME_EXCHANGE,
    ) {
        fs::remove_file(&staged)?;
        return Err(error);
    }
    let result = (|| {
        let saved = checked_directory(&staged, backup, true)?;
        if directory_identity(&saved)? != identity || owned_link(&destination)? != target {
            bail!("The access directory or link changed during replacement");
        }
        backup.sync_all()?;
        parent.sync_all()?;
        Ok(())
    })();
    if let Err(error) = result {
        if owned_link(&destination).ok().as_deref() == Some(target)
            && rename_at(
                backup,
                OsStr::new(ORIGINAL),
                parent,
                name,
                libc::RENAME_EXCHANGE,
            )
            .is_ok()
        {
            if owned_link(&staged).ok().as_deref() == Some(target) {
                let _ = fs::remove_file(&staged);
            }
            return Err(error);
        }
        return Err(error).context("Could not restore the original entry automatically");
    }
    Ok(())
}

pub fn create(destination: Destination) -> Result<AccessPath> {
    let Destination {
        path,
        parent,
        original,
    } = destination;
    let name = path.file_name().context("Missing access path name")?;
    check_parent(&path, &parent)?;
    let (base, directory) = ensure_root()?;
    let slot = host::private_tempdir(&host::descriptor_path(&directory), "entry-")?;
    let id = slot
        .path()
        .file_name()
        .and_then(|part| part.to_str())
        .context("Invalid managed access directory")?
        .to_owned();
    if !valid_id(&id) {
        bail!("Invalid generated access path identifier");
    }
    let link = slot.path().join("current");
    symlink(LOCKED, &link)?;
    let slot_directory = File::open(slot.path())?;
    let slot_identity = directory_identity(&slot_directory)?;
    slot_directory.sync_all()?;
    directory.sync_all()?;
    let target = base.join(&id).join("current");
    let anchored_parent = host::descriptor_path(&parent);
    let original_directory = if let Some(original) = original {
        let identity = directory_identity(&original)?;
        let backup_name = backup_name(&id);
        let backup_path = anchored_parent.join(&backup_name);
        let recovery = path.with_file_name(&backup_name).join(ORIGINAL);
        fs::DirBuilder::new().mode(0o700).create(&backup_path)?;
        let backup = open_directory(&backup_path)?;
        if let Err(error) = replace_directory(&parent, name, &backup, &target, identity) {
            if fs::remove_dir(&backup_path).is_err() {
                bail!(
                    "{error:#}. Inspect the preserved entry at {}",
                    recovery.display()
                );
            }
            return Err(error);
        }
        if let Err(error) = check_parent(&path, &parent) {
            restore_directory(&parent, name, &backup, &target, identity).with_context(|| {
                let location = fs::read_link(host::descriptor_path(&backup))
                    .unwrap_or_else(|_| path.with_file_name(&backup_name));
                format!(
                    "{error:#}. Inspect the preserved entry at {}",
                    location.join(ORIGINAL).display()
                )
            })?;
            let _ = fs::remove_dir(&backup_path);
            return Err(error);
        }
        Some(identity)
    } else {
        let alias = anchored_parent.join(name);
        symlink(&target, &alias)
            .context("Create access link without overwriting an existing path")?;
        if let Err(error) = check_parent(&path, &parent) {
            if owned_link(&alias).ok().as_deref() == Some(target.as_path()) {
                fs::remove_file(&alias)
                    .context("Could not remove the new link from the moved directory")?;
            }
            return Err(error);
        }
        if let Err(error) = parent.sync_all() {
            eprintln!("Access link created; directory synchronization failed: {error}");
        }
        None
    };
    let _retained = slot.keep();
    Ok(AccessPath {
        path,
        id,
        original_directory,
        slot_identity: Some(slot_identity),
    })
}

fn open_slot(root: &File, access: &AccessPath, link: &Path) -> Result<File> {
    let anchored = host::descriptor_path(root).join(&access.id);
    let display = link.parent().context("Missing managed access directory")?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&anchored)
        .with_context(|| format!("Open managed access directory {}", display.display()))?;
    let metadata = directory.metadata()?;
    let identity = FileIdentity::from_metadata(&metadata);
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "{} (mode {:04o}) must belong to you. Verify the managed access path before retrying.",
            display.display(),
            metadata.mode() & 0o7777
        );
    }
    let mode = metadata.mode() & 0o7777;
    if access
        .slot_identity
        .is_some_and(|expected| expected != identity)
    {
        bail!("{} (mode {mode:04o}) no longer has the recorded directory identity. Verify the managed link and retained directory before retrying.", display.display());
    }
    if mode != 0o700 {
        let config_parent = host::private_parent(display.parent().context("Missing access root")?)?;
        if mount_id(&directory)? != mount_id(root)? || mount_id(root)? != mount_id(&config_parent)?
        {
            bail!("{} (mode {mode:04o}) is a mount point. Verify and unmount it before repairing its permissions.", display.display());
        }
        if access.slot_identity.is_none()
            && !access.id.strip_prefix("entry-").is_some_and(|suffix| {
                suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
        {
            bail!("{} (mode {mode:04o}) has an unrecognized legacy directory name. Verify its origin before correcting permissions.", display.display());
        }
        recover_slot(&directory, &anchored, display, identity, mode, || {
            check_alias(access)?;
            if let Some(expected) = access.original_directory {
                let parent = host::private_parent(&access.path)?;
                let backup = host::descriptor_path(&parent).join(backup_name(&access.id));
                let holder = checked_directory(&backup, &parent, false)?;
                let original = host::descriptor_path(&holder).join(ORIGINAL);
                let saved = checked_directory(&original, &holder, false)?;
                if directory_identity(&saved)? != expected {
                    bail!(
                        "The retained original directory {} could not be verified",
                        access
                            .path
                            .with_file_name(backup_name(&access.id))
                            .join(ORIGINAL)
                            .display()
                    );
                }
            }
            Ok(())
        })?;
    }
    private_mode(&directory, display)?;
    Ok(directory)
}

fn recover_slot(
    directory: &File,
    anchored: &Path,
    display: &Path,
    identity: FileIdentity,
    mode: u32,
    check_provenance: impl Fn() -> Result<()>,
) -> Result<()> {
    let staged = host::descriptor_path(directory);
    let validate = || -> Result<()> {
        let visible = fs::symlink_metadata(anchored)?;
        if !visible.is_dir() || FileIdentity::from_metadata(&visible) != identity {
            bail!("The directory was replaced during verification");
        }
        check_provenance()?;
        let link = staged.join("current");
        let mut entries = fs::read_dir(&staged)?;
        if owned_link(&link)? != Path::new(LOCKED)
            || fs::symlink_metadata(&link)?.nlink() != 1
            || entries
                .next()
                .transpose()?
                .is_none_or(|entry| entry.file_name() != "current")
            || entries.next().transpose()?.is_some()
        {
            bail!("The directory does not contain only its expected locked link");
        }
        Ok(())
    };
    (|| {
        if mode & 0o7700 != 0o700 {
            bail!("Changing the mode could add owner access or alter special permissions");
        }
        validate()?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
        validate()?;
        directory.sync_all()?;
        Ok(())
    })()
    .with_context(|| format!("Could not safely recover {} (previous mode {mode:04o}). Inspect the configured link and any retained original directory before correcting the mode or replacing the access path.", display.display()))
}

fn anchor(access: &AccessPath) -> Result<(PathBuf, File)> {
    let link = internal(access)?;
    let base = root()?;
    let root = open_root(&base)?;
    let directory = open_slot(&root, access, &link)?;
    Ok((host::descriptor_path(&directory).join("current"), directory))
}

pub fn hide(access: &AccessPath) -> Result<()> {
    let (link, _directory) = anchor(access)?;
    set_target(&link, Path::new(LOCKED))
}

fn check_alias(access: &AccessPath) -> Result<()> {
    let expected = internal(access)?;
    let name = access
        .path
        .file_name()
        .context("Missing access link filename")?;
    let directory = host::private_parent(&access.path)?;
    verify_alias(
        &host::descriptor_path(&directory).join(name),
        &access.path,
        &expected,
    )
}

fn verify_alias(alias: &Path, display: &Path, expected: &Path) -> Result<()> {
    let actual = owned_link(alias)
        .with_context(|| format!("Verify the managed link at {}", display.display()))?;
    if actual != expected {
        bail!(
            "The access link {} was changed. Verify its target or choose a new access path.",
            display.display()
        );
    }
    Ok(())
}

pub fn hide_and_check(access: &AccessPath) -> Result<()> {
    let (link, directory) = anchor(access)?;
    set_target(&link, Path::new(LOCKED))?;
    directory
        .sync_all()
        .context("Synchronize the disabled persistent access link")?;
    check_alias(access)?;
    let (current, reopened) = anchor(access)?;
    if directory_identity(&reopened)? != directory_identity(&directory)?
        || owned_link(&current)? != Path::new(LOCKED)
    {
        bail!("The managed access link changed while it was being disabled");
    }
    Ok(())
}

pub fn publish(access: &AccessPath, mount: &Path, device: u64) -> Result<()> {
    let result = (|| -> Result<()> {
        check_alias(access)?;
        let (link, _directory) = anchor(access)?;
        publish_link(&link, mount, device)
    })();
    if result.is_err() {
        let _ = hide(access);
    }
    result
}

fn publish_link(link: &Path, mount: &Path, device: u64) -> Result<()> {
    let metadata = fs::symlink_metadata(mount)?;
    if !mount.is_absolute()
        || !metadata.is_dir()
        || mount.canonicalize()? != mount
        || metadata.dev() != device
    {
        bail!("The mounted filesystem could not be verified for the access path");
    }
    set_target(link, mount)?;
    if fs::metadata(mount)?.dev() != device {
        bail!("The mounted filesystem changed while publishing the access path");
    }
    Ok(())
}

fn restore_directory(
    parent: &File,
    name: &OsStr,
    backup: &File,
    target: &Path,
    identity: FileIdentity,
) -> Result<()> {
    let alias = host::descriptor_path(parent).join(name);
    let staged = host::descriptor_path(backup).join(ORIGINAL);
    let saved = checked_directory(&staged, backup, false)?;
    if directory_identity(&saved)? != identity {
        bail!("The saved directory changed");
    }
    match fs::symlink_metadata(&alias) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            rename_at(
                backup,
                OsStr::new(ORIGINAL),
                parent,
                name,
                libc::RENAME_NOREPLACE,
            )?;
        }
        Err(error) => return Err(error.into()),
        Ok(_) => {
            if owned_link(&alias)? != target {
                bail!("The access link changed");
            }
            rename_at(
                backup,
                OsStr::new(ORIGINAL),
                parent,
                name,
                libc::RENAME_EXCHANGE,
            )?;
            if owned_link(&staged).ok().as_deref() != Some(target) {
                if open_directory(&alias)
                    .and_then(|file| directory_identity(&file))
                    .ok()
                    == Some(identity)
                {
                    rename_at(
                        backup,
                        OsStr::new(ORIGINAL),
                        parent,
                        name,
                        libc::RENAME_EXCHANGE,
                    )?;
                }
                bail!("The access link changed during restoration");
            }
            fs::remove_file(&staged)?;
        }
    }
    parent.sync_all()?;
    backup.sync_all()?;
    Ok(())
}

pub fn retire(access: &AccessPath) -> Result<()> {
    hide(access)?;
    let expected = internal(access)?;
    let name = access
        .path
        .file_name()
        .context("Missing access link filename")?;
    let directory = host::private_parent(&access.path)?;
    let alias = host::descriptor_path(&directory).join(name);
    if let Some(identity) = access.original_directory {
        let backup_name = backup_name(&access.id);
        let backup_path = host::descriptor_path(&directory).join(&backup_name);
        let recovery = access.path.with_file_name(&backup_name).join(ORIGINAL);
        (|| {
            let backup = checked_directory(&backup_path, &directory, false)?;
            restore_directory(&directory, name, &backup, &expected, identity)?;
            fs::remove_dir(&backup_path)?;
            Result::<()>::Ok(())
        })()
        .with_context(|| {
            format!(
                "Could not finish restoring the original access directory. Inspect {} and {}",
                access.path.display(),
                recovery.display()
            )
        })?;
    } else {
        match fs::symlink_metadata(&alias) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => {
                if owned_link(&alias)? != expected {
                    bail!("Access link changed; the existing path was left untouched");
                }
                fs::remove_file(&alias)?;
            }
        }
    }
    let (link, slot) = anchor(access)?;
    if owned_link(&link)? == Path::new(LOCKED) {
        fs::remove_file(&link)?;
        let _ = fs::remove_dir(expected.parent().context("Missing access directory")?);
    }
    drop(slot);
    directory.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_staging_directory_and_file_have_private_modes() {
        let root = tempfile::tempdir().unwrap();
        let slot = host::private_tempdir(root.path(), "entry-").unwrap();
        let file = host::private_tempfile(slot.path(), "secret-").unwrap();
        assert_eq!(fs::metadata(slot.path()).unwrap().mode() & 0o777, 0o700);
        assert_eq!(file.as_file().metadata().unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_private_replacement_slot_does_not_inherit_the_managed_identity() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let id = "entry-abc123";
        let original = fixture.path().join("original-slot");
        fs::DirBuilder::new().mode(0o700).create(&original)?;
        let replacement = fixture.path().join(id);
        fs::DirBuilder::new().mode(0o700).create(&replacement)?;
        let foreign = fixture.path().join("foreign");
        fs::create_dir(&foreign)?;
        let current = replacement.join("current");
        symlink(&foreign, &current)?;
        let access = AccessPath {
            path: fixture.path().join("access"),
            id: id.into(),
            original_directory: None,
            slot_identity: Some(directory_identity(&File::open(original)?)?),
        };
        let root = File::open(fixture.path())?;
        let error = open_slot(&root, &access, &current).unwrap_err();
        assert!(error.to_string().contains("recorded directory identity"));
        assert_eq!(fs::read_link(current)?, foreign);
        Ok(())
    }

    #[test]
    fn recovery_refuses_unproven_or_nonlocked_slots_without_chmod() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("entry-abc123");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let file = File::open(&path).unwrap();
        let identity = directory_identity(&file).unwrap();
        let link = path.join("current");
        symlink(LOCKED, &link).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o775))
            .unwrap();
        assert!(recover_slot(&file, &path, &path, identity, 0o775, || bail!(
            "The configured alias does not match"
        ))
        .is_err());
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o775);
        fs::write(path.join("unexpected"), b"keep").unwrap();
        assert!(recover_slot(&file, &path, &path, identity, 0o775, || Ok(())).is_err());
        assert_eq!(fs::read(path.join("unexpected")).unwrap(), b"keep");
        fs::remove_file(path.join("unexpected")).unwrap();
        fs::remove_file(&link).unwrap();
        symlink("/tmp/unverified-mount", &link).unwrap();
        assert!(recover_slot(&file, &path, &path, identity, 0o775, || Ok(())).is_err());
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o775);
        assert_eq!(
            fs::read_link(link).unwrap(),
            Path::new("/tmp/unverified-mount")
        );
    }

    #[test]
    fn adopted_access_directory_survives_repair_publish_and_lock() {
        let fixture = host::private_tempdir(&std::env::temp_dir(), ".access-test-").unwrap();
        let parent = File::open(fixture.path()).unwrap();
        let slot = host::private_tempdir(fixture.path(), "entry-").unwrap();
        let slot_dir = File::open(slot.path()).unwrap();
        let slot_identity = directory_identity(&slot_dir).unwrap();
        let link = slot.path().join("current");
        symlink(LOCKED, &link).unwrap();
        let original = fixture.path().join("access");
        fs::DirBuilder::new().mode(0o700).create(&original).unwrap();
        let original_identity = directory_identity(&File::open(&original).unwrap()).unwrap();
        let backup = host::private_tempdir(fixture.path(), ".original-").unwrap();
        let backup_dir = File::open(backup.path()).unwrap();
        replace_directory(
            &parent,
            OsStr::new("access"),
            &backup_dir,
            &link,
            original_identity,
        )
        .unwrap();
        slot_dir
            .set_permissions(fs::Permissions::from_mode(0o775))
            .unwrap();

        recover_slot(
            &slot_dir,
            slot.path(),
            slot.path(),
            slot_identity,
            0o775,
            || {
                verify_alias(&original, &original, &link)?;
                let saved = checked_directory(&backup.path().join(ORIGINAL), &backup_dir, false)?;
                if directory_identity(&saved)? != original_identity {
                    bail!("Unexpected original directory identity");
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(slot_dir.metadata().unwrap().mode() & 0o7777, 0o700);
        assert!(fs::write(original.join("data"), b"blocked").is_err());

        let mount = host::private_tempdir(fixture.path(), ".emulated-mount-").unwrap();
        let device = fs::metadata(mount.path()).unwrap().dev();
        assert!(publish_link(&link, mount.path(), device.wrapping_add(1)).is_err());
        assert_eq!(fs::read_link(&link).unwrap(), Path::new(LOCKED));
        publish_link(&link, mount.path(), device).unwrap();
        fs::write(original.join("data"), b"via access link").unwrap();
        assert_eq!(
            fs::read(mount.path().join("data")).unwrap(),
            b"via access link"
        );
        set_target(&link, Path::new(LOCKED)).unwrap();
        assert!(fs::write(original.join("plaintext"), b"blocked again").is_err());
        restore_directory(
            &parent,
            OsStr::new("access"),
            &backup_dir,
            &link,
            original_identity,
        )
        .unwrap();
        assert_eq!(
            directory_identity(&File::open(&original).unwrap()).unwrap(),
            original_identity
        );
        assert!(fs::read_dir(original).unwrap().next().is_none());
    }

    #[test]
    #[ignore = "requires an isolated XDG_CONFIG_HOME in a trusted directory"]
    fn isolated_managed_access_path_lifecycle() -> Result<()> {
        let fixture = std::env::var_os("LUKSFERATU_TEST_FIXTURE")
            .map(PathBuf::from)
            .context("Set LUKSFERATU_TEST_FIXTURE to a fresh private test directory")?;
        let base = config::xdg_base()?;
        if base != fixture.join("config") {
            bail!("The configuration path must be inside the test fixture");
        }
        fs::DirBuilder::new().mode(0o700).create(&base)?;
        config::Config::default().save()?;
        assert_eq!(fs::metadata(config::directory()?)?.mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(config::directory()?.join("config.json"))?.mode() & 0o777,
            0o600
        );
        crate::autostart::set_enabled(true)?;
        assert!(crate::autostart::status()?);
        let autostart = base.join("autostart");
        assert_eq!(fs::metadata(&autostart)?.mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(autostart.join("io.github.h0ek.Luksferatu.desktop"))?.mode() & 0o777,
            0o600
        );
        crate::autostart::set_enabled(false)?;
        let original = base.join("access");
        let mount = base.join("simulated-mount");
        fs::DirBuilder::new().mode(0o700).create(&original)?;
        fs::DirBuilder::new().mode(0o700).create(&mount)?;
        let identity = directory_identity(&File::open(&original)?)?;
        let destination = prepare(&original)?;
        assert!(destination.replaces_directory());
        let mut access = create(destination)?;
        let link = internal(&access)?;
        let slot = link.parent().unwrap();
        assert_eq!(fs::metadata(slot)?.mode() & 0o7777, 0o700);
        assert_eq!(fs::metadata(root()?)?.mode() & 0o7777, 0o700);
        assert!(fs::write(original.join("data"), b"blocked").is_err());

        assert!(access.slot_identity.take().is_some());
        let profile = config::Profile {
            name: "Disposable fixture".into(),
            path: base.join("missing.img"),
            read_only: false,
            identity: Some(FileIdentity::from_parts(7, 42)),
            header_backup: None,
            recovery_only: false,
            access_path: Some(access.clone()),
        };
        let mut settings = config::Config::default();
        settings.profiles.push(profile);
        settings.save()?;
        fs::set_permissions(slot, fs::Permissions::from_mode(0o775))?;
        let saved = config::Config::load()?;
        let (states, warnings) = crate::backend::statuses_with_access(&saved.profiles);
        assert_eq!(states, vec![crate::backend::State::Missing]);
        assert_eq!(warnings, vec![None]);
        assert_eq!(fs::metadata(slot)?.mode() & 0o7777, 0o700);
        assert_eq!(fs::read_link(&link)?, Path::new(LOCKED));
        assert_eq!(
            directory_identity(&File::open(
                original
                    .with_file_name(backup_name(&access.id))
                    .join(ORIGINAL)
            )?)?,
            identity
        );

        let device = fs::metadata(&mount)?.dev();
        assert!(publish(&access, &mount, device.wrapping_add(1)).is_err());
        assert!(fs::write(original.join("data"), b"still blocked").is_err());
        publish(&access, &mount, device)?;
        fs::write(original.join("data"), b"through verified access")?;
        assert_eq!(fs::read(mount.join("data"))?, b"through verified access");
        hide_and_check(&access)?;
        assert!(fs::write(original.join("plaintext"), b"blocked again").is_err());
        retire(&access)?;
        assert_eq!(directory_identity(&File::open(&original)?)?, identity);
        assert!(fs::read_dir(original)?.next().is_none());
        assert!(!slot.exists());
        Ok(())
    }

    #[test]
    fn only_managed_links_are_retargeted() {
        let directory = tempfile::tempdir().unwrap();
        let link = directory.path().join("current");
        fs::write(&link, b"preserve").unwrap();
        assert!(set_target(&link, Path::new(LOCKED)).is_err());
        assert_eq!(fs::read(&link).unwrap().as_slice(), b"preserve");
        fs::remove_file(&link).unwrap();
        symlink(LOCKED, &link).unwrap();
        assert!(fs::metadata(&link).is_err());
        set_target(&link, directory.path()).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), directory.path());
        set_target(&link, Path::new(LOCKED)).unwrap();
        assert!(fs::metadata(&link).is_err());
    }

    #[test]
    fn managed_identifiers_cannot_escape_their_directory() {
        assert!(valid_id("entry-abcd1234"));
        for value in [
            "../entry-a",
            "entry-../example",
            "entry-/other",
            "entry-",
            "/tmp/test",
        ] {
            assert!(!valid_id(value));
        }
    }

    #[test]
    fn replacing_an_empty_directory_preserves_and_restores_its_inode() {
        let parent = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir_in(parent.path()).unwrap();
        let alias = parent.path().join("access");
        fs::DirBuilder::new().mode(0o700).create(&alias).unwrap();
        let original = open_directory(&alias).unwrap();
        let identity = directory_identity(&original).unwrap();
        let parent = File::open(parent.path()).unwrap();
        let backup = File::open(backup.path()).unwrap();
        let target = Path::new("/test/managed/current");
        replace_directory(&parent, OsStr::new("access"), &backup, target, identity).unwrap();
        assert_eq!(fs::read_link(&alias).unwrap(), target);
        fs::write(host::descriptor_path(&original).join("retained"), b"keep").unwrap();
        restore_directory(&parent, OsStr::new("access"), &backup, target, identity).unwrap();
        assert_eq!(
            directory_identity(&File::open(&alias).unwrap()).unwrap(),
            identity
        );
        assert_eq!(fs::read(alias.join("retained")).unwrap(), b"keep");
    }

    #[test]
    fn directory_replacement_rejects_changes_after_confirmation() {
        let root = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir_in(root.path()).unwrap();
        let backup = File::open(backup.path()).unwrap();
        let alias = root.path().join("access");
        fs::DirBuilder::new().mode(0o700).create(&alias).unwrap();
        let original = File::open(&alias).unwrap();
        let identity = directory_identity(&original).unwrap();
        let parent = File::open(root.path()).unwrap();
        let target = Path::new("/test/managed/current");
        fs::write(alias.join("data"), b"keep").unwrap();
        assert!(
            replace_directory(&parent, OsStr::new("access"), &backup, target, identity).is_err()
        );
        assert_eq!(fs::read(alias.join("data")).unwrap(), b"keep");
        fs::rename(&alias, root.path().join("old")).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&alias).unwrap();
        assert!(
            replace_directory(&parent, OsStr::new("access"), &backup, target, identity).is_err()
        );
        assert!(alias.is_dir());
        assert_eq!(fs::read(root.path().join("old/data")).unwrap(), b"keep");
        fs::remove_dir(&alias).unwrap();
        symlink(root.path().join("old"), &alias).unwrap();
        assert!(
            replace_directory(&parent, OsStr::new("access"), &backup, target, identity).is_err()
        );
        assert_eq!(fs::read_link(&alias).unwrap(), root.path().join("old"));
    }

    #[test]
    fn directory_restoration_preserves_a_foreign_replacement() {
        let root = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir_in(root.path()).unwrap();
        let saved = backup.path().join(ORIGINAL);
        fs::DirBuilder::new().mode(0o700).create(&saved).unwrap();
        let identity = directory_identity(&File::open(&saved).unwrap()).unwrap();
        let alias = root.path().join("access");
        fs::write(&alias, b"preserve").unwrap();
        let parent = File::open(root.path()).unwrap();
        let backup = File::open(backup.path()).unwrap();
        let target = Path::new("/test/managed/current");
        assert!(
            restore_directory(&parent, OsStr::new("access"), &backup, target, identity).is_err()
        );
        assert_eq!(fs::read(&alias).unwrap(), b"preserve");
        assert!(saved.is_dir());
        fs::remove_file(&alias).unwrap();
        restore_directory(&parent, OsStr::new("access"), &backup, target, identity).unwrap();
        assert!(alias.is_dir());
    }

    #[test]
    fn access_directories_must_share_the_parents_mount() {
        let directory = host::private_tempdir(&std::env::temp_dir(), ".mount-test-").unwrap();
        let other_mount = File::open("/proc").unwrap();
        let error = checked_directory(directory.path(), &other_mount, true).unwrap_err();
        assert!(error.to_string().contains("mount point"));
    }
}
