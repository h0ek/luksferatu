use anyhow::{bail, Context, Result};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

const MAX_BYTES: u64 = 64 * 1024;
const GENERATED_BYTES: usize = 64;

fn random_bytes() -> Result<Zeroizing<[u8; GENERATED_BYTES]>> {
    let mut key = Zeroizing::new([0u8; GENERATED_BYTES]);
    let mut written = 0;
    while written < GENERATED_BYTES {
        let remaining = &mut key[written..];
        let count = unsafe { libc::getrandom(remaining.as_mut_ptr().cast(), remaining.len(), 0) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("Operating system random number generation failed");
        }
        if count == 0 {
            bail!("Operating system returned no random bytes");
        }
        written += count as usize;
    }
    Ok(key)
}

fn generate_in(directory: &File, filename: &std::ffi::OsStr) -> Result<Option<String>> {
    let bytes = random_bytes()?;
    let parent = crate::host::descriptor_path(directory);
    let mut temporary = crate::host::private_tempfile(&parent, ".luksferatu-key-")?;
    temporary
        .as_file()
        .set_permissions(Permissions::from_mode(0o600))?;
    temporary.write_all(&bytes[..])?;
    temporary.as_file().sync_all()?;
    let file = temporary
        .persist_noclobber(parent.join(filename))
        .context("Could not save new keyfile. Existing files are never overwritten.")?;
    if file.metadata()?.nlink() != 1 {
        return Ok(Some("The keyfile was created but its link count is unexpected. Do not use it; choose a different filename.".into()));
    }
    match directory.sync_all() {
        Ok(()) => Ok(None),
        Err(error) => Ok(Some(format!("The keyfile was created, but directory synchronization failed: {error}. Do not rely on it until its location is durable."))),
    }
}

pub fn generate(path: &Path) -> Result<Option<String>> {
    let name = path
        .file_name()
        .context("Select a filename for the new keyfile")?;
    let directory = crate::host::private_parent(path)?;
    generate_in(&directory, name)
}

fn fingerprint(metadata: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_absolute() {
        bail!("Select an absolute keyfile path.");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .context("Cannot open the selected keyfile.")?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!("The keyfile must be a regular, user-owned file accessible only to its owner. Links and shared files are not accepted.");
    }
    let size = metadata.len();
    if size == 0 || size > MAX_BYTES {
        bail!("The keyfile must contain between 1 byte and 64 KiB.");
    }
    let before = fingerprint(&metadata);
    let mut bytes = Zeroizing::new(vec![0u8; size as usize]);
    file.read_exact(&mut bytes)
        .context("Cannot read the complete keyfile.")?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(&mut extra[..])? != 0 || fingerprint(&file.metadata()?) != before {
        bail!("The keyfile changed while it was being read.");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn generates_private_binary_keys_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let parent = File::open(directory.path()).unwrap();
        let name = std::ffi::OsStr::new("one.key");
        assert!(generate_in(&parent, name).unwrap().is_none());
        let target = directory.path().join(name);
        let first = read(&target).unwrap();
        assert_eq!(first.len(), GENERATED_BYTES);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);
        assert!(generate_in(&parent, name).is_err());
        assert_eq!(&*read(&target).unwrap(), &*first);
        assert!(generate_in(&parent, std::ffi::OsStr::new("two.key"))
            .unwrap()
            .is_none());
        assert_ne!(&*first, &*read(&directory.path().join("two.key")).unwrap());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn reads_binary_keyfile_without_modifying_bytes() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&[0, 255, 10, 128, 0]).unwrap();
        assert_eq!(&*read(file.path()).unwrap(), &[0, 255, 10, 128, 0]);
    }

    #[test]
    fn rejects_empty_shared_linked_and_oversized_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        assert!(read(&path).is_err());
        file.set_len(65537).unwrap();
        assert!(read(&path).is_err());
        file.set_len(32).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read(&link).is_err());
    }
}
