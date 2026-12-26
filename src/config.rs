use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    device: u64,
    inode: u64,
}

impl FileIdentity {
    pub(crate) fn from_parts(device: u64, inode: u64) -> Self {
        Self { device, inode }
    }
    pub fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() {
            bail!("The image is not a regular file");
        }
        Ok(Self::from_metadata(&metadata))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeaderBackup {
    pub path: PathBuf,
    pub created_at: Option<u64>,
    pub checked_at: Option<u64>,
    pub needs_refresh: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPath {
    pub path: PathBuf,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_directory: Option<FileIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_identity: Option<FileIdentity>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub path: PathBuf,
    pub read_only: bool,
    #[serde(default)]
    pub identity: Option<FileIdentity>,
    #[serde(default)]
    pub header_backup: Option<HeaderBackup>,
    #[serde(default)]
    pub recovery_only: bool,
    #[serde(default)]
    pub access_path: Option<AccessPath>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub auto_lock: bool,
    pub auto_lock_minutes: u32,
    pub lock_on_screen: bool,
    pub lock_on_sleep: bool,
    pub tray: bool,
    pub close_to_tray: bool,
    pub minimize_to_tray: bool,
    pub start_hidden: bool,
}

impl Settings {
    pub fn lock_minutes(&self) -> u32 {
        self.auto_lock_minutes.clamp(1, 1440)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock: false,
            auto_lock_minutes: 15,
            lock_on_screen: false,
            lock_on_sleep: false,
            tray: true,
            close_to_tray: false,
            minimize_to_tray: false,
            start_hidden: false,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub profiles: Vec<Profile>,
    pub settings: Settings,
}

pub(crate) fn xdg_base() -> Result<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        })
        .context("No configuration directory available")
}

fn path() -> Result<PathBuf> {
    config_path(&xdg_base()?)
}

pub(crate) fn directory() -> Result<PathBuf> {
    Ok(path()?
        .parent()
        .context("Invalid configuration path")?
        .to_path_buf())
}

fn config_path(base: &Path) -> Result<PathBuf> {
    let legacy = base.join("secure-container");
    let current = base.join("luksferatu");
    fn exists(path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    match (exists(&legacy)?, exists(&current)?) {
        (true, true) => bail!("Both legacy and Luksferatu configuration directories exist. Resolve them before continuing."),
        (true, false) => Ok(legacy.join("config.json")),
        (false, _) => Ok(current.join("config.json")),
    }
}

const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

fn private_directory(metadata: &fs::Metadata) -> Result<()> {
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        bail!("The configuration directory must be user-owned, not linked and not writable by other users.");
    }
    Ok(())
}

fn private_config(metadata: &fs::Metadata) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        bail!("The configuration must be a private user-owned regular file (mode 0600), without links.");
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        bail!("The configuration exceeds its size limit.");
    }
    Ok(())
}

pub enum SaveOutcome {
    Synced,
    DurabilityUnconfirmed(std::io::Error),
}

impl Config {
    pub fn load() -> Result<Self> {
        Self::load_from(&path()?)
    }

    pub fn remove_profile(&mut self, profile: &Profile) -> Option<Profile> {
        let index = self
            .profiles
            .iter()
            .position(|entry| entry.path == profile.path && entry.identity == profile.identity)?;
        Some(self.profiles.remove(index))
    }

    fn validate(&self) -> Result<()> {
        let mut paths = HashSet::new();
        let mut identities = HashSet::new();
        let mut access_paths = HashSet::new();
        let mut access_ids = HashSet::new();
        for profile in &self.profiles {
            if !profile.path.is_absolute()
                || profile.name.trim().is_empty()
                || !paths.insert(&profile.path)
            {
                bail!("The configuration contains an invalid or duplicate container entry.");
            }
            if let Some(identity) = profile.identity {
                if !identities.insert(identity) {
                    bail!("The configuration contains duplicate container identities.");
                }
            } else if profile.recovery_only {
                bail!("An incomplete tracked entry is missing its identity.");
            }
            if let Some(access) = &profile.access_path {
                if profile.recovery_only
                    || profile.identity.is_none()
                    || !access.path.is_absolute()
                    || !crate::access::valid_id(&access.id)
                    || !access_paths.insert(&access.path)
                    || !access_ids.insert(&access.id)
                    || self.profiles.iter().any(|entry| entry.path == access.path)
                {
                    bail!("The configuration contains an invalid or duplicate access path.");
                }
            }
            if profile
                .header_backup
                .as_ref()
                .is_some_and(|backup| !backup.path.is_absolute())
            {
                bail!("The configuration contains a relative header backup path.");
            }
        }
        Ok(())
    }

    fn load_from(path: &Path) -> Result<Self> {
        let directory = path.parent().context("Invalid configuration path")?;
        match fs::symlink_metadata(directory) {
            Ok(metadata) => private_directory(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => return Err(error.into()),
        }
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => return Err(error.into()),
        };
        private_config(&file.metadata()?)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            bail!("The configuration exceeds its size limit.");
        }
        let config: Self = serde_json::from_slice(&bytes).context("Invalid configuration")?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self) -> Result<SaveOutcome> {
        self.save_to(&path()?)
    }

    fn save_to(&self, path: &Path) -> Result<SaveOutcome> {
        self.validate()?;
        let directory = path.parent().context("Invalid configuration path")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        private_directory(&fs::symlink_metadata(directory)?)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => private_config(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() as u64 >= MAX_CONFIG_BYTES {
            bail!("The configuration exceeds its size limit.");
        }
        let mut file = crate::host::private_tempfile(directory, ".tmp")?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        match File::open(directory).and_then(|directory| directory.sync_all()) {
            Ok(()) => Ok(SaveOutcome::Synced),
            Err(error) => Ok(SaveOutcome::DurabilityUnconfirmed(error)),
        }
    }
}

pub fn regular_file(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("The image path must be absolute");
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.file_type().is_block_device()
    {
        bail!("Select a regular container file, not a link or device");
    }
    Ok(fs::canonicalize(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_path_preserves_legacy_profiles() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            config_path(root.path()).unwrap(),
            root.path().join("luksferatu/config.json")
        );
        fs::create_dir(root.path().join("secure-container")).unwrap();
        assert_eq!(
            config_path(root.path()).unwrap(),
            root.path().join("secure-container/config.json")
        );
        fs::create_dir(root.path().join("luksferatu")).unwrap();
        assert!(config_path(root.path()).is_err());
    }

    #[test]
    fn obsolete_update_settings_do_not_change_lock_or_tray_settings() {
        let defaults = Settings::default();
        assert!(!defaults.auto_lock && !defaults.lock_on_screen && !defaults.lock_on_sleep);
        assert_eq!(defaults.lock_minutes(), 15);
        let settings: Settings = serde_json::from_str(
            r#"{"check_updates":true,"check_updates_on_startup":true,"tray":false,"auto_lock":true,"auto_lock_minutes":30}"#,
        )
        .unwrap();
        assert!(!settings.tray);
        assert!(settings.auto_lock);
        assert_eq!(settings.lock_minutes(), 30);
        assert!(!settings.lock_on_screen && !settings.lock_on_sleep);
        let saved = serde_json::to_value(settings).unwrap();
        assert!(saved.get("check_updates").is_none());
        assert!(saved.get("check_updates_on_startup").is_none());
    }

    #[test]
    fn legacy_profile_has_no_identity() {
        let profile: Profile =
            serde_json::from_str(r#"{"name":"old","path":"/tmp/old.img","read_only":false}"#)
                .unwrap();
        assert!(profile.identity.is_none());
        assert!(profile.header_backup.is_none());
        assert!(!profile.recovery_only);
        assert!(profile.access_path.is_none());
    }

    #[test]
    fn expansion_tracking_is_persisted() {
        let json = r#"{"name":"Incomplete expansion","path":"/tmp/expanded.img","read_only":false,"recovery_only":true}"#;
        let profile: Profile = serde_json::from_str(json).unwrap();
        assert!(profile.recovery_only);
        let restored: Profile =
            serde_json::from_str(&serde_json::to_string(&profile).unwrap()).unwrap();
        assert!(restored.recovery_only);
    }

    #[test]
    fn backup_record_preserves_historical_status() {
        let json = r#"{"name":"new","path":"/tmp/test.img","read_only":false,"header_backup":{"path":"/tmp/header.backup","created_at":100,"checked_at":null,"needs_refresh":true}}"#;
        let profile: Profile = serde_json::from_str(json).unwrap();
        let data = serde_json::to_string(&profile).unwrap();
        let restored: Profile = serde_json::from_str(&data).unwrap();
        let record = restored.header_backup.unwrap();
        assert_eq!(record.created_at, Some(100));
        assert_eq!(record.checked_at, None);
        assert!(record.needs_refresh);
    }

    #[test]
    fn configuration_roundtrip_is_private_and_bounded() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("settings").join("config.json");
        assert!(Config::load_from(&path).unwrap().profiles.is_empty());
        Config::default().save_to(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        assert!(Config::load_from(&path).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load_from(&path).is_err());
        assert!(Config::default().save_to(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_CONFIG_BYTES + 1)
            .unwrap();
        assert!(Config::load_from(&path).is_err());
    }

    #[test]
    fn configuration_does_not_follow_links() {
        let root = crate::host::private_tempdir(&std::env::temp_dir(), ".config-test-").unwrap();
        let original = root.path().join("original.json");
        let alias = root.path().join("config.json");
        Config::default().save_to(&original).unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        assert!(Config::load_from(&alias).is_err());
        assert!(Config::default().save_to(&alias).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&original, &alias).unwrap();
        assert!(Config::load_from(&alias).is_err());
        assert!(Config::default().save_to(&alias).is_err());
        assert!(fs::symlink_metadata(&alias).unwrap().is_file());
    }

    #[test]
    fn configuration_rejects_duplicate_and_invalid_profiles() {
        let json = r#"{"profiles":[{"name":"one","path":"/tmp/test.img","read_only":false},{"name":"two","path":"/tmp/test.img","read_only":false}]}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_err());
        let json = r#"{"profiles":[{"name":"one","path":"relative.img","read_only":false}]}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_err());
        let json = r#"{"profiles":[{"name":"one","path":"/tmp/test.img","read_only":false}]}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn removing_an_unavailable_profile_updates_only_configuration() {
        let directory =
            crate::host::private_tempdir(&std::env::temp_dir(), ".config-test-").unwrap();
        let config_path = directory.path().join("config.json");
        let image = directory.path().join("missing.img");
        let profile = Profile {
            name: "Missing image".into(),
            path: image.clone(),
            read_only: false,
            identity: Some(FileIdentity::from_parts(7, 42)),
            header_backup: None,
            recovery_only: false,
            access_path: None,
        };
        let mut config = Config::default();
        config.profiles.push(profile.clone());
        config.save_to(&config_path).unwrap();
        let mut config = Config::load_from(&config_path).unwrap();
        assert!(config.remove_profile(&profile).is_some());
        config.save_to(&config_path).unwrap();
        assert!(Config::load_from(&config_path).unwrap().profiles.is_empty());
        assert!(!image.exists());

        fs::write(&image, b"replacement image").unwrap();
        config.profiles.push(profile.clone());
        assert!(config.remove_profile(&profile).is_some());
        config.save_to(&config_path).unwrap();
        assert_eq!(fs::read(image).unwrap(), b"replacement image");
    }

    #[test]
    fn identity_rejects_replaced_files_and_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("test.img");
        let alias = directory.path().join("alias.img");
        let replacement = directory.path().join("replacement.img");
        fs::write(&image, b"old").unwrap();
        fs::hard_link(&image, &alias).unwrap();
        let original = FileIdentity::read(&image).unwrap();
        assert_eq!(FileIdentity::read(&alias).unwrap(), original);
        fs::write(&replacement, b"new").unwrap();
        fs::rename(&replacement, &image).unwrap();
        assert_ne!(FileIdentity::read(&image).unwrap(), original);
        let link = directory.path().join("link.img");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        assert!(regular_file(&link).is_err());
    }
}
