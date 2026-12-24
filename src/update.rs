use crate::host::{
    check_private_directory as check_directory, descriptor_path, private_parent as trusted_parent,
};
use anyhow::{bail, Context, Result};
use semver::Version;
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

pub const RELEASES: &str = "https://github.com/h0ek/luksferatu/releases";
const API: &str = "https://api.github.com/repos/h0ek/luksferatu/releases/latest";
const ALLOW_IN_APP_INSTALLATION: bool = false;

fn require_installation_enabled() -> Result<()> {
    if !ALLOW_IN_APP_INSTALLATION {
        bail!(
            "In-app update installation is temporarily disabled. Use a verified release instead."
        );
    }
    Ok(())
}

const MAX_IMAGE: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Available {
    pub version: String,
    pub signed_assets: bool,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

fn stable_tag(tag: &str) -> Result<Version> {
    let raw = tag
        .strip_prefix('v')
        .context("Release tag must begin with v")?;
    let version = Version::parse(raw).context("Invalid release version")?;
    if !version.pre.is_empty() || !version.build.is_empty() || format!("v{version}") != tag {
        bail!("Release tag is not a canonical stable version");
    }
    Ok(version)
}

fn newer_version(current: &str, tag: &str) -> Result<Option<String>> {
    let latest = stable_tag(tag)?;
    let current = Version::parse(current)?;
    Ok((latest > current).then(|| latest.to_string()))
}

fn asset_name(version: &str) -> String {
    format!("luksferatu-v{version}-x86_64.AppImage")
}

fn has_assets(release: &Release, version: &str) -> bool {
    [
        asset_name(version),
        "SHA256SUMS".into(),
        "SHA256SUMS.minisig".into(),
    ]
    .iter()
    .all(|name| {
        release
            .assets
            .iter()
            .filter(|asset| &asset.name == name)
            .count()
            == 1
    })
}

pub fn check() -> Result<Option<Available>> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .redirects(0)
        .build();
    let result = agent
        .get(API)
        .set(
            "User-Agent",
            concat!("luksferatu/", env!("CARGO_PKG_VERSION")),
        )
        .set("Accept", "application/vnd.github+json")
        .call();
    let response = match result {
        Err(ureq::Error::Status(404, _)) => bail!("No public release found"),
        other => other?,
    };
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        bail!("Release metadata is too large");
    }
    let release: Release = serde_json::from_slice(&bytes)?;
    if release.draft || release.prerelease {
        return Ok(None);
    }
    Ok(
        newer_version(env!("CARGO_PKG_VERSION"), &release.tag_name)?.map(|version| {
            let signed_assets = has_assets(&release, &version);
            Available {
                version,
                signed_assets,
            }
        }),
    )
}

fn public_key() -> Result<&'static str> {
    let key = option_env!("LUKSFERATU_RELEASE_PUBLIC_KEY")
        .unwrap_or("")
        .trim();
    if key.len() != 56
        || !key.starts_with("RW")
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        bail!("This build has no pinned Ed25519 release-signing key");
    }
    Ok(key)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    device: u64,
    inode: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    mode: u32,
}

impl Fingerprint {
    fn new(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            mode: metadata.mode(),
        }
    }
}

fn appimage_magic(file: &mut File) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 11];
    file.read_exact(&mut magic)?;
    if &magic[..4] != b"\x7fELF" || magic[4] != 2 || magic[5] != 1 || &magic[8..11] != b"AI\x02" {
        bail!("Not an x86_64 type-2 AppImage");
    }
    file.seek(SeekFrom::Start(18))?;
    let mut machine = [0u8; 2];
    file.read_exact(&mut machine)?;
    if u16::from_le_bytes(machine) != 62 {
        bail!("Unsupported AppImage architecture");
    }
    Ok(())
}

fn inspect_image(path: &Path, directory: &File, expected_links: u64) -> Result<Fingerprint> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("Unsupported AppImage filename")?;
    let version = name
        .strip_prefix("luksferatu-v")
        .and_then(|name| name.strip_suffix("-x86_64.AppImage"))
        .context("This is not a directly managed Luksferatu AppImage filename")?;
    stable_tag(&format!("v{version}"))?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(descriptor_path(directory).join(name))?;
    let user = unsafe { libc::geteuid() };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != user
        || metadata.nlink() != expected_links
        || metadata.mode() & 0o7022 != 0
        || metadata.mode() & 0o100 == 0
    {
        bail!("The running AppImage is not a privately owned executable regular file");
    }
    appimage_magic(&mut file)?;
    Ok(Fingerprint::new(&metadata))
}

fn running_image() -> Result<PathBuf> {
    if !cfg!(target_arch = "x86_64") {
        bail!("Only x86_64 AppImages are supported");
    }
    if std::env::var_os("LUKSFERATU_APPIMAGE_BUNDLE").is_none() {
        bail!("This is not a Luksferatu AppImage build");
    }
    let path = PathBuf::from(std::env::var_os("APPIMAGE").context("No running AppImage found")?);
    let directory = trusted_parent(&path)?;
    inspect_image(&path, &directory, 1)?;
    Ok(path)
}

pub fn install_available(release: &Available) -> bool {
    ALLOW_IN_APP_INSTALLATION
        && release.signed_assets
        && public_key().is_ok()
        && running_image().is_ok()
}

fn download(asset: &str, version: &str, target: &Path, max: u64) -> Result<()> {
    if ![
        asset_name(version).as_str(),
        "SHA256SUMS",
        "SHA256SUMS.minisig",
    ]
    .contains(&asset)
    {
        bail!("Unsupported release asset");
    }
    stable_tag(&format!("v{version}"))?;
    let url = format!("{RELEASES}/download/v{version}/{asset}");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(240))
        .redirects(5)
        .build();
    let response = agent
        .get(&url)
        .set(
            "User-Agent",
            concat!("luksferatu/", env!("CARGO_PKG_VERSION")),
        )
        .call()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)?;
    let size = std::io::copy(&mut response.into_reader().take(max + 1), &mut file)?;
    if size == 0 || size > max {
        bail!("Invalid or oversized release asset");
    }
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn manifest_digest(manifest: &str, expected: &str) -> Result<String> {
    let mut lines = manifest.lines();
    let line = lines
        .next()
        .context("The signed checksum manifest is empty")?;
    let (hash, filename) = line
        .split_once("  ")
        .context("Invalid signed checksum manifest")?;
    if filename != expected
        || hash.len() != 64
        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        || lines.next().is_some()
    {
        bail!("The signed manifest must contain exactly one checksum for the expected AppImage");
    }
    Ok(hash.to_ascii_lowercase())
}

fn verify_manifest(manifest: &Path, signature: &Path) -> Result<()> {
    let minisign =
        crate::host::system_tool("minisign").context("Install the host minisign package.")?;
    let status = crate::host::system_command(&minisign)
        .arg("-V")
        .arg("-m")
        .arg(manifest)
        .arg("-x")
        .arg(signature)
        .arg("-P")
        .arg(public_key()?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Start minisign; install the host minisign package")?;
    if !status.success() {
        bail!("Release signature verification failed");
    }
    Ok(())
}

fn sha256(file: &File) -> Result<String> {
    let mut file = file.try_clone()?;
    file.seek(SeekFrom::Start(0))?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o7022 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_IMAGE
    {
        bail!("The staged AppImage is not a private regular file of the expected size");
    }
    let sha256sum =
        crate::host::system_tool("sha256sum").context("Install the host GNU coreutils package.")?;
    let output = crate::host::system_command(&sha256sum)
        .stdin(Stdio::from(file))
        .output()
        .context("Start host sha256sum")?;
    if !output.status.success() {
        bail!("SHA-256 calculation failed");
    }
    let text = String::from_utf8(output.stdout)?;
    let digest = text
        .split_whitespace()
        .next()
        .context("Missing SHA-256 digest")?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid SHA-256 digest");
    }
    Ok(digest.to_ascii_lowercase())
}

pub struct PreparedUpdate {
    image: PathBuf,
    fingerprint: Fingerprint,
    staging: tempfile::TempDir,
    checksum: String,
    candidate: File,
    directory: File,
}

pub fn prepare(release: Available) -> Result<PreparedUpdate> {
    require_installation_enabled()?;
    if !release.signed_assets
        || newer_version(env!("CARGO_PKG_VERSION"), &format!("v{}", release.version))?.is_none()
    {
        bail!("No newer signed AppImage release is available");
    }
    public_key()?;
    let image = running_image()?;
    let directory = trusted_parent(&image)?;
    let fingerprint = inspect_image(&image, &directory, 1)?;
    let staging =
        crate::host::private_tempdir(&descriptor_path(&directory), ".luksferatu-update-")?;
    let manifest = staging.path().join("SHA256SUMS");
    let signature = staging.path().join("SHA256SUMS.minisig");
    download("SHA256SUMS", &release.version, &manifest, MAX_MANIFEST)?;
    download(
        "SHA256SUMS.minisig",
        &release.version,
        &signature,
        MAX_MANIFEST,
    )?;
    let parent = PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        directory.as_raw_fd()
    ));
    let stage_name = staging
        .path()
        .file_name()
        .context("Missing staging directory")?;
    let child_stage = parent.join(stage_name);
    verify_manifest(
        &child_stage.join("SHA256SUMS"),
        &child_stage.join("SHA256SUMS.minisig"),
    )?;
    let name = asset_name(&release.version);
    let checksum = manifest_digest(&fs::read_to_string(&manifest)?, &name)?;
    let staged = staging.path().join("next.AppImage");
    download(&name, &release.version, &staged, MAX_IMAGE)?;
    let mut candidate = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&staged)?;
    if sha256(&candidate)? != checksum {
        bail!("AppImage checksum mismatch");
    }
    appimage_magic(&mut candidate)?;
    Ok(PreparedUpdate {
        image,
        fingerprint,
        staging,
        checksum,
        candidate,
        directory,
    })
}

impl PreparedUpdate {
    pub fn install_and_restart(self, before_replace: impl FnOnce() -> Result<()>) -> Result<()> {
        require_installation_enabled()?;
        let directory = descriptor_path(&self.directory);
        let reopened = trusted_parent(&self.image)?;
        let reopened_metadata = reopened.metadata()?;
        let directory_metadata = self.directory.metadata()?;
        if reopened_metadata.dev() != directory_metadata.dev()
            || reopened_metadata.ino() != directory_metadata.ino()
        {
            bail!("The AppImage directory changed");
        }
        let name = self
            .image
            .file_name()
            .context("Missing AppImage filename")?;
        let destination = directory.join(name);
        if inspect_image(&self.image, &self.directory, 1)? != self.fingerprint {
            bail!("The running AppImage changed while the update was being verified");
        }
        let staged = self.staging.path().join("next.AppImage");
        self.candidate
            .set_permissions(fs::Permissions::from_mode(self.fingerprint.mode & 0o777))?;
        self.candidate.sync_all()?;
        let candidate_fingerprint = Fingerprint::new(&self.candidate.metadata()?);
        let verified_candidate = || -> Result<()> {
            if Fingerprint::new(&fs::symlink_metadata(&staged)?) != candidate_fingerprint
                || Fingerprint::new(&self.candidate.metadata()?) != candidate_fingerprint
                || sha256(&self.candidate)? != self.checksum
            {
                bail!("The verified AppImage changed before replacement");
            }
            Ok(())
        };
        verified_candidate()?;
        let recovery = crate::host::private_tempdir(&directory, ".luksferatu-recovery-")?;
        let backup = recovery.path().join("previous.AppImage");
        fs::hard_link(&destination, &backup).context("Retain previous AppImage")?;
        File::open(recovery.path())?.sync_all()?;
        self.directory.sync_all()?;
        before_replace()?;
        check_directory(&self.directory, true)?;
        if inspect_image(&self.image, &self.directory, 2)? != self.fingerprint
            || Fingerprint::new(&fs::symlink_metadata(&backup)?) != self.fingerprint
        {
            bail!("The running AppImage or its recovery copy changed before replacement");
        }
        verified_candidate()?;
        fs::rename(&staged, &destination).context("Install verified AppImage")?;
        let result = (|| -> Result<()> {
            self.directory.sync_all()?;
            if Fingerprint::new(&fs::symlink_metadata(&destination)?) != candidate_fingerprint
                || sha256(&self.candidate)? != self.checksum
            {
                bail!("Installed AppImage does not match the verified candidate");
            }
            let error = crate::host::command(descriptor_path(&self.candidate))
                .arg0(&self.image)
                .exec();
            Err(error.into())
        })();
        let recovery_path = self
            .image
            .parent()
            .context("Missing AppImage directory")?
            .join(
                recovery
                    .path()
                    .file_name()
                    .context("Missing recovery directory")?,
            );
        let retained = recovery.keep();
        if Fingerprint::new(&fs::symlink_metadata(&destination)?) != candidate_fingerprint {
            bail!(
                "Destination changed; recovery copy retained at {}",
                recovery_path.display()
            );
        }
        fs::rename(&backup, &destination).with_context(|| {
            format!(
                "Rollback failed; recovery copy at {}",
                recovery_path.display()
            )
        })?;
        self.directory.sync_all()?;
        let _ = fs::remove_dir(retained);
        result.context("Update restart did not complete; previous AppImage restored")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_does_not_install_updates() {
        assert!(require_installation_enabled().is_err());
        assert!(!install_available(&Available {
            version: "1.0.0".into(),
            signed_assets: true
        }));
    }

    #[test]
    fn rejects_relative_and_untrusted_update_directories() {
        assert!(trusted_parent(Path::new("relative.AppImage")).is_err());
        let directory = tempfile::tempdir().unwrap();
        let file = File::open(directory.path()).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o777))
            .unwrap();
        assert!(check_directory(&file, false).is_err());
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    #[test]
    fn candidate_digest_checks_opened_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("candidate");
        fs::write(&path, b"abc").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let file = File::open(&path).unwrap();
        assert_eq!(
            sha256(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn compares_release_versions() {
        assert_eq!(
            newer_version("0.1.0", "v0.2.0").unwrap(),
            Some("0.2.0".into())
        );
        assert_eq!(newer_version("0.2.0", "v0.2.0").unwrap(), None);
        assert_eq!(newer_version("0.10.0", "v0.9.9").unwrap(), None);
        for tag in [
            "latest",
            "0.4.0",
            "v0.4.0-beta.1",
            "v0.4.0+build",
            "v0.4.0/other",
        ] {
            assert!(newer_version("0.1.0", tag).is_err());
        }
    }

    #[test]
    fn manifest_requires_exact_unique_asset() {
        let hash = "ab".repeat(32);
        let expected = asset_name("0.4.0");
        let line = format!("{hash}  {expected}");
        assert_eq!(manifest_digest(&line, &expected).unwrap(), hash);
        assert!(manifest_digest(&format!("{line}\n{line}"), &expected).is_err());
        assert!(manifest_digest(&format!("{hash}  other.AppImage"), &expected).is_err());
        assert!(manifest_digest(&format!("bad  {expected}"), &expected).is_err());
        assert!(manifest_digest(&format!("{line}\n{hash}  other.AppImage"), &expected).is_err());
        assert!(manifest_digest("", &expected).is_err());
    }

    #[test]
    #[ignore = "requires host minisign and a signed disposable fixture with its key pinned at build time"]
    fn verifies_ed25519_release_manifest_with_host_minisign() -> Result<()> {
        let fixture = std::env::var_os("LUKSFERATU_TEST_SIGNING_FIXTURE")
            .map(PathBuf::from)
            .context("Set LUKSFERATU_TEST_SIGNING_FIXTURE to the signed fixture directory")?;
        let manifest = fixture.join("SHA256SUMS");
        let signature = fixture.join("SHA256SUMS.minisig");
        verify_manifest(&manifest, &signature)?;
        let asset = asset_name("1.0.0");
        let expected = manifest_digest(&fs::read_to_string(&manifest)?, &asset)?;
        assert_eq!(sha256(&File::open(fixture.join(asset))?)?, expected);
        let mut modified = tempfile::NamedTempFile::new()?;
        modified.write_all(&fs::read(manifest)?)?;
        modified.write_all(b"\n")?;
        assert!(verify_manifest(modified.path(), &signature).is_err());
        Ok(())
    }

    #[test]
    fn release_requires_all_three_assets() {
        let mut release = Release {
            tag_name: "v0.4.0".into(),
            draft: false,
            prerelease: false,
            assets: vec![
                Asset {
                    name: asset_name("0.4.0"),
                },
                Asset {
                    name: "SHA256SUMS".into(),
                },
            ],
        };
        assert!(!has_assets(&release, "0.4.0"));
        release.assets.push(Asset {
            name: "SHA256SUMS.minisig".into(),
        });
        assert!(has_assets(&release, "0.4.0"));
    }
}
