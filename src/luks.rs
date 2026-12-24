use crate::{
    backend,
    config::{FileIdentity, Profile},
    host,
};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use zeroize::Zeroizing;

const MAX_SECRET: usize = 4096;

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn command(action: &str, files: &[&File]) -> Result<Command> {
    let cryptsetup = crate::host::system_tool("cryptsetup")?;
    let mut command = if matches!(
        action,
        "isLuks" | "luksDump" | "luksUUID" | "open" | "--version"
    ) {
        let timeout = crate::host::system_tool("timeout")?;
        let mut bounded = crate::host::system_command(&timeout);
        let limit = if action == "--version" { "5s" } else { "120s" };
        bounded.args(["--kill-after=5s", limit]).arg(cryptsetup);
        bounded
    } else {
        crate::host::system_command(&cryptsetup)
    };
    command.arg(action).env("LC_ALL", "C");
    let descriptors: Vec<i32> = files.iter().map(|file| file.as_raw_fd()).collect();
    unsafe {
        command.pre_exec(move || {
            for fd in &descriptors {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(command)
}

fn run(mut command: Command, action: &str, secret: Option<&str>) -> Result<Vec<u8>> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let (output, write) = if let Some(secret) = secret {
        command.stdin(Stdio::piped());
        let mut child = command.spawn().with_context(|| {
            format!(
                "{action}: could not start {}",
                command.get_program().to_string_lossy()
            )
        })?;
        let write = child
            .stdin
            .take()
            .context("Missing cryptsetup stdin")?
            .write_all(secret.as_bytes());
        (child.wait_with_output()?, write)
    } else {
        command.stdin(Stdio::null());
        let output = command.output().with_context(|| {
            format!(
                "{action}: could not start {}",
                command.get_program().to_string_lossy()
            )
        })?;
        (output, Ok(()))
    };
    if !output.status.success() {
        return command_failure(action, &output);
    }
    write.context("Send the passphrase to cryptsetup")?;
    Ok(output.stdout)
}

fn command_failure<T>(action: &str, output: &Output) -> Result<T> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason = match output.status.code() {
        _ if stderr.contains("error while loading shared libraries") => {
            "a required system library could not be loaded. Check the host cryptsetup and coreutils packages"
        }
        Some(124 | 137) => "the command timed out or was killed",
        Some(125) => "the timeout utility failed",
        Some(126) => "cryptsetup could not be executed. Check the host package and executable permissions",
        Some(127) => "cryptsetup or its program loader could not be started. Check the host cryptsetup package",
        Some(2) if stderr.trim() == "No key available with this passphrase." => {
            "the credential did not match"
        }
        Some(1) if action == "Verify LUKS image" => "cryptsetup did not recognize a readable LUKS header",
        _ => "cryptsetup returned an error",
    };
    bail!("{action} failed: {reason} ({}).", output.status)
}

pub(crate) fn verify_luks_file(image: &File) -> Result<()> {
    let mut cmd = command("isLuks", &[image])?;
    cmd.arg("--").arg(fd_path(image));
    run(cmd, "Verify LUKS image", None)?;
    Ok(())
}

pub(crate) fn tool_version() -> Result<String> {
    let output = run(
        command("--version", &[])?,
        "Check cryptsetup availability",
        None,
    )?;
    Ok(String::from_utf8_lossy(&output).trim().to_owned())
}

fn memory_key(secret: &str) -> Result<File> {
    memory_key_bytes(secret.as_bytes())
}

fn memory_key_bytes(secret: &[u8]) -> Result<File> {
    let fd = unsafe {
        libc::memfd_create(
            c"luksferatu-passphrase".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(secret)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

fn metadata(image: &File) -> Result<Value> {
    let mut cmd = command("luksDump", &[image])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--dump-json-metadata")
        .arg(fd_path(image));
    let bytes = run(cmd, "Read LUKS2 metadata", None)?;
    serde_json::from_slice(&bytes).context("Invalid LUKS2 metadata")
}

fn active_slots(value: &Value) -> Result<Vec<u32>> {
    let slots = value
        .get("keyslots")
        .and_then(Value::as_object)
        .context("Missing keyslot metadata")?;
    let mut result = Vec::new();
    for (number, slot) in slots {
        let id: u32 = number.parse().context("Unexpected keyslot number")?;
        if id >= 32
            || !number.bytes().all(|byte| byte.is_ascii_digit())
            || (number.len() > 1 && number.starts_with('0'))
            || slot.get("type").and_then(Value::as_str) != Some("luks2")
        {
            bail!("Unsupported keyslot metadata");
        }
        result.push(id);
    }
    result.sort_unstable();
    Ok(result)
}

fn validate_standard(value: &Value) -> Result<()> {
    let segments = value
        .get("segments")
        .and_then(Value::as_object)
        .context("Missing data segment metadata")?;
    if segments.len() != 1
        || segments
            .values()
            .any(|segment| segment.get("type").and_then(Value::as_str) != Some("crypt"))
    {
        bail!("Only ordinary single-segment LUKS2 containers are supported");
    }
    let tokens = value
        .get("tokens")
        .and_then(Value::as_object)
        .context("Missing token metadata")?;
    if !tokens.is_empty() {
        bail!("This container uses LUKS tokens. Manage them with the original tool.");
    }
    let digests = value
        .get("digests")
        .and_then(Value::as_object)
        .context("Missing digest metadata")?;
    if digests.len() != 1 {
        bail!("Unsupported LUKS digest layout");
    }
    let digest = digests.values().next().context("Missing digest")?;
    let bound_segments = digest
        .get("segments")
        .and_then(Value::as_array)
        .context("Missing bound data segments")?;
    if bound_segments.len() != 1
        || !bound_segments[0]
            .as_str()
            .is_some_and(|id| segments.contains_key(id))
    {
        bail!("The volume digest is not bound to the expected encrypted data segment.");
    }
    let bound = digest
        .get("keyslots")
        .and_then(Value::as_array)
        .context("Missing bound keyslots")?;
    let mut bound_ids = bound
        .iter()
        .map(|slot| {
            let id = slot.as_str().context("Invalid keyslot reference")?;
            Ok(id.parse::<u32>()?)
        })
        .collect::<Result<Vec<_>>>()?;
    bound_ids.sort_unstable();
    if bound_ids != active_slots(value)? {
        bail!("This image contains unbound or unsupported keyslots.");
    }
    Ok(())
}

fn uuid(image: &File) -> Result<String> {
    let mut cmd = command("luksUUID", &[image])?;
    cmd.arg(fd_path(image));
    let bytes = run(cmd, "Read LUKS UUID", None)?;
    let uuid = String::from_utf8(bytes)?.trim().to_string();
    if uuid.is_empty() {
        bail!("Missing LUKS UUID");
    }
    Ok(uuid)
}

#[derive(Clone, Debug)]
pub struct KeyslotInfo {
    pub id: u32,
    pub summary: String,
}

#[derive(Clone, Debug)]
pub struct EncryptionInfo {
    pub summary: String,
    pub slots: Vec<KeyslotInfo>,
    pub can_manage: bool,
}

fn number(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_u64)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "Unknown".into())
}

fn key_bits(slot: &Value) -> Option<u64> {
    slot.get("key_size")
        .and_then(Value::as_u64)
        .and_then(|bytes| bytes.checked_mul(8))
}

fn slot_summary(slot: &Value) -> String {
    let kdf = &slot["kdf"];
    let kind = kdf.get("type").and_then(Value::as_str).unwrap_or("Unknown");
    let key = key_bits(slot)
        .map(|bits| format!("{bits} bits"))
        .unwrap_or_else(|| "Unknown".into());
    let parameters = match kind {
        "argon2i" | "argon2id" => format!(
            "Time cost: {} · Memory: {} KiB · Threads: {}",
            number(kdf.get("time")),
            number(kdf.get("memory")),
            number(kdf.get("cpus"))
        ),
        "pbkdf2" => format!(
            "Iterations: {} · Hash: {}",
            number(kdf.get("iterations")),
            kdf.get("hash").and_then(Value::as_str).unwrap_or("Unknown")
        ),
        _ => "Parameters unavailable".into(),
    };
    format!("PBKDF: {kind} · Key size: {key}\n{parameters}")
}

pub fn encryption_info(profile: &Profile) -> Result<EncryptionInfo> {
    let image = backend::maintenance_image(profile, false)?;
    let json = metadata(&image)?;
    let ids = active_slots(&json)?;
    let mut keys = ids
        .iter()
        .filter_map(|id| key_bits(&json["keyslots"][id.to_string().as_str()]))
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys.dedup();
    let sizes = if keys.is_empty() {
        "Unknown".into()
    } else {
        keys.iter()
            .map(|bits| format!("{bits} bits"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut lines = vec![
        "Version: LUKS2".into(),
        format!("UUID: {}", uuid(&image)?),
        format!("Key size: {sizes}"),
        format!("Occupied keyslots: {}", ids.len()),
    ];
    let segments = json
        .get("segments")
        .and_then(Value::as_object)
        .context("Missing data segment metadata")?;
    for (id, segment) in segments {
        let cipher = segment
            .get("encryption")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        lines.push(format!("Segment {id} cipher: {cipher}"));
        lines.push(format!(
            "Sector size: {} bytes",
            number(segment.get("sector_size"))
        ));
    }
    lines.push("Filesystem: available in Details after unlocking".into());
    let slots = ids
        .into_iter()
        .map(|id| KeyslotInfo {
            id,
            summary: slot_summary(&json["keyslots"][id.to_string().as_str()]),
        })
        .collect();
    let standard = validate_standard(&json).is_ok();
    backend::maintenance_closed(profile)?;
    Ok(EncryptionInfo {
        summary: lines.join("\n"),
        slots,
        can_manage: standard,
    })
}

fn validate_secrets(old: &str, new: &str) -> Result<()> {
    if old.is_empty()
        || old.len() > MAX_SECRET
        || new.len() > MAX_SECRET
        || new.chars().count() < 12
    {
        bail!("Provide valid passphrases; the new passphrase must contain at least 12 characters.");
    }
    if old == new {
        bail!("The new passphrase must differ from the current passphrase.");
    }
    Ok(())
}

fn test_passphrase_slot(image: &File, secret: &str, slot: Option<u32>) -> Result<()> {
    if secret.is_empty() || secret.len() > MAX_SECRET {
        bail!("Enter a valid LUKS passphrase.");
    }
    let mut cmd = command("open", &[image])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--test-passphrase")
        .arg("--disable-external-tokens")
        .arg("--key-file")
        .arg("-");
    if let Some(slot) = slot {
        cmd.arg("--key-slot").arg(slot.to_string());
    }
    cmd.arg(fd_path(image));
    run(cmd, "Verify passphrase", Some(secret))?;
    Ok(())
}

fn credential_verdict(code: Option<i32>, stderr: &[u8]) -> Result<bool> {
    match code {
        Some(0) => Ok(true),
        Some(2)
            if String::from_utf8_lossy(stderr).trim()
                == "No key available with this passphrase." =>
        {
            Ok(false)
        }
        Some(124 | 137) => {
            bail!("Credential verification timed out; no negative match can be assumed")
        }
        _ => bail!("Credential verification was inconclusive; no negative match can be assumed"),
    }
}

fn credential_matches(image: &File, bytes: &[u8], slot: Option<u32>) -> Result<bool> {
    let key = memory_key_bytes(bytes)?;
    let mut cmd = command("open", &[image, &key])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--test-passphrase")
        .arg("--disable-external-tokens")
        .arg("--key-file")
        .arg(fd_path(&key));
    if let Some(slot) = slot {
        cmd.arg("--key-slot").arg(slot.to_string());
    }
    let output = cmd
        .arg(fd_path(image))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("Start credential verification")?;
    credential_verdict(output.status.code(), &output.stderr)
}

fn unique_matching_slot(matches: &[u32]) -> Result<u32> {
    match matches {
        [slot] => Ok(*slot),
        [] => bail!("The current passphrase did not match a confirmed keyslot"),
        _ => bail!("The current passphrase matches multiple keyslots. Resolve duplicate credentials before changing it."),
    }
}

fn test_passphrase(image: &File, secret: &str) -> Result<()> {
    test_passphrase_slot(image, secret, None)
}

pub fn verify_passphrase(
    profile: &Profile,
    secret: Zeroizing<String>,
    slot: Option<u32>,
) -> Result<()> {
    let image = backend::maintenance_image(profile, false)?;
    let json = metadata(&image)?;
    validate_standard(&json)?;
    let slots = active_slots(&json)?;
    if slots.is_empty() || slot.is_some_and(|id| !slots.contains(&id)) {
        bail!("The selected keyslot is no longer available.");
    }
    test_passphrase_slot(&image, &secret, slot)?;
    backend::maintenance_closed(profile)?;
    if metadata(&image)? != json {
        bail!("The LUKS header changed while verifying the passphrase.");
    }
    Ok(())
}

fn test_keyfile_slot(image: &File, bytes: &[u8], slot: Option<u32>) -> Result<()> {
    let key = memory_key_bytes(bytes)?;
    let mut cmd = command("open", &[image, &key])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--test-passphrase")
        .arg("--disable-external-tokens")
        .arg("--key-file")
        .arg(fd_path(&key));
    if let Some(slot) = slot {
        cmd.arg("--key-slot").arg(slot.to_string());
    }
    cmd.arg(fd_path(image));
    run(cmd, "Verify keyfile", None)?;
    Ok(())
}

pub fn verify_keyfile(profile: &Profile, path: &Path) -> Result<()> {
    let bytes = crate::keyfile::read(path)?;
    let image = backend::maintenance_image(profile, false)?;
    let json = metadata(&image)?;
    validate_standard(&json)?;
    test_keyfile_slot(&image, &bytes, None)?;
    backend::maintenance_closed(profile)?;
    if metadata(&image)? != json {
        bail!("The LUKS header changed while verifying the keyfile.");
    }
    Ok(())
}

pub fn add_keyfile(profile: &Profile, path: &Path, current: Zeroizing<String>) -> Result<u32> {
    let bytes = crate::keyfile::read(path)?;
    if current.is_empty() || current.len() > MAX_SECRET {
        bail!("Enter a working current passphrase.");
    }
    if bytes.as_slice() == current.as_bytes() {
        bail!("The selected keyfile duplicates the current passphrase.");
    }
    let image = backend::maintenance_image(profile, true)?;
    let before = metadata(&image)?;
    validate_standard(&before)?;
    let slots = active_slots(&before)?;
    if slots.is_empty() || slots.len() >= 32 {
        bail!("A free keyslot and at least one existing keyslot are required.");
    }
    test_passphrase(&image, &current)?;
    if credential_matches(&image, &bytes, None)? {
        bail!("The selected keyfile already unlocks this container.");
    }
    backend::maintenance_closed(profile)?;
    if metadata(&image)? != before {
        bail!("The LUKS header changed while preparing the keyfile.");
    }
    let key = memory_key_bytes(&bytes)?;
    let mut cmd = command("luksAddKey", &[&image, &key])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--key-file")
        .arg("-")
        .arg(fd_path(&image))
        .arg(fd_path(&key));
    run(cmd, "Add LUKS keyfile", Some(&current))?;
    image.sync_all()?;
    let after = metadata(&image)?;
    compatible_headers(&before, &after)?;
    let after_slots = active_slots(&after)?;
    let added = after_slots
        .iter()
        .copied()
        .filter(|slot| !slots.contains(slot))
        .collect::<Vec<_>>();
    if added.len() != 1
        || after_slots.len() != slots.len() + 1
        || slots.iter().any(|slot| !after_slots.contains(slot))
    {
        bail!(
            "The keyslot change could not be verified. Retain the current passphrase and backups."
        );
    }
    test_keyfile_slot(&image, &bytes, Some(added[0]))
        .context("The added keyfile could not be verified.")?;
    test_passphrase(&image, &current)
        .context("The existing passphrase could not be reverified.")?;
    backend::maintenance_closed(profile)?;
    Ok(added[0])
}

fn slots_after_removal(slots: &[u32], remove: u32, keep: u32) -> Result<Vec<u32>> {
    if slots.len() < 2 || remove == keep || !slots.contains(&remove) || !slots.contains(&keep) {
        bail!("Choose two different occupied keyslots. The last usable keyslot must never be removed.");
    }
    Ok(slots.iter().copied().filter(|id| *id != remove).collect())
}

pub fn remove_passphrase(
    profile: &Profile,
    remove: u32,
    keep: u32,
    remaining_passphrase: Zeroizing<String>,
    backup_path: &Path,
) -> Result<()> {
    let image = backend::maintenance_image(profile, true)?;
    let image_before = snapshot(&image)?;
    let before = metadata(&image)?;
    validate_standard(&before)?;
    let expected = slots_after_removal(&active_slots(&before)?, remove, keep)?;
    let expected_uuid = uuid(&image)?;
    test_passphrase_slot(&image, &remaining_passphrase, Some(keep))
        .context("The passphrase must work in the keyslot that will remain.")?;
    verify_backup_image(&image, backup_path)
        .context("A current matching header backup is required before removing a keyslot.")?;
    backend::maintenance_closed(profile)?;
    if metadata(&image)? != before
        || uuid(&image)? != expected_uuid
        || snapshot(&image)? != image_before
    {
        bail!("LUKS metadata or image changed while preparing removal. No keyslot was removed.");
    }
    let key = memory_key(&remaining_passphrase)?;
    let mut cmd = command("luksKillSlot", &[&image, &key])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--key-file")
        .arg(fd_path(&key))
        .arg(fd_path(&image))
        .arg(remove.to_string());
    run(cmd, "Remove LUKS keyslot", None)
        .context("Inspect the header and your backup before retrying.")?;
    image.sync_all()?;
    let after = metadata(&image)?;
    validate_standard(&after)?;
    if active_slots(&after)? != expected || uuid(&image)? != expected_uuid {
        bail!("The operation completed but the expected keyslot state could not be verified. Retain the backup and inspect the container.");
    }
    compatible_headers(&before, &after)?;
    test_passphrase_slot(&image, &remaining_passphrase, Some(keep))
        .context("The keyslot was removed but the remaining passphrase could not be verified. Retain your backup.")?;
    backend::maintenance_closed(profile)?;
    Ok(())
}

#[derive(Clone, Copy)]
pub enum KeyAction {
    Add,
    Change,
}

fn verify_slot_transition(
    before: &Value,
    after: &Value,
    expected: &[u32],
    unchanged: &[u32],
) -> Result<()> {
    compatible_headers(before, after)?;
    if active_slots(after)? != expected {
        bail!("The expected set of occupied keyslots could not be verified");
    }
    for slot in unchanged {
        let id = slot.to_string();
        if before["keyslots"].get(&id) != after["keyslots"].get(&id) {
            bail!("An unrelated keyslot changed; inspect the header and retain all credentials");
        }
    }
    Ok(())
}

pub fn manage_passphrase(
    profile: &Profile,
    action: KeyAction,
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    backup_path: Option<&Path>,
) -> Result<()> {
    validate_secrets(&current, &new)?;
    let image = backend::maintenance_image(profile, true)?;
    let initial_snapshot = snapshot(&image)?;
    let before = metadata(&image)?;
    validate_standard(&before)?;
    let expected_uuid = uuid(&image)?;
    let slots = active_slots(&before)?;
    let destination = (0..32)
        .find(|slot| !slots.contains(slot))
        .context("A free keyslot is required")?;
    if slots.is_empty() {
        bail!("At least one existing keyslot is required");
    }
    test_passphrase(&image, &current)?;
    if credential_matches(&image, new.as_bytes(), None)? {
        bail!("The new passphrase already unlocks this container");
    }
    let change = matches!(action, KeyAction::Change);
    let old_slot = if change {
        let mut matched = Vec::new();
        for slot in &slots {
            if credential_matches(&image, current.as_bytes(), Some(*slot))? {
                matched.push(*slot);
            }
        }
        Some(unique_matching_slot(&matched)?)
    } else {
        None
    };
    let backup_path = if change {
        Some(backup_path.context("Select a current header backup before changing a passphrase")?)
    } else {
        None
    };
    let backup_record = if let Some(path) = backup_path {
        let backup = open_backup(path)?;
        let record = snapshot(&backup)?;
        verify_backup_image(&image, path)?;
        if snapshot(&backup)? != record || snapshot(&open_backup(path)?)? != record {
            bail!("The selected backup changed during verification");
        }
        Some((backup, record))
    } else {
        None
    };
    let new_key = memory_key(&new)?;
    backend::maintenance_closed(profile)?;
    if metadata(&image)? != before
        || uuid(&image)? != expected_uuid
        || snapshot(&image)? != initial_snapshot
    {
        bail!("The container changed during passphrase preparation; no keyslot was changed");
    }
    let mut cmd = command("luksAddKey", &[&image, &new_key])?;
    cmd.arg("--type")
        .arg("luks2")
        .arg("--key-slot")
        .arg(destination.to_string())
        .arg("--key-file")
        .arg("-")
        .arg(fd_path(&image))
        .arg(fd_path(&new_key));
    run(cmd, "Add LUKS passphrase to free keyslot", Some(&current))
        .context("Inspect occupied keyslots before retrying; retain all credentials and backups")?;
    image.sync_all()?;
    let added_snapshot = snapshot(&image)?;
    let added = metadata(&image)?;
    let mut expected = slots.clone();
    expected.push(destination);
    expected.sort_unstable();
    verify_slot_transition(&before, &added, &expected, &slots)?;
    if uuid(&image)? != expected_uuid {
        bail!("The LUKS UUID changed unexpectedly");
    }
    test_passphrase_slot(&image, &new, Some(destination)).context(
        "The added passphrase could not be verified; the previous keyslot was not removed",
    )?;
    test_passphrase(&image, &current)
        .context("The existing passphrase could not be reverified; no keyslot was removed")?;
    if let Some(remove) = old_slot {
        test_passphrase_slot(&image, &current, Some(remove))?;
        if credential_matches(&image, current.as_bytes(), Some(destination))? {
            bail!("The old credential also matches the new keyslot; no keyslot was removed");
        }
        let remaining = slots_after_removal(&expected, remove, destination)?;
        let (backup, record) = backup_record.as_ref().context("Missing verified backup")?;
        let path = backup_path.context("Missing backup path")?;
        if snapshot(backup)? != *record || snapshot(&open_backup(path)?)? != *record {
            bail!("The original header backup changed; both passphrases may remain in separate keyslots");
        }
        backend::maintenance_closed(profile)?;
        if metadata(&image)? != added
            || uuid(&image)? != expected_uuid
            || snapshot(&image)? != added_snapshot
        {
            bail!(
                "The container changed after adding the new key; no original keyslot was removed"
            );
        }
        let mut cmd = command("luksKillSlot", &[&image, &new_key])?;
        cmd.arg("--type")
            .arg("luks2")
            .arg("--key-file")
            .arg(fd_path(&new_key))
            .arg(fd_path(&image))
            .arg(remove.to_string());
        run(cmd, "Remove old LUKS keyslot", None).context("The new passphrase was added and verified. Inspect keyslots before retrying the removal")?;
        image.sync_all()?;
        let after = metadata(&image)?;
        verify_slot_transition(&added, &after, &remaining, &remaining)?;
        if uuid(&image)? != expected_uuid {
            bail!("The LUKS UUID changed unexpectedly");
        }
        test_passphrase_slot(&image, &new, Some(destination))?;
        if credential_matches(&image, current.as_bytes(), None)? {
            bail!(
                "The previous passphrase still unlocks the image; inspect the remaining keyslots"
            );
        }
    }
    backend::maintenance_closed(profile)?;
    Ok(())
}

fn open_directory(path: &Path, no_follow: bool) -> Result<File> {
    let flags = libc::O_DIRECTORY | libc::O_CLOEXEC;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(if no_follow {
            flags | libc::O_NOFOLLOW
        } else {
            flags
        })
        .open(path)?)
}

struct Publication {
    destination: PathBuf,
    directory: File,
    location: PathBuf,
    identity: FileIdentity,
}

impl Publication {
    fn new(destination: &Path) -> Result<Self> {
        let parent = destination
            .parent()
            .context("Missing destination directory")?;
        let name = destination
            .file_name()
            .context("Missing destination filename")?;
        let directory = open_directory(parent, false)
            .with_context(|| format!("Open destination directory {}", parent.display()))?;
        let metadata = directory.metadata()?;
        let location = fs::read_link(fd_path(&directory))?;
        let publication = Self {
            destination: destination.to_owned(),
            directory,
            location,
            identity: FileIdentity::from_metadata(&metadata),
        };
        publication.check_directory()?;
        match fs::symlink_metadata(fd_path(&publication.directory).join(name)) {
            Ok(_) => bail!("The destination already exists. Choose a new file."),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(publication),
            Err(error) => Err(error.into()),
        }
    }

    fn check_directory(&self) -> Result<()> {
        let parent = self
            .destination
            .parent()
            .context("Missing destination directory")?;
        let metadata = self.directory.metadata()?;
        let mode = metadata.mode() & 0o7777;
        if (metadata.uid() != unsafe { libc::geteuid() } && metadata.uid() != 0)
            || (mode & 0o022 != 0 && mode & libc::S_ISVTX == 0)
        {
            bail!(
                "The destination directory {} (mode {mode:04o}) does not protect staging files. Choose a directory owned by you or root without unprotected group or other write access.",
                parent.display()
            );
        }
        let selected = open_directory(parent, false)
            .with_context(|| format!("The destination directory {} changed", parent.display()))?;
        if FileIdentity::from_metadata(&selected.metadata()?) != self.identity
            || fs::read_link(fd_path(&self.directory))? != self.location
        {
            bail!("The destination directory {} changed", parent.display());
        }
        Ok(())
    }

    fn stage(&self, prefix: &str) -> Result<(tempfile::TempDir, File)> {
        self.check_directory()?;
        let stage = host::private_tempdir(&fd_path(&self.directory), prefix)?;
        let directory = open_directory(stage.path(), true)?;
        Ok((stage, directory))
    }

    fn publish(&self, source: &File) -> Result<()> {
        let metadata = source.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            bail!("The staged file is no longer a private file owned by the current user");
        }
        source.sync_all()?;
        let opened_source = CString::new(fd_path(source).as_os_str().as_bytes())?;
        let name = self
            .destination
            .file_name()
            .context("Missing destination filename")?;
        let filename = CString::new(name.as_bytes())?;
        self.check_directory()?;
        if unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                opened_source.as_ptr(),
                self.directory.as_raw_fd(),
                filename.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("Could not publish without overwriting an existing file");
        }
        self.directory.sync_all().context(
            "The file was saved in the selected directory, but its directory could not be synchronized",
        )?;
        self.check_directory().with_context(|| {
            let location = fs::read_link(fd_path(&self.directory)).unwrap_or_else(|_| self.location.clone());
            format!("The file was saved in the original directory at {}. Verify its location before retrying", location.join(name).display())
        })?;
        Ok(())
    }
}

fn create_backup(image: &File, directory: &File, name: &str) -> Result<File> {
    let path = fd_path(directory).join(name);
    let mut cmd = command("luksHeaderBackup", &[image, directory])?;
    cmd.arg("--header-backup-file")
        .arg(&path)
        .arg(fd_path(image));
    run(cmd, "Create LUKS header backup", None)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o7077 != 0
    {
        bail!("The generated backup was not a private regular file owned by the current user");
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    Ok(file)
}

fn open_backup(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        bail!("Backup must be a regular file");
    }
    Ok(file)
}

fn equal_files(first: File, second: File) -> Result<bool> {
    if first.metadata()?.len() != second.metadata()?.len() {
        return Ok(false);
    }
    let (mut first, mut second) = (BufReader::new(first), BufReader::new(second));
    let mut left = Zeroizing::new(vec![0u8; 65536]);
    let mut right = Zeroizing::new(vec![0u8; 65536]);
    loop {
        let count = first.read(&mut left)?;
        if count == 0 {
            return Ok(second.read(&mut right)? == 0);
        }
        second.read_exact(&mut right[..count])?;
        if left[..count] != right[..count] {
            return Ok(false);
        }
    }
}

pub fn backup(profile: &Profile, destination: &Path) -> Result<()> {
    if !destination.is_absolute() {
        bail!("Choose an absolute backup path");
    }
    let publication = Publication::new(destination)?;
    let image = backend::maintenance_image(profile, false)?;
    metadata(&image)?;
    let (_stage, directory) = publication.stage(".luksferatu-header-")?;
    let backup = create_backup(&image, &directory, "header")?;
    backend::maintenance_closed(profile)?;
    publication.publish(&backup)
}

fn verify_backup_image(image: &File, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("Choose an absolute backup path");
    }
    let original = snapshot(image)?;
    let selected = open_backup(path)?;
    let recorded = snapshot(&selected)?;
    if original.device == recorded.device && original.inode == recorded.inode {
        bail!("The selected backup is the original image, not a header backup.");
    }
    metadata(image)?;
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .context("A private XDG runtime directory is required to verify a header backup")?;
    let metadata = fs::symlink_metadata(&runtime)?;
    if !runtime.is_absolute()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        bail!("The XDG runtime directory is not private");
    }
    let temporary = crate::host::private_tempdir(&runtime, ".luksferatu-header-")?;
    let directory = open_directory(temporary.path(), true)?;
    let fresh = create_backup(image, &directory, "header")?;
    if !equal_files(selected.try_clone()?, fresh)? {
        bail!("The selected backup does not match the current LUKS header. It may be older, damaged, or from another image.");
    }
    if snapshot(image)? != original || snapshot(&selected)? != recorded {
        bail!("Image or backup changed during verification.");
    }
    Ok(())
}

pub fn verify_backup(profile: &Profile, path: &Path) -> Result<()> {
    let image = backend::maintenance_image(profile, false)?;
    verify_backup_image(&image, path)?;
    backend::maintenance_closed(profile)?;
    Ok(())
}

const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;

#[derive(PartialEq, Eq)]
struct Snapshot {
    device: u64,
    inode: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

fn snapshot(file: &File) -> Result<Snapshot> {
    let v = file.metadata()?;
    Ok(Snapshot {
        device: v.dev(),
        inode: v.ino(),
        len: v.len(),
        mtime: (v.mtime(), v.mtime_nsec()),
        ctime: (v.ctime(), v.ctime_nsec()),
    })
}

fn normalized_digests(metadata: &Value) -> Result<Value> {
    let mut digests = metadata
        .get("digests")
        .context("Missing digest metadata")?
        .clone();
    for digest in digests
        .as_object_mut()
        .context("Invalid digest metadata")?
        .values_mut()
    {
        digest
            .as_object_mut()
            .context("Invalid digest")?
            .remove("keyslots");
    }
    Ok(digests)
}

fn compatible_headers(current: &Value, restored: &Value) -> Result<()> {
    validate_standard(current)?;
    validate_standard(restored)?;
    if current.get("segments") != restored.get("segments")
        || normalized_digests(current)? != normalized_digests(restored)?
    {
        bail!("The restored header has a different encrypted data layout or volume-key digest.");
    }
    Ok(())
}

fn copy_extent(
    source: &mut File,
    target: &mut File,
    start: u64,
    end: u64,
    buffer: &mut [u8],
) -> Result<()> {
    source.seek(SeekFrom::Start(start))?;
    target.seek(SeekFrom::Start(start))?;
    let mut remaining = end - start;
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..count])?;
        if buffer[..count].iter().all(|byte| *byte == 0) {
            target.seek(SeekFrom::Current(count as i64))?;
        } else {
            target.write_all(&buffer[..count])?;
        }
        remaining -= count as u64;
    }
    Ok(())
}

fn extent_offset(file: &File, offset: u64, whence: libc::c_int) -> std::io::Result<u64> {
    let value = unsafe { libc::lseek(file.as_raw_fd(), offset as libc::off_t, whence) };
    if value < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(value as u64)
    }
}

fn copy_sparse(source: &mut File, target: &mut File, size: u64) -> Result<()> {
    if size == 0 || size > i64::MAX as u64 {
        bail!("Unsupported image size");
    }
    let mut buffer = Zeroizing::new(vec![0u8; 1024 * 1024]);
    let mut offset = 0;
    while offset < size {
        let start = match extent_offset(source, offset, libc::SEEK_DATA) {
            Ok(start) => start,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => break,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
                ) =>
            {
                target.set_len(0)?;
                copy_extent(source, target, 0, size, &mut buffer)?;
                break;
            }
            Err(error) => return Err(error.into()),
        };
        if start >= size {
            break;
        }
        if start < offset {
            bail!("Invalid source extent");
        }
        let end = match extent_offset(source, start, libc::SEEK_HOLE) {
            Ok(end) => end.min(size),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
                ) =>
            {
                target.set_len(0)?;
                copy_extent(source, target, 0, size, &mut buffer)?;
                break;
            }
            Err(error) => return Err(error.into()),
        };
        if end <= start {
            bail!("Invalid source extent");
        }
        copy_extent(source, target, start, end, &mut buffer)?;
        offset = end;
    }
    target.set_len(size)?;
    Ok(())
}

const GIB: u64 = 1024 * 1024 * 1024;
const EXPANSION_MAX: u64 = 16 * 1024 * GIB;

fn growth_capacities(json: &Value, old_size: u64, new_size: u64) -> Result<(u64, u64)> {
    validate_standard(json)?;
    if new_size <= old_size || new_size > EXPANSION_MAX || !new_size.is_multiple_of(GIB) {
        bail!("Choose a larger total capacity in whole GiB (maximum 16384 GiB).");
    }
    let segment = json
        .get("segments")
        .and_then(Value::as_object)
        .and_then(|segments| segments.get("0"))
        .context("Missing standard LUKS data segment")?;
    if segment.get("size").and_then(Value::as_str) != Some("dynamic")
        || segment.get("integrity").is_some()
        || segment
            .get("flags")
            .is_some_and(|flags| !flags.as_array().is_some_and(Vec::is_empty))
        || json
            .get("config")
            .and_then(|config| config.get("requirements"))
            .is_some()
    {
        bail!("Expansion supports only ordinary dynamic LUKS2 data segments without integrity or reencryption requirements.");
    }
    let offset: u64 = segment
        .get("offset")
        .and_then(Value::as_str)
        .context("Missing LUKS data offset")?
        .parse()?;
    let sector = segment
        .get("sector_size")
        .and_then(Value::as_u64)
        .context("Missing LUKS sector size")?;
    if !matches!(sector, 512 | 4096)
        || offset == 0
        || !offset.is_multiple_of(sector)
        || old_size <= offset
        || !old_size.is_multiple_of(sector)
        || !new_size.is_multiple_of(sector)
    {
        bail!("Unsupported or unaligned LUKS image layout.");
    }
    Ok((old_size - offset, new_size - offset))
}

fn expansion_space(directory: &File, required: u64) -> Result<()> {
    let mut information = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), information.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let information = unsafe { information.assume_init() };
    let available = u128::from(information.f_bavail) * u128::from(information.f_frsize);
    let reserved = u128::from(required) + 64 * 1024 * 1024;
    if information.f_frsize == 0 || available < reserved {
        bail!(
            "Not enough free destination space for the full expanded copy plus 64 MiB of headroom."
        );
    }
    Ok(())
}

pub fn expansion_size(profile: &Profile) -> Result<u64> {
    let image = backend::maintenance_image(profile, true)?;
    let size = image.metadata()?.len();
    if size >= EXPANSION_MAX {
        bail!("The image is already at or above the supported expansion limit.");
    }
    let next = (size / GIB + 1) * GIB;
    growth_capacities(&metadata(&image)?, size, next)?;
    backend::expansion_supported()?;
    backend::maintenance_closed(profile)?;
    Ok(size)
}

pub struct ExpansionRequest {
    pub destination: PathBuf,
    pub backup: PathBuf,
    pub original_size: u64,
    pub new_size: u64,
    pub preallocate: bool,
    pub passphrase: Zeroizing<String>,
}

pub struct PreparedExpansion {
    source: File,
    original: Profile,
    source_before: Snapshot,
    original_header: Value,
    original_uuid: String,
    expanded: File,
    copy: Profile,
    directory: File,
    stage: PathBuf,
    destination: PathBuf,
    backup: PathBuf,
    original_size: u64,
    new_size: u64,
    old_capacity: u64,
    new_capacity: u64,
    passphrase: Zeroizing<String>,
}

impl PreparedExpansion {
    pub fn tracking_profile(&self) -> Profile {
        self.copy.clone()
    }
}

pub fn prepare_expansion(
    profile: &Profile,
    request: ExpansionRequest,
    progress: impl Fn(&'static str),
) -> Result<PreparedExpansion> {
    let ExpansionRequest {
        destination,
        backup,
        original_size,
        new_size,
        preallocate,
        passphrase,
    } = request;
    if !destination.is_absolute()
        || !backup.is_absolute()
        || passphrase.is_empty()
        || passphrase.len() > MAX_SECRET
    {
        bail!("Enter absolute paths and a valid current passphrase.");
    }
    if profile.read_only {
        bail!("Expansion is disabled for read-only profiles.");
    }
    progress("Checking source and current header backup…");
    let mut source = backend::maintenance_image(profile, false)?;
    let source_before = snapshot(&source)?;
    if source_before.len != original_size {
        bail!("The original image size changed. Reopen the expansion dialog.");
    }
    let original_header = metadata(&source)?;
    let original_uuid = uuid(&source)?;
    let (old_capacity, new_capacity) =
        growth_capacities(&original_header, original_size, new_size)?;
    verify_backup_image(&source, &backup)?;
    test_passphrase(&source, &passphrase)?;
    backend::expansion_supported()?;
    backend::maintenance_closed(profile)?;
    if snapshot(&source)? != source_before {
        bail!("The source changed during validation.");
    }
    let parent = destination
        .parent()
        .context("Missing destination directory")?
        .canonicalize()?;
    let filename = destination
        .file_name()
        .context("Missing destination filename")?;
    let destination = parent.join(filename);
    let directory = File::open(&parent)?;
    let directory_metadata = directory.metadata()?;
    if !directory_metadata.is_dir()
        || directory_metadata.uid() != unsafe { libc::geteuid() }
        || directory_metadata.mode() & 0o022 != 0
    {
        bail!("Choose a user-owned destination directory that is not writable by other users.");
    }
    match fs::symlink_metadata(&destination) {
        Ok(_) => bail!("The destination already exists. Choose a new filename."),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    expansion_space(&directory, new_size)?;
    let temporary = crate::host::private_tempdir(&parent, ".luksferatu-expansion-")?;
    let staging = temporary.keep();
    let staged_path = staging.join("expanded.img");
    let run = (|| -> Result<PreparedExpansion> {
        progress("Copying the original encrypted image…");
        let mut expanded = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&staged_path)?;
        copy_sparse(&mut source, &mut expanded, original_size)?;
        if snapshot(&source)? != source_before {
            bail!("The original image changed while copying.");
        }
        backend::maintenance_closed(profile)?;
        if metadata(&expanded)? != original_header || uuid(&expanded)? != original_uuid {
            bail!("The copied LUKS header does not match the source.");
        }
        progress(if preallocate {
            "Preallocating the expanded file…"
        } else {
            "Extending the sparse copy…"
        });
        if preallocate {
            let code =
                unsafe { libc::posix_fallocate(expanded.as_raw_fd(), 0, new_size as libc::off_t) };
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code))
                    .context("Preallocation failed; no sparse fallback");
            }
        } else {
            expanded.set_len(new_size)?;
        }
        expanded.sync_all()?;
        File::open(&staging)?.sync_all()?;
        directory.sync_all()?;
        if expanded.metadata()?.len() != new_size {
            bail!("Expanded image length does not match the requested size.");
        }
        let identity = crate::config::FileIdentity::from_metadata(&expanded.metadata()?);
        let copy = Profile {
            name: format!("Incomplete expansion: {}", profile.name),
            path: staged_path.clone(),
            read_only: false,
            identity: Some(identity),
            header_backup: None,
            recovery_only: true,
            access_path: None,
        };
        backend::maintenance_closed(profile)?;
        if snapshot(&source)? != source_before {
            bail!("The source changed before filesystem expansion.");
        }
        Ok(PreparedExpansion {
            source,
            original: profile.clone(),
            source_before,
            original_header,
            original_uuid,
            expanded,
            copy,
            directory,
            stage: staging.clone(),
            destination: destination.clone(),
            backup,
            original_size,
            new_size,
            old_capacity,
            new_capacity,
            passphrase,
        })
    })();
    run.with_context(|| format!("Copy preparation failed. The original was not resized. Any partial copy is retained at {}. No unlock was requested.", staging.display()))
}

pub fn complete_expansion(
    prepared: PreparedExpansion,
    progress: impl Fn(&'static str),
) -> Result<String> {
    let PreparedExpansion {
        source,
        original,
        source_before,
        original_header,
        original_uuid,
        expanded,
        copy,
        directory,
        stage,
        destination,
        backup,
        original_size,
        new_size,
        old_capacity,
        new_capacity,
        passphrase,
    } = prepared;
    let staged_path = &copy.path;
    let run = (|| -> Result<String> {
        backend::maintenance_closed(&original)?;
        backend::maintenance_closed(&copy)?;
        if snapshot(&source)? != source_before {
            bail!("The source changed before filesystem expansion.");
        }
        let identity = copy.identity.context("Missing expansion copy identity")?;
        if crate::config::FileIdentity::read(staged_path)? != identity
            || expanded.metadata()?.len() != new_size
            || metadata(&expanded)? != original_header
            || uuid(&expanded)? != original_uuid
        {
            bail!("The staged expansion copy changed.");
        }
        let (before, after) = backend::grow_expansion_copy(
            &copy,
            &expanded,
            old_capacity,
            new_capacity,
            passphrase,
            &progress,
        )?;
        backend::maintenance_closed(&copy)?;
        backend::maintenance_closed(&original)?;
        if snapshot(&source)? != source_before {
            bail!("The source changed during expansion.");
        }
        if expanded.metadata()?.len() != new_size
            || metadata(&expanded)? != original_header
            || uuid(&expanded)? != original_uuid
        {
            bail!("The expanded copy's LUKS header or length changed unexpectedly.");
        }
        verify_backup_image(&expanded, &backup)?;
        if crate::config::FileIdentity::read(staged_path)? != identity {
            bail!("The staged copy identity changed.");
        }
        expanded.sync_all()?;
        backend::maintenance_closed(&copy)?;
        backend::maintenance_closed(&original)?;
        if snapshot(&source)? != source_before {
            bail!("The source changed before publication.");
        }
        let parent = destination
            .parent()
            .context("Missing destination directory")?;
        let expected_directory = directory.metadata()?;
        let observed_directory = fs::symlink_metadata(parent)?;
        if !observed_directory.is_dir()
            || parent.canonicalize()? != parent
            || observed_directory.dev() != expected_directory.dev()
            || observed_directory.ino() != expected_directory.ino()
        {
            bail!("The destination directory changed.");
        }
        progress("Publishing the verified expanded copy…");
        fs::hard_link(staged_path, &destination)
            .context("Could not publish the expanded copy without overwriting an existing file.")?;
        directory.sync_all().context(
            "The expanded copy was published, but its directory could not be synchronized.",
        )?;
        if crate::config::FileIdentity::read(&destination)? != identity {
            bail!("Published copy identity changed.");
        }
        fs::remove_file(staged_path)
            .context("The copy was published, but its staging link could not be removed.")?;
        fs::remove_dir(&stage)
            .context("The copy was published, but its staging directory could not be removed.")?;
        directory.sync_all()?;
        Ok(format!("Expanded copy saved at {}.\nImage capacity: {:.2} → {:.2} GiB\nExt4 capacity: {:.2} → {:.2} GiB\nFilesystem checks passed before and after growth. The original image was not modified.\nKeep the original closed. Import the expanded file read-only and verify your actual data before replacing or deleting the original.", destination.display(), original_size as f64 / GIB as f64, new_size as f64 / GIB as f64, before as f64 / GIB as f64, after as f64 / GIB as f64))
    })();
    run.with_context(|| format!("Expansion did not complete as expected. The original was not resized. Inspect the tracked incomplete expansion at {} and the destination {}. Never delete an attached image or reuse a partial copy without checking it.", stage.display(), destination.display()))
}

pub fn restore_to_copy(
    profile: &Profile,
    backup_path: &Path,
    destination: &Path,
    passphrase: Zeroizing<String>,
    allow_unreadable_source: bool,
    progress: impl Fn(&'static str),
) -> Result<String> {
    if !backup_path.is_absolute() || !destination.is_absolute() {
        bail!("Select absolute backup and recovery paths.");
    }
    if passphrase.is_empty() || passphrase.len() > MAX_SECRET {
        bail!("Enter a valid passphrase from the selected backup.");
    }
    let publication = Publication::new(destination)?;
    progress("Checking image and backup…");
    let mut source = backend::maintenance_image(profile, false)?;
    let source_before = snapshot(&source)?;
    let mut selected = open_backup(backup_path)?;
    let backup_before = snapshot(&selected)?;
    if (source_before.device, source_before.inode) == (backup_before.device, backup_before.inode)
        || backup_before.len == 0
        || backup_before.len > MAX_BACKUP_BYTES
        || backup_before.len >= source_before.len
    {
        bail!("Invalid LUKS header backup file.");
    }
    tool_version()?;
    let mut limitations = Vec::new();
    let current_uuid = match uuid(&source) {
        Ok(value) => Some(value),
        Err(error) => {
            limitations.push(format!("Source UUID unavailable: {error:#}"));
            None
        }
    };
    let current_metadata = match metadata(&source) {
        Ok(value) => Some(value),
        Err(error) => {
            limitations.push(format!("Source LUKS metadata unavailable: {error:#}"));
            None
        }
    };
    if !limitations.is_empty() && !allow_unreadable_source {
        bail!("Source header verification did not complete: {}. No copy was created. Enable the explicit unreadable-source option only if you independently trust the backup.", limitations.join("; "));
    }
    if let Some(value) = current_metadata.as_ref() {
        validate_standard(value)?;
    }
    let (_stage, directory) = publication.stage(".luksferatu-recovery-")?;
    let staged_backup_path = fd_path(&directory).join("header.backup");
    let mut staged_backup = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged_backup_path)?;
    let count = std::io::copy(
        &mut (&mut selected).take(MAX_BACKUP_BYTES + 1),
        &mut staged_backup,
    )?;
    if count != backup_before.len || snapshot(&selected)? != backup_before {
        bail!("The backup changed during reading.");
    }
    staged_backup.sync_all()?;
    staged_backup.seek(SeekFrom::Start(0))?;
    progress("Copying encrypted image…");
    let recovered_path = fd_path(&directory).join("recovered.img");
    let mut recovered = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&recovered_path)?;
    copy_sparse(&mut source, &mut recovered, source_before.len)?;
    if snapshot(&source)? != source_before {
        bail!("The source changed during copying.");
    }
    backend::maintenance_closed(profile)?;
    recovered.sync_all()?;
    progress("Restoring header on the copy…");
    let mut cmd = command("luksHeaderRestore", &[&recovered, &staged_backup])?;
    cmd.arg("--batch-mode")
        .arg("--header-backup-file")
        .arg(fd_path(&staged_backup))
        .arg(fd_path(&recovered));
    run(cmd, "Restore header on recovery copy", None)?;
    recovered.sync_all()?;
    let restored = metadata(&recovered)?;
    validate_standard(&restored)?;
    let restored_uuid = uuid(&recovered)?;
    if current_uuid
        .as_ref()
        .is_some_and(|expected| expected != &restored_uuid)
    {
        bail!("The backup UUID does not match the readable source UUID.");
    }
    if let Some(current) = current_metadata.as_ref() {
        compatible_headers(current, &restored)?;
    }
    progress("Verifying backup passphrase…");
    test_passphrase(&recovered, &passphrase)?;
    if recovered.metadata()?.len() != source_before.len {
        bail!("The recovery image length changed.");
    }
    backend::maintenance_closed(profile)?;
    if snapshot(&source)? != source_before {
        bail!("The source changed during recovery.");
    }
    publication.publish(&recovered)?;
    let warning = if limitations.is_empty() {
        String::new()
    } else {
        format!("\nThe original header could not be fully compared. The backup may not belong to this image. {}", limitations.join("; "))
    };
    Ok(format!("Recovery copy saved at {}. The backup passphrase works on the restored header. The original was not modified.{warning}\nKeep the original closed. Import the new file with read-only mounting and verify your actual data before relying on it.", destination.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    use std::os::unix::process::ExitStatusExt;

    fn staged_test_file(publication: &Publication) -> Result<(tempfile::TempDir, File)> {
        let (stage, directory) = publication.stage(".publication-test-")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(fd_path(&directory).join("staged"))?;
        file.write_all(b"verified data")?;
        Ok((stage, file))
    }

    #[test]
    fn publication_rejects_replaced_destination_directory() -> Result<()> {
        let fixture = host::private_tempdir(&std::env::temp_dir(), ".publication-test-")?;
        let chosen = fixture.path().join("chosen");
        let moved = fixture.path().join("moved");
        fs::DirBuilder::new().mode(0o700).create(&chosen)?;
        let destination = chosen.join("new.img");
        let publication = Publication::new(&destination)?;
        let (stage, file) = staged_test_file(&publication)?;

        fs::rename(&chosen, &moved)?;
        fs::DirBuilder::new().mode(0o700).create(&chosen)?;
        assert!(publication
            .publish(&file)
            .unwrap_err()
            .to_string()
            .contains("changed"));
        assert!(!destination.exists());
        assert!(!moved.join("new.img").exists());
        drop(stage);
        assert!(fs::read_dir(&moved)?.next().is_none());
        Ok(())
    }

    #[test]
    fn publication_rejects_substituted_directory_symlink() -> Result<()> {
        let fixture = host::private_tempdir(&std::env::temp_dir(), ".publication-test-")?;
        let chosen = fixture.path().join("chosen");
        let moved = fixture.path().join("moved");
        fs::DirBuilder::new().mode(0o700).create(&chosen)?;
        let destination = chosen.join("new.img");
        let publication = Publication::new(&destination)?;
        let (_stage, file) = staged_test_file(&publication)?;

        fs::rename(&chosen, &moved)?;
        symlink(&moved, &chosen)?;
        assert!(publication
            .publish(&file)
            .unwrap_err()
            .to_string()
            .contains("changed"));
        assert!(!moved.join("new.img").exists());
        assert_eq!(fs::read_link(&chosen)?, moved);
        Ok(())
    }

    #[test]
    fn publication_never_replaces_files_or_follows_destination_symlinks() -> Result<()> {
        let fixture = host::private_tempdir(&std::env::temp_dir(), ".publication-test-")?;
        let destination = fixture.path().join("destination");
        let target = fixture.path().join("unrelated");
        let publication = Publication::new(&destination)?;
        let (_stage, file) = staged_test_file(&publication)?;

        fs::write(&destination, b"existing")?;
        assert!(Publication::new(&destination).is_err());
        assert!(publication.publish(&file).is_err());
        assert_eq!(fs::read(&destination)?, b"existing");

        fs::remove_file(&destination)?;
        symlink(&target, &destination)?;
        assert!(Publication::new(&destination).is_err());
        assert!(publication.publish(&file).is_err());
        assert_eq!(fs::read_link(&destination)?, target);
        assert!(!target.exists());

        fs::remove_file(&destination)?;
        publication.publish(&file)?;
        assert_eq!(fs::read(&destination)?, b"verified data");
        let published = fs::symlink_metadata(&destination)?;
        assert_eq!(
            FileIdentity::from_metadata(&published),
            FileIdentity::from_metadata(&file.metadata()?)
        );
        assert_eq!(published.mode() & 0o7777, 0o600);
        Ok(())
    }

    #[test]
    fn verify_distinguishes_tool_failures_from_invalid_images() {
        for (code, stderr, expected) in [
            (127, "", "program loader"),
            (
                127,
                "error while loading shared libraries",
                "system library",
            ),
            (126, "", "could not be executed"),
            (124, "", "timed out"),
            (1, "", "LUKS header"),
        ] {
            let output = Output {
                status: std::process::ExitStatus::from_raw(code << 8),
                stdout: Vec::new(),
                stderr: format!("{stderr}\nprivate tool output").into_bytes(),
            };
            let error = command_failure::<()>("Verify LUKS image", &output).unwrap_err();
            assert!(error.to_string().contains(expected));
            assert!(!error.to_string().contains("private tool output"));
        }
    }

    #[test]
    #[ignore = "requires host cryptsetup and timeout"]
    fn disposable_images_use_host_tools_and_validate_credentials() -> Result<()> {
        let directory = host::private_tempdir(&std::env::temp_dir(), ".luks-tools-test-")?;
        let bytes = 128 * 1024 * 1024;
        let passphrase = "disposable test passphrase";
        for (name, full) in [("sparse.img", false), ("allocated.img", true)] {
            let path = directory.path().join(name);
            let (_, image) =
                backend::prepare_create(&path, bytes, full, name.into(), false, |_| {})?;
            assert_eq!(fs::read_link(fd_path(&image))?, path.canonicalize()?);
            let metadata = image.metadata()?;
            assert_eq!(metadata.len(), bytes);
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert_eq!(metadata.blocks() * 512 >= bytes, full);
            assert!(verify_luks_file(&image)
                .unwrap_err()
                .to_string()
                .contains("LUKS header"));
            let mut format = command("luksFormat", &[&image])?;
            format
                .args(["--type", "luks2", "--batch-mode", "--key-file", "-"])
                .arg(fd_path(&image));
            run(format, "Format disposable image", Some(passphrase))?;
            verify_luks_file(&image)?;
            test_passphrase(&image, passphrase)?;
            assert!(test_passphrase(&image, "incorrect test passphrase")
                .unwrap_err()
                .to_string()
                .contains("credential did not match"));

            if !full {
                let destination = directory.path().join("exported.header");
                let publication = Publication::new(&destination)?;
                let (_stage, stage_dir) = publication.stage(".header-test-")?;
                let backup = create_backup(&image, &stage_dir, "header")?;
                publication.publish(&backup)?;
                assert!(equal_files(open_backup(&destination)?, backup)?);
                let binary = [0, 254, 1, 128, 0];
                let key = memory_key_bytes(&binary)?;
                let mut add = command("luksAddKey", &[&image, &key])?;
                add.args(["--batch-mode", "--key-file", "-"])
                    .arg(fd_path(&image))
                    .arg(fd_path(&key));
                run(add, "Add disposable key", Some(passphrase))?;
                test_keyfile_slot(&image, &binary, None)?;
                assert!(!credential_matches(&image, &[0, 254, 0], None)?);
            }
        }
        Ok(())
    }

    #[test]
    fn credential_checks_do_not_treat_tool_errors_as_wrong_passphrases() {
        assert!(credential_verdict(Some(0), b"").unwrap());
        assert!(!credential_verdict(Some(2), b"No key available with this passphrase.\n").unwrap());
        assert!(credential_verdict(Some(2), b"Permission denied").is_err());
        assert!(credential_verdict(Some(3), b"No key available with this passphrase.").is_err());
        assert!(credential_verdict(None, b"").is_err());
        assert!(credential_verdict(Some(124), b"No key available with this passphrase.").is_err());
        assert!(credential_verdict(Some(137), b"").is_err());
        assert_eq!(unique_matching_slot(&[3]).unwrap(), 3);
        assert!(unique_matching_slot(&[]).is_err());
        assert!(unique_matching_slot(&[2, 3]).is_err());
    }

    #[test]
    fn passphrase_transitions_preserve_unrelated_keyslots() {
        let before = growth_header();
        let mut added = before.clone();
        added["keyslots"]["2"] = serde_json::json!({"type":"luks2"});
        added["digests"]["0"]["keyslots"] = serde_json::json!(["0", "2"]);
        assert!(verify_slot_transition(&before, &added, &[0, 2], &[0]).is_ok());
        assert!(verify_slot_transition(&before, &added, &[0, 1], &[0]).is_err());
        added["keyslots"]["0"]["key_size"] = serde_json::json!(64);
        assert!(verify_slot_transition(&before, &added, &[0, 2], &[0]).is_err());
    }

    fn growth_header() -> Value {
        serde_json::json!({
            "keyslots": {"0":{"type":"luks2"}},
            "tokens": {},
            "segments": {"0":{"type":"crypt","offset":"16777216","size":"dynamic","sector_size":4096}},
            "digests": {"0":{"segments":["0"],"keyslots":["0"]}},
            "config": {}
        })
    }

    #[test]
    fn memory_key_is_binary_and_sealed() {
        let bytes = [0u8, 255, 10, 128];
        let mut key = memory_key_bytes(&bytes).unwrap();
        let mut read = [0u8; 4];
        key.read_exact(&mut read).unwrap();
        assert_eq!(read, bytes);
        assert!(key.set_len(1).is_err());
        assert!(key.write_all(b"x").is_err());
    }

    #[test]
    fn growth_capacity_checks_are_conservative() {
        let header = growth_header();
        assert_eq!(
            growth_capacities(&header, GIB, 2 * GIB).unwrap(),
            (GIB - 16777216, 2 * GIB - 16777216)
        );
        assert!(growth_capacities(&header, GIB, GIB).is_err());
        assert!(growth_capacities(&header, 2 * GIB, GIB).is_err());
        assert!(growth_capacities(&header, GIB, EXPANSION_MAX + GIB).is_err());
        assert!(growth_capacities(&header, GIB, 2 * GIB + 1).is_err());
        assert!(growth_capacities(&header, GIB + 1, 2 * GIB).is_err());
    }

    #[test]
    fn expansion_rejects_nonstandard_segments() {
        let mut header = growth_header();
        header["segments"]["0"]["size"] = serde_json::json!("1073741824");
        assert!(growth_capacities(&header, GIB, 2 * GIB).is_err());
        header = growth_header();
        header["segments"]["0"]["integrity"] = serde_json::json!({"type":"hmac-sha256"});
        assert!(growth_capacities(&header, GIB, 2 * GIB).is_err());
        header = growth_header();
        header["config"]["requirements"] = serde_json::json!({"mandatory":["online-reencrypt"]});
        assert!(growth_capacities(&header, GIB, 2 * GIB).is_err());
    }

    #[test]
    fn keyslot_numbers_are_sorted_and_validated() {
        let value = serde_json::json!({"keyslots":{"10":{"type":"luks2"},"2":{"type":"luks2"}}});
        assert_eq!(active_slots(&value).unwrap(), vec![2, 10]);
        let invalid = serde_json::json!({"keyslots":{"32":{"type":"luks2"}}});
        assert!(active_slots(&invalid).is_err());
    }

    #[test]
    fn sparse_copy_preserves_contents_and_size() {
        let mut source = tempfile::tempfile().unwrap();
        let mut target = tempfile::tempfile().unwrap();
        source.set_len(4 * 1024 * 1024).unwrap();
        source.seek(SeekFrom::Start(1024 * 1024)).unwrap();
        source.write_all(b"encrypted extent").unwrap();
        copy_sparse(&mut source, &mut target, 4 * 1024 * 1024).unwrap();
        source.seek(SeekFrom::Start(0)).unwrap();
        target.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(
            source.metadata().unwrap().len(),
            target.metadata().unwrap().len()
        );
        assert!(equal_files(source, target).unwrap());
    }

    #[test]
    fn keyslot_references_do_not_change_volume_digest_comparison() {
        let before =
            serde_json::json!({"digests":{"0":{"type":"pbkdf2","digest":"abc","keyslots":["0"]}}});
        let after =
            serde_json::json!({"digests":{"0":{"type":"pbkdf2","digest":"abc","keyslots":["1"]}}});
        let wrong =
            serde_json::json!({"digests":{"0":{"type":"pbkdf2","digest":"def","keyslots":["0"]}}});
        assert_eq!(
            normalized_digests(&before).unwrap(),
            normalized_digests(&after).unwrap()
        );
        assert_ne!(
            normalized_digests(&before).unwrap(),
            normalized_digests(&wrong).unwrap()
        );
    }

    #[test]
    fn removal_requires_an_independent_remaining_slot() {
        assert!(slots_after_removal(&[0], 0, 0).is_err());
        assert!(slots_after_removal(&[0, 2], 0, 0).is_err());
        assert!(slots_after_removal(&[0, 2], 0, 1).is_err());
        assert!(slots_after_removal(&[0, 2], 3, 0).is_err());
        assert_eq!(slots_after_removal(&[0, 2, 4], 2, 4).unwrap(), vec![0, 4]);
    }

    #[test]
    fn keyslot_description_contains_only_display_parameters() {
        let value = serde_json::json!({"key_size":64,"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2,"salt":"not-displayed"}});
        let text = slot_summary(&value);
        assert!(text.contains("512 bits"));
        assert!(text.contains("65536 KiB"));
        assert!(!text.contains("not-displayed"));
    }

    #[test]
    fn passphrase_policy() {
        assert!(validate_secrets("old", "new").is_err());
        assert!(validate_secrets("same passphrase", "same passphrase").is_err());
        assert!(validate_secrets("old", "a different passphrase").is_ok());
    }
}
