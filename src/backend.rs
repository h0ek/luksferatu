use crate::config::{regular_file, AccessPath, FileIdentity, Profile};
use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;
use zbus::proxy::MethodFlags;
use zbus::wire::DynamicDeserialize;
use zbus::{
    block_on, connection::Builder, Array, Connection, DynamicType, Fd, OwnedFd, OwnedObjectPath,
    OwnedVariant, Proxy, Type, Variant,
};
use zeroize::Zeroizing;

const SERVICE: &str = "org.freedesktop.UDisks2";
const ROOT: &str = "/org/freedesktop/UDisks2";
const MANAGER: &str = "/org/freedesktop/UDisks2/Manager";
const PREFIX: &str = "org.freedesktop.UDisks2.";
const AUTOCLEAR: u32 = 4;

type Options<'a> = HashMap<&'a str, Variant<'a>>;
type Managed = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedVariant>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Closed,
    Locked,
    Unlocked,
    Mounted(PathBuf),
    Missing,
    Unverified,
    Changed,
    Unknown(String),
}

impl State {
    pub fn label(&self) -> String {
        match self {
            Self::Closed => "Closed".into(),
            Self::Locked => "Attached, locked".into(),
            Self::Unlocked => "Unlocked".into(),
            Self::Mounted(path) => format!("Mounted · {}", path.display()),
            Self::Missing => "Image missing".into(),
            Self::Unverified => "Identity verification required".into(),
            Self::Changed => "File identity changed · operations blocked".into(),
            Self::Unknown(error) => format!("Unavailable · {error}"),
        }
    }

    pub fn active(&self) -> bool {
        matches!(self, Self::Locked | Self::Unlocked | Self::Mounted(_))
    }

    pub fn can_attempt_close(&self, profile: &Profile) -> bool {
        profile.identity.is_some() && (self.active() || matches!(self, Self::Unknown(_)))
    }
}

fn read_connection() -> zbus::Result<Connection> {
    block_on(
        Builder::system()
            .method_timeout(Duration::from_secs(8))
            .build(),
    )
}

struct DeviceProxy<'a>(Proxy<'a>);

impl DeviceProxy<'_> {
    fn get_property<T: DeserializeOwned + Type>(&self, property: &str) -> zbus::Result<T> {
        block_on(self.0.get_property(property))
    }

    fn call<B, R>(&self, method: &str, body: &B) -> zbus::Result<R>
    where
        B: Serialize + DynamicType,
        R: for<'d> DynamicDeserialize<'d>,
    {
        block_on(self.0.call(method, body))
    }
}

fn proxy<'a>(
    connection: &'a Connection,
    path: &'a str,
    interface: &str,
) -> Result<DeviceProxy<'a>> {
    Ok(DeviceProxy(block_on(Proxy::new(
        connection,
        SERVICE,
        path,
        format!("{PREFIX}{interface}"),
    ))?))
}

fn options() -> Options<'static> {
    HashMap::new()
}

fn managed(connection: &Connection) -> Result<Managed> {
    Ok(block_on(async {
        Proxy::new(
            connection,
            SERVICE,
            ROOT,
            "org.freedesktop.DBus.ObjectManager",
        )
        .await?
        .call("GetManagedObjects", &())
        .await
    })?)
}

fn attach(connection: &Connection, file: &File, read_only: bool) -> Result<OwnedObjectPath> {
    let manager = proxy(connection, MANAGER, "Manager")?;
    let mut opts = options();
    opts.insert("read-only", Variant::from(read_only));
    opts.insert("no-part-scan", Variant::from(true));
    manager.call("LoopSetup", &(Fd::from(file), opts)).context(
        "UDisks2 LoopSetup did not return a confirmed device. Check whether a mapping was created before removing the image",
    )
}

fn close_options(automatic: bool) -> Options<'static> {
    let mut opts = options();
    if automatic {
        opts.insert("auth.no_user_interaction", Variant::from(true));
    }
    opts
}

fn detach(connection: &Connection, path: &str, automatic: bool) -> Result<()> {
    proxy(connection, path, "Loop")?.call::<_, ()>("Delete", &(close_options(automatic),))?;
    Ok(())
}

fn cleartext(connection: &Connection, path: &str) -> Result<OwnedObjectPath> {
    Ok(proxy(connection, path, "Encrypted")?.get_property("CleartextDevice")?)
}

fn mounts(connection: &Connection, path: &str) -> Result<Vec<PathBuf>> {
    let values: Vec<Vec<u8>> =
        proxy(connection, path, "Filesystem")?.get_property("MountPoints")?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            let bytes = value.strip_suffix(&[0]).unwrap_or(&value);
            if bytes.is_empty() {
                None
            } else {
                Some(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
            }
        })
        .collect())
}

#[repr(C)]
struct LoopInfo64 {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encryption_type: u32,
    encryption_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encryption_key: [u8; 32],
    init: [u64; 2],
}

const _: () = assert!(std::mem::size_of::<LoopInfo64>() == 232);

struct LoopObservation {
    object: Option<OwnedObjectPath>,
    identity: FileIdentity,
    owner: Option<u32>,
    offset: u64,
    size_limit: u64,
    backing_path: PathBuf,
}

fn kernel_loops() -> Result<HashMap<u64, PathBuf>> {
    let mut result = HashMap::new();
    for entry in fs::read_dir("/sys/block").context("Inspect kernel block devices")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(number) = name.strip_prefix("loop") else {
            continue;
        };
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        match fs::metadata(entry.path().join("loop")) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!("Unexpected kernel loop state"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
        let number = sysfs_device_number(&entry.path().join("dev"))?;
        if result
            .insert(number, Path::new("/dev").join(name))
            .is_some()
        {
            bail!("Duplicate kernel loop device");
        }
    }
    Ok(result)
}

fn block_number(interfaces: &HashMap<String, HashMap<String, OwnedVariant>>) -> Result<u64> {
    Ok(interfaces
        .get("org.freedesktop.UDisks2.Block")
        .context("Missing block interface")?
        .get("DeviceNumber")
        .context("Missing block device number")?
        .try_clone()?
        .try_into()?)
}

fn sysfs_device_number(path: &Path) -> Result<u64> {
    let text = fs::read_to_string(path)?;
    let (major, minor) = text
        .trim()
        .split_once(':')
        .context("Invalid kernel device number")?;
    Ok(libc::makedev(major.parse::<u32>()?, minor.parse::<u32>()?))
}

fn kernel_has_holder(number: u64, holder: u64) -> Result<bool> {
    let directory = format!(
        "/sys/dev/block/{}:{}/holders",
        libc::major(number),
        libc::minor(number)
    );
    for entry in fs::read_dir(directory)? {
        let path = entry?.path().join("dev");
        match sysfs_device_number(&path) {
            Ok(observed) if observed == holder => return Ok(true),
            Ok(_) => (),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

fn loop_inspection_options(interactive: bool) -> Options<'static> {
    HashMap::from([
        ("auth.no_user_interaction", Variant::from(!interactive)),
        ("flags", Variant::from(libc::O_NONBLOCK | libc::O_CLOEXEC)),
    ])
}

fn open_device(block: &Proxy<'_>, interactive: bool) -> Result<OwnedFd> {
    let flags = if interactive {
        MethodFlags::ALLOW_INTERACTIVE_AUTH
    } else {
        MethodFlags::empty()
    };
    block_on(block.call_with_flags(
        "OpenDevice",
        flags,
        &("r", loop_inspection_options(interactive)),
    ))?
    .context("UDisks2 OpenDevice returned no reply")
}

fn read_loop_info(file: &File, number: u64) -> Result<LoopInfo64> {
    let metadata = file.metadata()?;
    if !metadata.file_type().is_block_device() || metadata.rdev() != number {
        bail!("The loop file descriptor does not match the kernel device");
    }
    let mut info = std::mem::MaybeUninit::<LoopInfo64>::zeroed();
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x4C05 as _, info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Read actual kernel loop identity");
    }
    let info = unsafe { info.assume_init() };
    if info.inode == 0 {
        bail!("The kernel did not provide a backing inode");
    }
    Ok(info)
}

fn loop_information(
    connection: &Connection,
    device: Option<&OwnedObjectPath>,
    node: &Path,
    number: u64,
    interactive: bool,
) -> Result<(LoopInfo64, File)> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(node)
    {
        Ok(file) => file,
        Err(direct_error) => {
            let device = device.with_context(|| {
                format!(
                    "{} has no UDisks2 block object and direct open failed ({direct_error})",
                    node.display()
                )
            })?;
            let block = proxy(connection, device.as_str(), "Block")?;
            let hint_system = block.get_property::<bool>("HintSystem").ok();
            let authorization = match hint_system {
                Some(true) => "org.freedesktop.udisks2.open-device-system",
                Some(false) => "org.freedesktop.udisks2.open-device",
                None => "org.freedesktop.udisks2.open-device[-system]",
            };
            let fd = open_device(&block.0, interactive).with_context(|| {
                format!(
                    "{} ({device}): direct open failed ({direct_error}); UDisks2 OpenDevice mode r, interaction {}, action {authorization}, caller {}",
                    node.display(),
                    if interactive { "allowed" } else { "disabled" },
                    connection.unique_name().map_or("unknown", |name| name.as_str()),
                )
            })?;
            File::from(fd.as_fd().try_clone_to_owned()?)
        }
    };
    Ok((read_loop_info(&file, number)?, file))
}

fn loop_properties(
    interfaces: &HashMap<String, HashMap<String, OwnedVariant>>,
) -> (Option<u32>, PathBuf) {
    let Some(properties) = interfaces.get("org.freedesktop.UDisks2.Loop") else {
        return (None, PathBuf::new());
    };
    let owner = properties
        .get("SetupByUID")
        .and_then(|value| u32::try_from(value).ok());
    let backing: Vec<u8> = properties
        .get("BackingFile")
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| value.try_into().ok())
        .unwrap_or_default();
    let backing = backing.strip_suffix(&[0]).unwrap_or(&backing);
    (
        owner,
        PathBuf::from(std::ffi::OsString::from_vec(backing.to_vec())),
    )
}

#[derive(Default)]
struct LoopInventory {
    observed: Vec<LoopObservation>,
    unresolved: Vec<anyhow::Error>,
}

impl LoopInventory {
    fn select(
        &self,
        path: &Path,
        identity: FileIdentity,
        require_complete: bool,
    ) -> Result<Option<OwnedObjectPath>> {
        let found = find_loop(&self.observed, path, identity)?;
        if let Some(error) = self.unresolved.first() {
            if require_complete || found.is_none() {
                bail!("Cannot confirm the image's loop state: {error:#}");
            }
        }
        Ok(found)
    }
}

fn loop_inventory(
    connection: &Connection,
    objects: &Managed,
    interactive: bool,
    held: Option<&VerifiedLoop>,
) -> Result<LoopInventory> {
    let mut retained = retained_loops().inspect(|entry| entry.check(objects));
    let kernel = kernel_loops()?;
    let mut blocks = HashMap::new();
    for (device, interfaces) in objects {
        if let Ok(number) = block_number(interfaces) {
            if kernel.contains_key(&number) && blocks.insert(number, (device, interfaces)).is_some()
            {
                bail!("Multiple UDisks2 block objects report the same kernel loop device");
            }
        }
    }
    let mut inventory = LoopInventory::default();
    let mut devices: Vec<_> = kernel.iter().collect();
    devices.sort_unstable_by_key(|(_, node)| *node);
    for (&number, node) in devices {
        let block = blocks.get(&number);
        let object = block.map(|(device, _)| *device);
        let info = if let Some(held) = held.filter(|held| held.number == number) {
            read_loop_info(&held.file, number)
        } else {
            inspect_or_open(retained.remove(&number), || {
                loop_information(connection, object, node, number, interactive)
                    .map(|(info, _)| info)
            })
        };
        match info {
            Ok(info) => {
                let (owner, backing_path) = block
                    .map(|(_, interfaces)| loop_properties(interfaces))
                    .unwrap_or_default();
                inventory.observed.push(LoopObservation {
                    object: object.cloned(),
                    identity: FileIdentity::from_parts(info.device, info.inode),
                    owner,
                    offset: info.offset,
                    size_limit: info.size_limit,
                    backing_path,
                });
            }
            Err(error) => {
                if interactive && authorization_dismissed(&error) {
                    return Err(error);
                }
                inventory
                    .unresolved
                    .push(error.context(format!("Inspect kernel loop {}", node.display())));
            }
        }
    }
    if kernel_loops()? != kernel {
        bail!("The kernel loop inventory changed during inspection");
    }
    Ok(inventory)
}

fn authorization_dismissed(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<zbus::Error>(),
            Some(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.UDisks2.Error.NotAuthorizedDismissed"
        )
    })
}

fn inspect_or_open(
    retained: Option<LoopInfo64>,
    open: impl FnOnce() -> Result<LoopInfo64>,
) -> Result<LoopInfo64> {
    retained.map_or_else(open, Ok)
}

fn find_loop(
    observed: &[LoopObservation],
    path: &Path,
    identity: FileIdentity,
) -> Result<Option<OwnedObjectPath>> {
    let mut found = None;
    for device in observed {
        if device.identity != identity {
            continue;
        }
        if device.owner != Some(unsafe { libc::geteuid() }) {
            bail!("This image is attached outside your UDisks2 session");
        }
        if device.backing_path != path || device.offset != 0 || device.size_limit != 0 {
            bail!("This image is attached through an unexpected path or loop layout");
        }
        if found.is_some() {
            bail!("Multiple loop devices refer to this image");
        }
        found = Some(
            device
                .object
                .clone()
                .context("The matching kernel loop has no UDisks2 object")?,
        );
    }
    Ok(found)
}

fn current_loop(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    interactive: bool,
) -> Result<Option<OwnedObjectPath>> {
    if FileIdentity::read(path)? != identity {
        bail!("Image identity changed");
    }
    let inventory = loop_inventory(connection, &managed(connection)?, interactive, None)?;
    let result = inventory.select(path, identity, true)?;
    if FileIdentity::read(path)? != identity {
        bail!("Image identity changed during loop inspection");
    }
    Ok(result)
}

fn still_attached(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    expected: &OwnedObjectPath,
    interactive: bool,
) -> Result<bool> {
    match current_loop(connection, path, identity, interactive)? {
        None => Ok(false),
        Some(device) if &device == expected => Ok(true),
        Some(_) => bail!("Loop device changed during the operation"),
    }
}

fn verify_backing(
    connection: &Connection,
    device: &OwnedObjectPath,
    clear: &OwnedObjectPath,
) -> Result<()> {
    if clear.as_str() == "/" {
        bail!("The encrypted mapping is not open.");
    }
    let backing: OwnedObjectPath =
        proxy(connection, clear.as_str(), "Block")?.get_property("CryptoBackingDevice")?;
    if &backing != device {
        bail!("The decrypted device does not match the expected encrypted image.");
    }
    Ok(())
}

fn check_read_only_mapping(
    connection: &Connection,
    clear: &OwnedObjectPath,
    profile: &Profile,
) -> Result<()> {
    if profile.read_only
        && !proxy(connection, clear.as_str(), "Block")?.get_property::<bool>("ReadOnly")?
    {
        bail!("The existing mapping is writable but this container requires read-only access");
    }
    Ok(())
}

fn verify_mount_mapping(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    clear: &OwnedObjectPath,
    read_only: bool,
    held: &VerifiedLoop,
) -> Result<()> {
    verify_held_attachment(connection, path, identity, device, held)?;
    if &cleartext(connection, device.as_str())? != clear {
        bail!("The encrypted mapping changed.");
    }
    verify_backing(connection, device, clear)?;
    let observed: bool = proxy(connection, clear.as_str(), "Block")?.get_property("ReadOnly")?;
    if observed != read_only {
        bail!("The decrypted device has an unexpected read-only state.");
    }
    Ok(())
}

fn blank_loop(interfaces: &HashMap<String, HashMap<String, OwnedVariant>>) -> Result<()> {
    for name in [
        "Encrypted",
        "Filesystem",
        "PartitionTable",
        "Partition",
        "Swapspace",
    ] {
        if interfaces.contains_key(&format!("{PREFIX}{name}")) {
            bail!("The incomplete loop device has a recognized storage interface; manual inspection is required");
        }
    }
    let block = interfaces
        .get("org.freedesktop.UDisks2.Block")
        .context("Missing block interface")?;
    for property in ["IdType", "IdUsage"] {
        let value: String = block
            .get(property)
            .context("Missing block identity property")?
            .try_clone()?
            .try_into()?;
        if !value.is_empty() {
            bail!("The incomplete loop device is not known to be blank");
        }
    }
    let number = block_number(interfaces)?;
    let holders = format!(
        "/sys/dev/block/{}:{}/holders",
        libc::major(number),
        libc::minor(number)
    );
    if fs::read_dir(holders)?.next().transpose()?.is_some() {
        bail!("The incomplete loop device still has dependent devices");
    }
    Ok(())
}

struct VerifiedLoop {
    file: File,
    number: u64,
}

struct RetainedLoop {
    held: VerifiedLoop,
    image: PathBuf,
    identity: FileIdentity,
    object: OwnedObjectPath,
    clear: OwnedObjectPath,
    holder: u64,
}

impl RetainedLoop {
    fn check(&self, objects: &Managed) -> Result<LoopInfo64> {
        self.check_mapping(objects)?;
        self.check_kernel()
    }

    fn check_mapping(&self, objects: &Managed) -> Result<()> {
        check_loop_object(objects, &self.object, self.held.number, &self.image)?;
        let properties = objects[&self.object]
            .get("org.freedesktop.UDisks2.Encrypted")
            .context("The retained loop has no encrypted interface")?;
        let clear: OwnedObjectPath = properties
            .get("CleartextDevice")
            .context("Missing cleartext device")?
            .try_clone()?
            .try_into()?;
        let clear_interfaces = objects
            .get(&self.clear)
            .context("The retained cleartext device disappeared")?;
        let backing: OwnedObjectPath = clear_interfaces
            .get("org.freedesktop.UDisks2.Block")
            .and_then(|block| block.get("CryptoBackingDevice"))
            .context("Missing encryption backing device")?
            .try_clone()?
            .try_into()?;
        if clear != self.clear
            || backing != self.object
            || block_number(clear_interfaces)? != self.holder
        {
            bail!("The retained encrypted mapping changed");
        }
        Ok(())
    }

    fn check_kernel(&self) -> Result<LoopInfo64> {
        let info = read_loop_info(&self.held.file, self.held.number)?;
        self.check_kernel_state(info, kernel_has_holder)
    }

    fn check_kernel_state(
        &self,
        info: LoopInfo64,
        has_holder: impl FnOnce(u64, u64) -> Result<bool>,
    ) -> Result<LoopInfo64> {
        check_loop_binding(&info, &self.image, self.identity)?;
        if info.flags & AUTOCLEAR == 0 || !has_holder(self.held.number, self.holder)? {
            bail!("The retained loop lost autoclear or its kernel cleartext holder");
        }
        Ok(info)
    }
}

#[derive(Default)]
struct RetainedLoops(HashMap<u64, RetainedLoop>);

impl RetainedLoops {
    fn inspect(
        &mut self,
        mut check: impl FnMut(&RetainedLoop) -> Result<LoopInfo64>,
    ) -> HashMap<u64, LoopInfo64> {
        let mut observed = HashMap::new();
        self.0.retain(|number, entry| {
            if let Ok(info) = check(entry) {
                observed.insert(*number, info);
                true
            } else {
                false
            }
        });
        observed
    }

    fn verified(
        &mut self,
        number: u64,
        check: impl FnOnce(&RetainedLoop) -> Result<LoopInfo64>,
    ) -> Result<Option<VerifiedLoop>> {
        let Some(entry) = self.0.get(&number) else {
            return Ok(None);
        };
        if let Err(error) = check(entry) {
            self.0.remove(&number);
            return Err(error);
        }
        Ok(Some(VerifiedLoop {
            number,
            file: entry.held.file.try_clone()?,
        }))
    }

    fn release(&mut self, held: VerifiedLoop) {
        self.0.remove(&held.number);
    }
}

static RETAINED_LOOPS: LazyLock<Mutex<RetainedLoops>> =
    LazyLock::new(|| Mutex::new(RetainedLoops::default()));

fn retained_loops() -> MutexGuard<'static, RetainedLoops> {
    RETAINED_LOOPS.lock().unwrap_or_else(|error| {
        let mut cache = error.into_inner();
        cache.0.clear();
        RETAINED_LOOPS.clear_poison();
        cache
    })
}

fn check_loop_object(
    objects: &Managed,
    device: &OwnedObjectPath,
    number: u64,
    path: &Path,
) -> Result<()> {
    let interfaces = objects
        .get(device)
        .context("The verified loop object disappeared")?;
    let (owner, backing) = loop_properties(interfaces);
    if block_number(interfaces)? != number
        || owner != Some(unsafe { libc::geteuid() })
        || backing != path
    {
        bail!("{device}: UDisks2 reports backing path {backing:?} and setup UID {owner:?}; these do not verify the expected image {path:?}");
    }
    Ok(())
}

fn remember_attachment(
    objects: &Managed,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    clear: &OwnedObjectPath,
    holder: u64,
    held: &VerifiedLoop,
) -> Result<bool> {
    if held.check(path, identity)?.flags & AUTOCLEAR == 0 {
        return Ok(false);
    }
    let fd = held.file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || descriptor_flags < 0
        || descriptor_flags & libc::FD_CLOEXEC == 0
    {
        bail!("The verified device descriptor is not read-only and close-on-exec");
    }
    let entry = RetainedLoop {
        held: VerifiedLoop {
            number: held.number,
            file: held.file.try_clone()?,
        },
        image: path.to_owned(),
        identity,
        object: device.clone(),
        clear: clear.clone(),
        holder,
    };
    entry.check(objects)?;
    retained_loops().0.insert(held.number, entry);
    Ok(true)
}

impl VerifiedLoop {
    fn check(&self, path: &Path, identity: FileIdentity) -> Result<LoopInfo64> {
        let info = read_loop_info(&self.file, self.number)?;
        check_loop_binding(&info, path, identity)?;
        Ok(info)
    }
}

fn check_loop_binding(info: &LoopInfo64, path: &Path, identity: FileIdentity) -> Result<()> {
    if FileIdentity::from_parts(info.device, info.inode) != identity
        || info.offset != 0
        || info.size_limit != 0
        || FileIdentity::read(path)? != identity
    {
        bail!("The kernel loop identity, image path or loop layout changed");
    }
    Ok(())
}

fn verified_loop(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    interactive: bool,
) -> Result<Option<VerifiedLoop>> {
    let objects = managed(connection)?;
    let kernel = kernel_loops()?;
    let Some(interfaces) = objects.get(device) else {
        return Ok(None);
    };
    let number = block_number(interfaces)?;
    let Some(node) = kernel.get(&number) else {
        return Ok(None);
    };
    let cached = retained_loops().verified(number, |entry| entry.check(&objects));
    let held = match cached {
        Ok(Some(held)) => held,
        Ok(None) | Err(_) => {
            let (_, file) = loop_information(connection, Some(device), node, number, interactive)?;
            VerifiedLoop { file, number }
        }
    };
    held.check(path, identity)?;
    check_loop_object(&managed(connection)?, device, number, path)?;
    Ok(Some(held))
}

fn enable_autoclear(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    held: &VerifiedLoop,
) -> Result<()> {
    if held.check(path, identity)?.flags & AUTOCLEAR == 0 {
        proxy(connection, device.as_str(), "Loop")?
            .call::<_, ()>("SetAutoclear", &(true, close_options(true)))
            .context("Enable automatic detachment for the verified loop")?;
    }
    if held.check(path, identity)?.flags & AUTOCLEAR == 0 {
        bail!("The kernel did not confirm loop autoclear");
    }
    Ok(())
}

fn verify_held_attachment(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    held: &VerifiedLoop,
) -> Result<()> {
    let inventory = loop_inventory(connection, &managed(connection)?, true, Some(held))?;
    if inventory.select(path, identity, true)?.as_ref() != Some(device) {
        bail!("The verified attachment is no longer the expected loop device");
    }
    held.check(path, identity)?;
    Ok(())
}

fn wait_detached(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    interactive: bool,
) -> Result<()> {
    let mut last_error = None;
    for _ in 0..20 {
        match current_loop(connection, path, identity, false) {
            Ok(None) => return Ok(()),
            Ok(Some(other)) if &other != device => {
                bail!("A different loop device now refers to the image")
            }
            Ok(Some(_)) => last_error = None,
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if interactive && last_error.is_some() {
        match current_loop(connection, path, identity, true) {
            Ok(None) => return Ok(()),
            Ok(Some(other)) if &other != device => {
                bail!("A different loop device now refers to the image")
            }
            Ok(Some(_)) => last_error = None,
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(error).context("Detachment could not be confirmed"),
        None => bail!("Loop device remains attached"),
    }
}

fn close_loop(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
) -> Result<()> {
    close_loop_with_mode(connection, path, identity, device, false, false)
}

fn close_loop_with_mode(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    automatic: bool,
    allow_unformatted: bool,
) -> Result<()> {
    let Some(held) = verified_loop(connection, path, identity, device, !automatic)? else {
        return wait_detached(connection, path, identity, device, !automatic);
    };
    let objects = managed(connection)?;
    let interfaces = objects.get(device).context("Loop object disappeared")?;
    if !interfaces.contains_key("org.freedesktop.UDisks2.Encrypted") {
        if !allow_unformatted {
            bail!("The LUKS interface could not be verified");
        }
        blank_loop(interfaces)?;
        let no_clear = OwnedObjectPath::try_from("/")?;
        storage_jobs_idle(connection, device, &no_clear)?;
        let fresh = managed(connection)?;
        blank_loop(fresh.get(device).context("Loop object disappeared")?)?;
        return finish_detach(connection, path, identity, device, held, automatic);
    }
    let clear = cleartext(connection, device.as_str())?;
    storage_jobs_idle(connection, device, &clear)?;
    if clear.as_str() != "/" {
        verify_backing(connection, device, &clear)?;
        if !mounts(connection, clear.as_str())?.is_empty() {
            held.check(path, identity)?;
            proxy(connection, clear.as_str(), "Filesystem")?
                .call::<_, ()>("Unmount", &(close_options(automatic),))?;
        }
        let current_clear = cleartext(connection, device.as_str())?;
        if current_clear.as_str() != "/" {
            if current_clear != clear || !mounts(connection, current_clear.as_str())?.is_empty() {
                bail!("Filesystem is still mounted or its device changed");
            }
            verify_backing(connection, device, &current_clear)?;
            storage_jobs_idle(connection, device, &current_clear)?;
            held.check(path, identity)?;
            proxy(connection, device.as_str(), "Encrypted")?
                .call::<_, ()>("Lock", &(close_options(automatic),))?;
        }
    }
    let current_clear = cleartext(connection, device.as_str())?;
    if current_clear.as_str() != "/" {
        bail!("LUKS mapping is still unlocked");
    }
    storage_jobs_idle(connection, device, &current_clear)?;
    finish_detach(connection, path, identity, device, held, automatic)
}

fn finish_detach(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    held: VerifiedLoop,
    automatic: bool,
) -> Result<()> {
    let result = held
        .check(path, identity)
        .and_then(|_| detach(connection, device.as_str(), automatic));
    retained_loops().release(held);
    result?;
    wait_detached(connection, path, identity, device, !automatic)
}

fn open_image(path: &Path, read_only: bool, identity: FileIdentity) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(!read_only)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || FileIdentity::from_metadata(&metadata) != identity {
        bail!("Image changed before it could be opened");
    }
    Ok(file)
}

pub fn verify(path: &Path) -> Result<(PathBuf, FileIdentity)> {
    let path = regular_file(path)?;
    let identity = FileIdentity::read(&path)?;
    let file = open_image(&path, true, identity)?;
    crate::luks::verify_luks_file(&file)?;
    if regular_file(&path)? != path || FileIdentity::read(&path)? != identity {
        bail!("Image changed during verification.");
    }
    let connection = block_on(Connection::system())?;
    if current_loop(&connection, &path, identity, true)?.is_some() {
        bail!("Close the existing mapping before registering this image");
    }
    Ok((path, identity))
}

fn validated(profile: &Profile) -> Result<(PathBuf, FileIdentity)> {
    let identity = profile
        .identity
        .context("Verify this container identity first")?;
    let path = regular_file(&profile.path)?;
    if path != profile.path || FileIdentity::read(&path)? != identity {
        bail!("Image identity or path changed. Inspect the container before continuing.");
    }
    Ok((path, identity))
}

pub fn prepare_create(
    path: &Path,
    bytes: u64,
    full: bool,
    name: String,
    read_only: bool,
    progress: impl Fn(&'static str),
) -> Result<(Profile, File)> {
    progress("Preparing container file…");
    if !path.is_absolute() || bytes < 128 * 1024 * 1024 || bytes > i64::MAX as u64 {
        bail!("Invalid destination or capacity");
    }
    let parent = path
        .parent()
        .context("Missing parent directory")?
        .canonicalize()?;
    let filename = path.file_name().context("Missing container filename")?;
    let path = parent.join(filename);
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&parent)?;
    let anchored = crate::host::descriptor_path(&directory);
    let destination = anchored.join(filename);
    match fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
        Ok(_) => bail!("A file or link already exists at the requested destination"),
    }
    let staged = crate::host::private_tempfile(&anchored, ".luksferatu-image-")?;
    let file = staged.as_file();
    let identity = FileIdentity::from_metadata(&file.metadata()?);
    progress(if full {
        "Preallocating disk space…"
    } else {
        "Creating sparse file…"
    });
    let allocation = if full {
        let code = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, bytes as libc::off_t) };
        if code != 0 {
            Err(std::io::Error::from_raw_os_error(code))
        } else {
            Ok(())
        }
    } else {
        file.set_len(bytes)
    };
    allocation.context("Could not allocate the new container image")?;
    file.sync_all()?;
    staged
        .persist_noclobber(&destination)
        .map_err(|error| error.error)
        .context("Could not publish the prepared image without overwriting an existing file")?;
    directory.sync_all().with_context(|| {
        format!(
            "The image was retained at {}, but directory synchronization failed",
            path.display()
        )
    })?;
    let file = open_image(&path, false, identity)
        .context("Reopen the prepared image at its final path")?;
    Ok((
        Profile {
            name,
            path,
            read_only,
            identity: Some(identity),
            header_backup: None,
            recovery_only: true,
            access_path: None,
        },
        file,
    ))
}

pub fn complete_create(
    profile: &Profile,
    file: &File,
    secret: Zeroizing<String>,
    progress: impl Fn(&'static str),
) -> Result<()> {
    if !profile.recovery_only || secret.is_empty() || secret.len() > 4096 {
        bail!("Invalid tracked container or passphrase");
    }
    let (path, identity) = validated(profile)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || FileIdentity::from_metadata(&metadata) != identity
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        bail!("The tracked creation image changed");
    }
    let connection = block_on(Connection::system())?;
    if current_loop(&connection, &path, identity, true)
        .context("Creation preflight could not confirm detachment. No new loop was requested")?
        .is_some()
    {
        bail!("The new file is already attached; formatting cancelled");
    }
    progress("Attaching container…");
    let device =
        attach(&connection, file, false).context("Loop setup failed; tracked file retained")?;
    progress("Verifying loop identity. Authorization may be required…");
    let mut verified = false;
    let formatted: Result<()> = (|| {
        let held = verified_loop(&connection, &path, identity, &device, true)?
            .context("The new loop device disappeared before verification")?;
        verified = true;
        let objects = managed(&connection)?;
        blank_loop(objects.get(&device).context("Missing loop object")?)?;
        storage_jobs_idle(&connection, &device, &OwnedObjectPath::try_from("/")?)?;
        enable_autoclear(&connection, &path, identity, &device, &held)?;
        verify_held_attachment(&connection, &path, identity, &device, &held)?;
        progress("Creating LUKS2 header and ext4 filesystem…");
        let mut opts = HashMap::new();
        opts.insert("encrypt.type", Variant::from("luks2"));
        opts.insert("encrypt.passphrase", Variant::from(secret.as_str()));
        opts.insert("take-ownership", Variant::from(true));
        proxy(&connection, device.as_str(), "Block")?.call::<_, ()>("Format", &("ext4", opts))?;
        Ok(())
    })();
    drop(secret);
    if let Err(error) = formatted {
        let cleanup = close_loop_with_mode(&connection, &path, identity, &device, !verified, true);
        bail!(
            "Creation stopped after LoopSetup returned {device}: {error:#}. {} The tracked file was retained at {}. Keep the image until the loop state is confirmed.",
            cleanup_status(cleanup),
            path.display()
        );
    }
    progress("Locking and detaching container…");
    close_loop(&connection, &path, identity, &device)
        .context("Container created, but closure could not be confirmed. The tracked image may still be attached. Check it in Disks before using or deleting it")?;
    crate::luks::verify_luks_file(file)?;
    file.sync_all()?;
    Ok(())
}

fn status_identity(profile: &Profile) -> std::result::Result<FileIdentity, State> {
    match fs::symlink_metadata(&profile.path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(State::Missing),
        Err(error) => return Err(State::Unknown(error.to_string())),
        Ok(metadata) if !metadata.is_file() => return Err(State::Changed),
        Ok(_) => (),
    }
    let Some(identity) = profile.identity else {
        return Err(State::Unverified);
    };
    let path = regular_file(&profile.path).map_err(|error| State::Unknown(format!("{error:#}")))?;
    let observed =
        FileIdentity::read(&path).map_err(|error| State::Unknown(format!("{error:#}")))?;
    if path != profile.path || observed != identity {
        return Err(State::Changed);
    }
    Ok(identity)
}

fn profile_status(
    connection: &Connection,
    objects: &Managed,
    inventory: &LoopInventory,
    profile: &Profile,
    identity: FileIdentity,
    retain: bool,
) -> Result<(State, Option<u64>)> {
    if FileIdentity::read(&profile.path)? != identity {
        return Ok((State::Changed, None));
    }
    let Some(device) = inventory.select(&profile.path, identity, false)? else {
        return Ok((State::Closed, None));
    };
    if profile.recovery_only {
        let interfaces = objects
            .get(&device)
            .context("Missing tracked loop device")?;
        if !interfaces.contains_key("org.freedesktop.UDisks2.Encrypted") {
            blank_loop(interfaces)?;
            return Ok((State::Locked, None));
        }
    }
    let clear = cleartext(connection, device.as_str())?;
    if clear.as_str() == "/" {
        return Ok((State::Locked, None));
    }
    verify_backing(connection, &device, &clear)?;
    check_read_only_mapping(connection, &clear, profile)?;
    let held = verified_loop(connection, &profile.path, identity, &device, false)?
        .context("The verified loop disappeared while inspecting its mapping")?;
    let holder: u64 = proxy(connection, clear.as_str(), "Block")?.get_property("DeviceNumber")?;
    let state = mounts(connection, clear.as_str())?
        .into_iter()
        .next()
        .map(State::Mounted)
        .unwrap_or(State::Unlocked);
    held.check(&profile.path, identity)?;
    if cleartext(connection, device.as_str())? != clear || !kernel_has_holder(held.number, holder)?
    {
        bail!("The encrypted mapping changed while inspecting its mount");
    }
    if retain && !retained_loops().0.contains_key(&held.number) {
        remember_attachment(
            &managed(connection)?,
            &profile.path,
            identity,
            &device,
            &clear,
            holder,
            &held,
        )?;
    }
    let number = matches!(state, State::Mounted(_)).then_some(holder);
    Ok((state, number))
}

fn status_records(profiles: &[Profile], retain: bool) -> Vec<(State, Option<u64>)> {
    if retain {
        retained_loops().0.retain(|_, entry| {
            profiles.iter().any(|profile| {
                profile.path == entry.image && status_identity(profile).ok() == Some(entry.identity)
            })
        });
    }
    let snapshot = std::cell::OnceCell::new();
    profiles
        .iter()
        .map(|profile| {
            let identity = match status_identity(profile) {
                Ok(identity) => identity,
                Err(state) => return (state, None),
            };
            let result: &Result<_> = snapshot.get_or_init(|| {
                let objects = (|| {
                    let connection = read_connection()?;
                    let objects = managed(&connection)?;
                    Ok::<_, anyhow::Error>((connection, objects))
                })();
                if objects.is_err() && retain {
                    retained_loops()
                        .0
                        .retain(|_, entry| entry.check_kernel().is_ok());
                }
                let (connection, objects) = objects?;
                let inventory = loop_inventory(&connection, &objects, false, None)?;
                Ok((connection, objects, inventory))
            });
            match result {
                Ok((connection, objects, inventory)) => {
                    profile_status(connection, objects, inventory, profile, identity, retain)
                        .unwrap_or_else(|error| (State::Unknown(format!("{error:#}")), None))
                }
                Err(error) => (State::Unknown(format!("{error:#}")), None),
            }
        })
        .collect()
}

pub fn statuses(profiles: &[Profile]) -> Vec<State> {
    status_records(profiles, false)
        .into_iter()
        .map(|(state, _)| state)
        .collect()
}

pub fn statuses_with_access(profiles: &[Profile]) -> (Vec<State>, Vec<Option<String>>) {
    let lock = crate::access::guard();
    let records = status_records(profiles, lock.is_ok());
    let mut warnings = Vec::with_capacity(profiles.len());
    for (profile, (state, device)) in profiles.iter().zip(&records) {
        let warning = profile.access_path.as_ref().and_then(|access| {
            let result = if lock.is_err() {
                Err(anyhow!("Access path coordination failed"))
            } else {
                sync_access(
                    state,
                    *device,
                    |path, number| crate::access::publish(access, path, number),
                    || crate::access::hide_and_check(access),
                )
            };
            result.err().map(|error| format!("{error:#}"))
        });
        warnings.push(warning);
    }
    (
        records.into_iter().map(|(state, _)| state).collect(),
        warnings,
    )
}

fn sync_access(
    state: &State,
    device: Option<u64>,
    publish: impl FnOnce(&Path, u64) -> Result<()>,
    hide: impl FnOnce() -> Result<()>,
) -> Result<()> {
    match (state, device) {
        (State::Mounted(path), Some(number)) => publish(path, number),
        (State::Mounted(_), None) => {
            hide()?;
            bail!("Mounted filesystem identity could not be verified");
        }
        _ => hide(),
    }
}

pub fn prepare_access_change(
    profile: &Profile,
    desired: Option<crate::access::Destination>,
) -> Result<Option<crate::config::AccessPath>> {
    let _guard = crate::access::guard()?;
    maintenance_closed(profile)?;
    if let Some(old) = &profile.access_path {
        crate::access::hide(old)?;
    }
    desired.map(crate::access::create).transpose()
}

pub fn verify_attachment(profile: &Profile) -> Result<()> {
    let _guard = crate::access::guard()?;
    let (path, identity) = validated(profile)?;
    let connection = block_on(Connection::system())?;
    let objects = managed(&connection)?;
    let mut candidates = objects.iter().filter(|(_, interfaces)| {
        let (owner, backing) = loop_properties(interfaces);
        owner == Some(unsafe { libc::geteuid() }) && backing == path
    });
    let (device, _) = candidates
        .next()
        .context("No UDisks2 attachment for this image was found. Refresh the container status.")?;
    if candidates.next().is_some() {
        bail!("Multiple UDisks2 attachments report this image. Inspect them in Disks before retrying.");
    }
    let held = verified_loop(&connection, &path, identity, device, true)?
        .context("The attachment disappeared before it could be verified")?;
    let clear = cleartext(&connection, device.as_str())?;
    if clear.as_str() == "/" {
        bail!("The attachment has no unlocked mapping. Use Unmount & lock to close it.");
    }
    verify_backing(&connection, device, &clear)?;
    check_read_only_mapping(&connection, &clear, profile)?;
    let holder: u64 = proxy(&connection, clear.as_str(), "Block")?.get_property("DeviceNumber")?;
    if !remember_attachment(
        &managed(&connection)?,
        &path,
        identity,
        device,
        &clear,
        holder,
        &held,
    )? {
        bail!("This attachment lacks kernel autoclear. Close it and mount it again to enable continuous verification.");
    }
    Ok(())
}

enum Credential {
    Passphrase(Zeroizing<String>),
    Keyfile(Zeroizing<Vec<u8>>),
}

pub fn mount(profile: &Profile, secret: Zeroizing<String>) -> Result<()> {
    if secret.is_empty() || secret.len() > 4096 {
        bail!("Enter a nonempty passphrase of at most 4096 bytes.");
    }
    mount_credential(profile, Credential::Passphrase(secret))
}

pub fn mount_keyfile(profile: &Profile, keyfile: &Path) -> Result<()> {
    mount_credential(profile, Credential::Keyfile(crate::keyfile::read(keyfile)?))
}

fn mount_credential(profile: &Profile, credential: Credential) -> Result<()> {
    let _guard = crate::access::guard()?;
    if profile.recovery_only {
        bail!(
            "This entry is an incomplete tracked image. Inspect it before importing it normally."
        );
    }
    if let Some(access) = &profile.access_path {
        crate::access::hide_and_check(access)?;
    }
    let (path, identity) = validated(profile)?;
    let connection = block_on(Connection::system())?;
    if matches!(&credential, Credential::Keyfile(_)) {
        let version: String = proxy(&connection, MANAGER, "Manager")?.get_property("Version")?;
        let version = semver::Version::parse(&version)
            .context("Unable to confirm UDisks2 keyfile support.")?;
        if version < semver::Version::new(2, 7, 1) {
            bail!("Keyfile mounting requires UDisks2 2.7.1 or newer.");
        }
    }
    if current_loop(&connection, &path, identity, true)?.is_some() {
        bail!("Already attached. Close the container before mounting again.");
    }
    let file = open_image(&path, profile.read_only, identity)?;
    let device = attach(&connection, &file, profile.read_only)?;
    let mut verified = false;
    let result = (|| -> Result<()> {
        let held = verified_loop(&connection, &path, identity, &device, true)?
            .context("The loop device disappeared before unlocking")?;
        verified = true;
        enable_autoclear(&connection, &path, identity, &device, &held)?;
        let mut luks = false;
        for _ in 0..20 {
            let id: String =
                proxy(&connection, device.as_str(), "Block")?.get_property("IdType")?;
            if id == "crypto_LUKS" {
                luks = true;
                break;
            }
            if !id.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !luks {
            bail!("UDisks2 did not confirm the expected LUKS image");
        }
        verify_held_attachment(&connection, &path, identity, &device, &held)?;
        let mut opts = options();
        opts.insert("read-only", Variant::from(profile.read_only));
        let clear: OwnedObjectPath = match &credential {
            Credential::Passphrase(secret) => proxy(&connection, device.as_str(), "Encrypted")?
                .call("Unlock", &(secret.as_str(), opts))?,
            Credential::Keyfile(bytes) => {
                opts.insert(
                    "keyfile_contents",
                    Variant::from(Array::from(bytes.as_slice())),
                );
                proxy(&connection, device.as_str(), "Encrypted")?.call("Unlock", &("", opts))?
            }
        };
        drop(credential);
        verify_mount_mapping(
            &connection,
            &path,
            identity,
            &device,
            &clear,
            profile.read_only,
            &held,
        )?;
        let holder: u64 =
            proxy(&connection, clear.as_str(), "Block")?.get_property("DeviceNumber")?;
        remember_attachment(
            &managed(&connection)?,
            &path,
            identity,
            &device,
            &clear,
            holder,
            &held,
        )?;
        let mut opts = options();
        if profile.read_only {
            opts.insert("options", Variant::from("ro"));
        }
        let mounted: String =
            proxy(&connection, clear.as_str(), "Filesystem")?.call("Mount", &(opts,))?;
        verify_mount_mapping(
            &connection,
            &path,
            identity,
            &device,
            &clear,
            profile.read_only,
            &held,
        )?;
        if !mounts(&connection, clear.as_str())?
            .iter()
            .any(|directory| directory.as_path() == Path::new(&mounted))
        {
            bail!("Mount could not be confirmed");
        }
        if let Some(access) = &profile.access_path {
            let current: u64 =
                proxy(&connection, clear.as_str(), "Block")?.get_property("DeviceNumber")?;
            if current != holder || !kernel_has_holder(held.number, holder)? {
                bail!("The kernel cleartext holder changed while mounting");
            }
            crate::access::publish(access, Path::new(&mounted), holder)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let cleanup = with_disabled_access(profile, crate::access::hide_and_check, || {
            close_loop_with_mode(&connection, &path, identity, &device, !verified, true)
        });
        bail!(
            "Mount failed after LoopSetup returned {device}: {error:#}. {}",
            cleanup_status(cleanup)
        );
    }
    Ok(())
}

fn cleanup_status(result: Result<()>) -> String {
    match result {
        Ok(()) => "Cleanup confirmed the image is detached.".into(),
        Err(error) => format!(
            "Cleanup could not confirm detachment: {error:#}. The image may still be attached or mounted. Check it in Disks before retrying."
        ),
    }
}

pub fn close(profile: &Profile) -> Result<()> {
    close_with_mode(profile, false)
}

fn close_with_mode(profile: &Profile, automatic: bool) -> Result<()> {
    let _guard = crate::access::guard()?;
    with_disabled_access(profile, crate::access::hide_and_check, || {
        close_storage(profile, automatic)
    })
}

fn with_disabled_access(
    profile: &Profile,
    disable: impl FnOnce(&AccessPath) -> Result<()>,
    close: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if let Some(access) = &profile.access_path {
        disable(access).with_context(|| format!(
            "Lock incomplete. Unmounting and locking were skipped because the persistent access path {} could not be disabled. The container may still be mounted or unlocked. Stop applications using this path, inspect the access path diagnostic, and retry after correcting it",
            access.path.display()
        ))?;
    }
    close()
}

fn close_storage(profile: &Profile, automatic: bool) -> Result<()> {
    let (path, identity) = validated(profile)?;
    let connection = if automatic {
        read_connection()?
    } else {
        block_on(Connection::system())?
    };
    let scan = |interactive| {
        loop_inventory(&connection, &managed(&connection)?, interactive, None)?
            .select(&path, identity, false)
    };
    let device = match scan(false) {
        Err(_) if !automatic => scan(true)?,
        result => result?,
    };
    if FileIdentity::read(&path)? != identity {
        bail!("Image identity changed during loop inspection");
    }
    if let Some(device) = device {
        close_loop_with_mode(
            &connection,
            &path,
            identity,
            &device,
            automatic,
            profile.recovery_only,
        )?;
    }
    Ok(())
}

pub struct CloseReport {
    pub closed: usize,
    pub already_closed: usize,
    pub failures: Vec<String>,
}

impl CloseReport {
    pub fn summary(&self) -> String {
        let mut text = format!(
            "Closed: {}\nAlready closed: {}\nNot confirmed closed: {}",
            self.closed,
            self.already_closed,
            self.failures.len()
        );
        if !self.failures.is_empty() {
            text.push_str("\n\n");
            text.push_str(&self.failures.join("\n\n"));
        }
        text
    }
}

pub fn close_all(profiles: &[Profile], automatic: bool) -> CloseReport {
    close_profiles(profiles, &statuses(profiles), automatic, close_with_mode)
}

fn close_profiles(
    profiles: &[Profile],
    states: &[State],
    automatic: bool,
    mut close: impl FnMut(&Profile, bool) -> Result<()>,
) -> CloseReport {
    let mut report = CloseReport {
        closed: 0,
        already_closed: 0,
        failures: Vec::new(),
    };
    if states.len() != profiles.len() {
        report
            .failures
            .push("Container status could not be verified.".into());
        return report;
    }
    for (profile, state) in profiles.iter().zip(states) {
        if matches!(state, State::Closed) {
            let result = crate::access::guard().and_then(|_guard| {
                profile
                    .access_path
                    .as_ref()
                    .map(crate::access::hide_and_check)
                    .transpose()
            });
            match result {
                Ok(_) => report.already_closed += 1,
                Err(error) => report.failures.push(format!(
                    "{}: Container closed; access link could not be disabled: {error:#}",
                    profile.name
                )),
            }
        } else if state.can_attempt_close(profile) {
            match close(profile, automatic) {
                Ok(()) => report.closed += 1,
                Err(error) => report.failures.push(format!("{}: {error:#}", profile.name)),
            }
        } else {
            if let Some(access) = &profile.access_path {
                if let Ok(_guard) = crate::access::guard() {
                    let _ = crate::access::hide(access);
                }
            }
            report.failures.push(format!(
                "{}: {}. No storage changes were made.",
                profile.name,
                state.label()
            ));
        }
    }
    report
}

pub(crate) fn expansion_supported() -> Result<()> {
    let connection = block_on(Connection::system())?;
    let manager = proxy(&connection, MANAGER, "Manager")?;
    let (available, modes, missing): (bool, u64, String) = manager.call("CanResize", &("ext4",))?;
    if !available {
        bail!("UDisks2 cannot resize ext4. Missing dependency: {missing}");
    }
    if modes & 4 == 0 {
        bail!("Offline ext4 growth is not available on this system.");
    }
    let (available, missing): (bool, String) = manager.call("CanCheck", &("ext4",))?;
    if !available {
        bail!("UDisks2 cannot check ext4. Missing dependency: {missing}");
    }
    Ok(())
}

fn expansion_mapping(
    connection: &Connection,
    path: &Path,
    identity: FileIdentity,
    device: &OwnedObjectPath,
    clear: &OwnedObjectPath,
    expected: u64,
) -> Result<u64> {
    if !still_attached(connection, path, identity, device, true)?
        || &cleartext(connection, device.as_str())? != clear
        || clear.as_str() == "/"
    {
        bail!("The copy's loop or encrypted mapping changed.");
    }
    let block = proxy(connection, clear.as_str(), "Block")?;
    let kind: String = block.get_property("IdType")?;
    let backing: OwnedObjectPath = block.get_property("CryptoBackingDevice")?;
    let read_only: bool = block.get_property("ReadOnly")?;
    let capacity: u64 = block.get_property("Size")?;
    if kind != "ext4" || &backing != device || read_only || capacity != expected {
        bail!("Expected an exact, writable ext4 mapping for the expanded copy.");
    }
    if !mounts(connection, clear.as_str())?.is_empty() {
        bail!("The copy was mounted externally. Close it before proceeding.");
    }
    let filesystem: u64 = proxy(connection, clear.as_str(), "Filesystem")?.get_property("Size")?;
    if filesystem == 0 || filesystem > capacity {
        bail!("The filesystem capacity could not be verified.");
    }
    Ok(filesystem)
}

fn storage_jobs_idle(
    connection: &Connection,
    device: &OwnedObjectPath,
    clear: &OwnedObjectPath,
) -> Result<()> {
    for _ in 0..20 {
        let mut active = false;
        for interfaces in managed(connection)?.values() {
            if let Some(properties) = interfaces.get("org.freedesktop.UDisks2.Job") {
                let objects: Vec<OwnedObjectPath> = properties
                    .get("Objects")
                    .context("Missing job objects")?
                    .try_clone()?
                    .try_into()?;
                if objects
                    .iter()
                    .any(|object| object == device || (clear.as_str() != "/" && object == clear))
                {
                    active = true;
                    break;
                }
            }
        }
        if !active {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("A storage job is still active on the container.")
}

fn verified_growth(before: u64, after: u64, capacity: u64) -> bool {
    after > before && after <= capacity && capacity - after < 65536
}

pub(crate) fn grow_expansion_copy(
    profile: &Profile,
    file: &File,
    old_capacity: u64,
    new_capacity: u64,
    secret: Zeroizing<String>,
    progress: impl Fn(&'static str),
) -> Result<(u64, u64)> {
    if !profile.recovery_only
        || profile.read_only
        || secret.is_empty()
        || old_capacity >= new_capacity
    {
        bail!("Invalid expansion parameters.");
    }
    expansion_supported()?;
    let (path, identity) = validated(profile)?;
    let connection = block_on(Connection::system())?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || FileIdentity::from_metadata(&metadata) != identity
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        bail!("The private expansion copy changed.");
    }
    if current_loop(&connection, &path, identity, true)?.is_some() {
        bail!("The expansion copy is already attached.");
    }
    progress("Attaching the expanded copy…");
    let device = attach(&connection, file, false)?;
    let mut resize_attempted = false;
    let mut current_clear = None;
    let result = (|| -> Result<(u64, u64)> {
        if !still_attached(&connection, &path, identity, &device, true)? {
            bail!("The expansion copy disappeared.");
        }
        let block = proxy(&connection, device.as_str(), "Block")?;
        let mut luks = false;
        for _ in 0..30 {
            let kind: String = block.get_property("IdType")?;
            if kind == "crypto_LUKS" {
                luks = true;
                break;
            }
            if !kind.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let size: u64 = block.get_property("Size")?;
        if !luks
            || size != metadata.len()
            || !still_attached(&connection, &path, identity, &device, true)?
        {
            bail!("The expected LUKS copy or loop capacity could not be verified.");
        }
        progress("Unlocking the copy without mounting…");
        let clear: OwnedObjectPath = proxy(&connection, device.as_str(), "Encrypted")?
            .call("Unlock", &(secret.as_str(), options()))?;
        current_clear = Some(clear.clone());
        drop(secret);
        let before =
            expansion_mapping(&connection, &path, identity, &device, &clear, new_capacity)?;
        if before > old_capacity || before >= new_capacity {
            bail!(
                "The existing filesystem does not fit the original image, or has no space to grow."
            );
        }
        progress("Checking ext4 before growth…");
        let filesystem = proxy(&connection, clear.as_str(), "Filesystem")?;
        let consistent: bool = filesystem.call("Check", &(options(),))?;
        if !consistent {
            bail!("The ext4 filesystem is inconsistent. No resize was attempted.");
        }
        if expansion_mapping(&connection, &path, identity, &device, &clear, new_capacity)? != before
        {
            bail!("The filesystem changed during the preflight check.");
        }
        storage_jobs_idle(&connection, &device, &clear)?;
        progress("Growing the unmounted ext4 filesystem…");
        resize_attempted = true;
        filesystem.call::<_, ()>("Resize", &(0u64, options()))?;
        let after = expansion_mapping(&connection, &path, identity, &device, &clear, new_capacity)?;
        if !verified_growth(before, after, new_capacity) {
            bail!("The requested filesystem growth could not be verified.");
        }
        progress("Checking expanded ext4 filesystem…");
        let consistent: bool = filesystem.call("Check", &(options(),))?;
        if !consistent
            || expansion_mapping(&connection, &path, identity, &device, &clear, new_capacity)?
                != after
        {
            bail!("Post-expansion filesystem consistency or capacity could not be verified.");
        }
        storage_jobs_idle(&connection, &device, &clear)?;
        progress("Locking and detaching the expanded copy…");
        close_loop(&connection, &path, identity, &device)?;
        if current_loop(&connection, &path, identity, false)?.is_some() {
            bail!("The expanded copy remains attached.");
        }
        file.sync_all()?;
        Ok((before, after))
    })();
    match result {
        Ok(sizes) => Ok(sizes),
        Err(error) => {
            if resize_attempted {
                bail!("{error:#}. Storage changes may have completed only partially. The copy may still be attached or unlocked. Wait for storage jobs to finish and inspect it in Disks before locking or deleting it. The original image was not resized.");
            }
            let cleanup = (|| -> Result<()> {
                if !still_attached(&connection, &path, identity, &device, true)? {
                    return Ok(());
                }
                let clear = cleartext(&connection, device.as_str())?;
                if current_clear
                    .as_ref()
                    .is_some_and(|expected| expected != &clear)
                    || (clear.as_str() != "/" && !mounts(&connection, clear.as_str())?.is_empty())
                {
                    bail!("The copy's mapping changed or was mounted externally.");
                }
                storage_jobs_idle(&connection, &device, &clear)?;
                close_loop(&connection, &path, identity, &device)
            })();
            bail!(
                "{error:#}. No resize was requested. Copy cleanup: {}.",
                cleanup
                    .map(|_| "completed".into())
                    .unwrap_or_else(|e| format!(
                        "{e:#}. Inspect the copy in Disks before deleting it"
                    ))
            );
        }
    }
}

pub(crate) fn maintenance_closed(profile: &Profile) -> Result<()> {
    let (path, identity) = validated(profile)?;
    let connection = block_on(Connection::system())?;
    if current_loop(&connection, &path, identity, true)?.is_some() {
        bail!("Close the container before managing its LUKS header");
    }
    Ok(())
}

pub(crate) fn maintenance_image(profile: &Profile, write: bool) -> Result<File> {
    if profile.recovery_only {
        bail!("Maintenance is disabled for an incomplete tracked image.");
    }
    if write && profile.read_only {
        bail!("This container is configured for read-only mounting. Change its mount mode before modifying keyslots.");
    }
    maintenance_closed(profile)?;
    let (path, identity) = validated(profile)?;
    open_image(&path, !write, identity)
}

pub fn trash_container(profile: &Profile) -> Result<()> {
    if profile.recovery_only {
        bail!("Inspect incomplete expansion copies before deleting them manually.");
    }
    use gtk::gio;
    use gtk::prelude::*;
    let (path, identity) = validated(profile)?;
    let file = maintenance_image(profile, false)?;
    let metadata = file.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.nlink() != 1 {
        bail!("Only a privately owned image with one hard link can be moved to Trash.");
    }
    let parent = path.parent().context("Missing container directory")?;
    let directory = crate::host::private_parent(&path)
        .context("Move the image to a private user-owned directory with trusted ancestors before using Trash")?;
    maintenance_closed(profile)?;
    let filename = path.file_name().context("Missing container filename")?;
    if parent.canonicalize()? != parent
        || FileIdentity::read(&path)? != identity
        || FileIdentity::read(&crate::host::descriptor_path(&directory).join(filename))? != identity
    {
        bail!("Container identity changed before removal.");
    }
    gio::File::for_path(&path).trash(None::<&gio::Cancellable>)
        .context("Could not move the container to Trash. The application will not permanently delete it.")?;
    Ok(())
}

pub fn filesystem_type(profile: &Profile) -> Result<Option<String>> {
    let (path, identity) = validated(profile)?;
    let connection = read_connection()?;
    let Some(device) = current_loop(&connection, &path, identity, false)? else {
        return Ok(None);
    };
    let clear = cleartext(&connection, device.as_str())?;
    if clear.as_str() == "/" {
        return Ok(None);
    }
    let kind: String = proxy(&connection, clear.as_str(), "Block")?.get_property("IdType")?;
    if !still_attached(&connection, &path, identity, &device, false)?
        || cleartext(&connection, device.as_str())? != clear
    {
        bail!("The mapping changed while reading filesystem information.");
    }
    Ok((!kind.is_empty()).then_some(kind))
}

pub fn details(profile: &Profile) -> Result<String> {
    let (path, identity) = validated(profile)?;
    let file = open_image(&path, true, identity)?;
    let metadata = file.metadata()?;
    let filesystem = match filesystem_type(profile) {
        Ok(Some(kind)) => kind,
        Ok(None) => "Not available while locked".into(),
        Err(_) => "Unavailable".into(),
    };
    Ok(format!("Image: {}\nLogical capacity: {:.2} GiB\nAllocated storage: {:.2} GiB\nMount mode: {}\nFilesystem: {filesystem}\nIdentity: verified",
        path.display(), metadata.len() as f64 / 1073741824.0, metadata.blocks() as f64 * 512.0 / 1073741824.0,
        if profile.read_only { "Read-only" } else { "Read-write" }))
}

pub fn diagnostics() -> String {
    let udisks = read_connection()
        .map_err(anyhow::Error::from)
        .and_then(|connection| {
            Ok(proxy(&connection, MANAGER, "Manager")?.get_property::<String>("Version")?)
        });
    let mut lines = vec![format!(
        "Version: {}\nUDisks2: {}",
        env!("CARGO_PKG_VERSION"),
        udisks.unwrap_or_else(|e| e.to_string())
    )];
    lines.push(format!(
        "cryptsetup: {}",
        crate::luks::tool_version().unwrap_or_else(|error| format!("{error:#}"))
    ));
    for program in ["mkfs.ext4", "e2fsck", "resize2fs", "xdg-open", "timeout"] {
        let detail = crate::host::system_tool(program)
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "Not found in the standard system directories".into());
        lines.push(format!("{program}: {detail}"));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_access_transition_blocks_manual_and_automatic_unmount_until_recovered() -> Result<()>
    {
        use std::os::unix::fs::symlink;

        for automatic in [false, true] {
            let fixture = tempfile::tempdir()?;
            let root = fixture.path();
            let mount = root.join("mount");
            let underlying = root.join("underlying");
            let alias = root.join("access");
            let current = root.join("current");
            let unrelated = root.join("unrelated");
            fs::create_dir(&mount)?;
            fs::create_dir(&underlying)?;
            fs::write(unrelated.as_path(), b"keep")?;
            symlink(&mount, &current)?;
            symlink(&current, &alias)?;
            fs::write(mount.join("encrypted"), b"keep")?;
            let profile = Profile {
                name: "fixture".into(),
                path: root.join("test.img"),
                read_only: false,
                identity: Some(FileIdentity::from_parts(7, 42)),
                header_backup: None,
                recovery_only: false,
                access_path: Some(AccessPath {
                    path: alias.clone(),
                    id: "entry-fixture".into(),
                    original_directory: None,
                    slot_identity: None,
                }),
            };
            let state = State::Mounted(mount.clone());
            let profiles = std::slice::from_ref(&profile);
            let mut attempted = false;
            let mut unmount = || -> Result<()> {
                attempted = true;
                fs::rename(&mount, root.join("encrypted-filesystem"))?;
                fs::rename(&underlying, &mount)?;
                Ok(())
            };
            let report = close_profiles(
                profiles,
                std::slice::from_ref(&state),
                automatic,
                |profile, mode| {
                    assert_eq!(mode, automatic);
                    with_disabled_access(
                        profile,
                        |_| Err(std::io::Error::from_raw_os_error(libc::EROFS).into()),
                        &mut unmount,
                    )
                },
            );
            assert_eq!(report.closed, 0);
            assert_eq!(report.already_closed, 0);
            assert_eq!(report.failures.len(), 1);
            assert!(report.failures[0].contains("Unmounting and locking were skipped"));
            assert!(report.failures[0].contains(&*alias.to_string_lossy()));
            assert_eq!(fs::read(alias.join("encrypted"))?, b"keep");
            assert!(underlying.is_dir());
            assert_eq!(fs::read(&unrelated)?, b"keep");

            let report = close_profiles(profiles, &[state], automatic, |profile, _| {
                with_disabled_access(
                    profile,
                    |access| {
                        assert_eq!(fs::read_link(&access.path)?, current);
                        let blocked = root.join("blocked");
                        symlink("/dev/null/luksferatu-locked", &blocked)?;
                        fs::rename(blocked, &current)?;
                        Ok(())
                    },
                    &mut unmount,
                )
            });
            assert!(attempted);
            assert_eq!(report.closed, 1);
            assert!(report.failures.is_empty());
            fs::write(mount.join("writable"), b"writable")?;
            assert!(fs::write(alias.join("plaintext"), b"must be blocked").is_err());
            assert!(!mount.join("plaintext").exists());
            assert_eq!(
                fs::read(root.join("encrypted-filesystem/encrypted"))?,
                b"keep"
            );
            assert_eq!(fs::read(unrelated)?, b"keep");
        }
        Ok(())
    }

    fn observation(path: &str, identity: FileIdentity, owner: u32) -> LoopObservation {
        LoopObservation {
            object: Some(
                OwnedObjectPath::try_from("/org/freedesktop/UDisks2/block_devices/loop0").unwrap(),
            ),
            identity,
            owner: Some(owner),
            offset: 0,
            size_limit: 0,
            backing_path: PathBuf::from(path),
        }
    }

    #[test]
    fn loop_selection_requires_kernel_identity_and_expected_layout() {
        let identity = FileIdentity::from_parts(7, 42);
        let other = FileIdentity::from_parts(7, 43);
        let path = Path::new("/tmp/example.img");
        let owner = unsafe { libc::geteuid() };
        assert!(find_loop(&[], path, identity).unwrap().is_none());
        assert!(find_loop(
            &[observation("/tmp/example.img", other, owner)],
            path,
            identity
        )
        .unwrap()
        .is_none());
        assert!(find_loop(
            &[observation("/tmp/example.img", identity, owner)],
            path,
            identity
        )
        .unwrap()
        .is_some());
        assert!(find_loop(
            &[observation("/tmp/other.img", identity, owner)],
            path,
            identity
        )
        .is_err());
        assert!(find_loop(
            &[observation(
                "/tmp/example.img",
                identity,
                owner.wrapping_add(1)
            )],
            path,
            identity
        )
        .is_err());
        let mut partial = observation("/tmp/example.img", identity, owner);
        partial.offset = 4096;
        assert!(find_loop(&[partial], path, identity).is_err());
        assert!(find_loop(
            &[
                observation("/tmp/example.img", identity, owner),
                observation("/tmp/example.img", identity, owner)
            ],
            path,
            identity
        )
        .is_err());
    }

    #[test]
    fn unverifiable_orphans_do_not_hide_verified_activity_or_prove_detachment() {
        let path = Path::new("/test/fixture.img");
        let identity = FileIdentity::from_parts(7, 42);
        let owner = unsafe { libc::geteuid() };
        let mut inventory = LoopInventory {
            observed: vec![observation("/test/fixture.img", identity, owner)],
            unresolved: vec![anyhow!("OpenDevice: NotAuthorizedCanObtain")],
        };
        assert!(inventory.select(path, identity, false).unwrap().is_some());
        assert!(inventory.select(path, identity, true).is_err());
        inventory.observed.clear();
        assert!(inventory.select(path, identity, false).is_err());
        assert!(inventory.select(path, identity, true).is_err());
        inventory.unresolved.clear();
        let mut orphan = observation(
            "/gone.img (deleted)",
            FileIdentity::from_parts(7, 43),
            owner,
        );
        orphan.owner = None;
        orphan.object = None;
        inventory.observed.push(orphan);
        assert!(inventory.select(path, identity, true).unwrap().is_none());
        inventory.observed[0].identity = identity;
        assert!(inventory.select(path, identity, true).is_err());
    }

    fn retained_fixture(
        root: &Path,
        index: u32,
    ) -> Result<(RetainedLoop, std::os::unix::net::UnixStream)> {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let image = root.join(format!("image-{index}"));
        File::create(&image)?;
        let identity = FileIdentity::read(&image)?;
        let (reader, observer) = UnixStream::pair()?;
        observer.set_nonblocking(true)?;
        Ok((
            RetainedLoop {
                held: VerifiedLoop {
                    file: File::from(OwnedFd::from(reader)),
                    number: libc::makedev(7, index),
                },
                image,
                identity,
                object: OwnedObjectPath::try_from(format!("{ROOT}/block_devices/loop{index}"))?,
                clear: OwnedObjectPath::try_from(format!("{ROOT}/block_devices/dm_{index}"))?,
                holder: libc::makedev(253, index),
            },
            observer,
        ))
    }

    fn fixture_info(entry: &RetainedLoop) -> Result<LoopInfo64> {
        let metadata = fs::metadata(&entry.image)?;
        let mut info: LoopInfo64 = unsafe { std::mem::zeroed() };
        info.device = metadata.dev();
        info.inode = metadata.ino();
        info.flags = AUTOCLEAR;
        Ok(info)
    }

    #[test]
    fn expired_or_revoked_open_authorization_does_not_invalidate_a_live_descriptor() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let (entry, _) = retained_fixture(fixture.path(), 0)?;
        let number = entry.held.number;
        let mut retained = RetainedLoops(HashMap::from([(number, entry)]));
        for denial in ["NotAuthorizedCanObtain", "NotAuthorized"] {
            let mut observed = retained
                .inspect(|entry| entry.check_kernel_state(fixture_info(entry)?, |_, _| Ok(true)));
            let open = || bail!("OpenDevice: {denial}");
            assert!(inspect_or_open(None, open).is_err());
            assert!(inspect_or_open(observed.remove(&number), open).is_ok());
            let closing = retained.verified(number, |entry| {
                entry.check_kernel_state(fixture_info(entry)?, |_, _| Ok(true))
            })?;
            assert!(closing.is_some());
        }
        Ok(())
    }

    #[test]
    fn stale_loop_and_missing_holder_do_not_pin_other_containers() -> Result<()> {
        use std::io::Read;

        for changed in ["inode", "layout", "holder", "autoclear", "ioctl"] {
            let fixture = tempfile::tempdir()?;
            let (stale, mut stale_peer) = retained_fixture(fixture.path(), 0)?;
            let (live, mut live_peer) = retained_fixture(fixture.path(), 1)?;
            let stale_number = stale.held.number;
            let live_number = live.held.number;
            let mut retained =
                RetainedLoops(HashMap::from([(stale_number, stale), (live_number, live)]));
            let observed = retained.inspect(|entry| {
                let mut info = fixture_info(entry)?;
                let stale = entry.held.number == stale_number;
                if stale {
                    match changed {
                        "inode" => info.inode += 1,
                        "layout" => info.offset = 4096,
                        "autoclear" => info.flags = 0,
                        "ioctl" => {
                            return Err(std::io::Error::from_raw_os_error(libc::EPERM).into())
                        }
                        _ => (),
                    }
                }
                entry.check_kernel_state(info, |_, _| Ok(!stale || changed != "holder"))
            });
            assert!(!observed.contains_key(&stale_number), "{changed}");
            assert!(observed.contains_key(&live_number), "{changed}");
            assert_eq!(stale_peer.read(&mut [0])?, 0, "{changed}");
            assert_eq!(
                live_peer.read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );

            let closing = retained
                .verified(live_number, fixture_info)?
                .context("The other loop's descriptor was discarded")?;
            retained.release(closing);
            assert_eq!(live_peer.read(&mut [0])?, 0);
        }
        Ok(())
    }

    #[test]
    fn changed_udisks_holder_invalidates_the_retained_mapping() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let (entry, _) = retained_fixture(fixture.path(), 0)?;
        let path_value =
            |path: &OwnedObjectPath| OwnedVariant::try_from(Variant::from(path.clone()));
        let owner = unsafe { libc::geteuid() };
        let loop_properties = HashMap::from([
            ("SetupByUID".into(), OwnedVariant::from(owner)),
            (
                "BackingFile".into(),
                OwnedVariant::try_from(Variant::from(
                    entry.image.as_os_str().as_encoded_bytes().to_vec(),
                ))?,
            ),
        ]);
        let block = format!("{PREFIX}Block");
        let mut objects = HashMap::from([
            (
                entry.object.clone(),
                HashMap::from([
                    (
                        block.clone(),
                        HashMap::from([(
                            "DeviceNumber".into(),
                            OwnedVariant::from(entry.held.number),
                        )]),
                    ),
                    (format!("{PREFIX}Loop"), loop_properties),
                    (
                        format!("{PREFIX}Encrypted"),
                        HashMap::from([("CleartextDevice".into(), path_value(&entry.clear)?)]),
                    ),
                ]),
            ),
            (
                entry.clear.clone(),
                HashMap::from([(
                    block.clone(),
                    HashMap::from([
                        ("DeviceNumber".into(), OwnedVariant::from(entry.holder)),
                        ("CryptoBackingDevice".into(), path_value(&entry.object)?),
                    ]),
                )]),
            ),
        ]);
        entry.check_mapping(&objects)?;
        objects
            .get_mut(&entry.clear)
            .unwrap()
            .get_mut(&block)
            .unwrap()
            .insert("DeviceNumber".into(), OwnedVariant::from(entry.holder + 1));
        assert!(entry.check_mapping(&objects).is_err());
        objects.remove(&entry.object);
        assert!(entry.check_mapping(&objects).is_err());
        Ok(())
    }

    #[test]
    fn persistent_link_is_published_only_with_current_mount_evidence() -> Result<()> {
        use std::cell::Cell;

        let path = PathBuf::from("/test/mounted");
        let published = Cell::new(false);
        let state = State::Mounted(path.clone());
        sync_access(
            &state,
            Some(42),
            |mount, number| {
                assert_eq!(mount, path);
                assert_eq!(number, 42);
                published.set(true);
                Ok(())
            },
            || panic!("A verified mounted access path should remain available"),
        )?;
        assert!(published.get());

        for state in [state, State::Unknown("OpenDevice: NotAuthorized".into())] {
            published.set(true);
            let result = sync_access(
                &state,
                None,
                |_, _| panic!("An unverified mount directory must not be published"),
                || {
                    published.set(false);
                    Ok(())
                },
            );
            assert_eq!(result.is_err(), matches!(state, State::Mounted(_)));
            assert!(!published.get());
        }
        Ok(())
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.UDisks2.Error")]
    enum MockAuthorizationError {
        NotAuthorizedCanObtain(String),
        NotAuthorizedDismissed(String),
    }

    struct MockBlock {
        file: File,
        dismiss: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    #[zbus::interface(name = "org.freedesktop.UDisks2.Block")]
    impl MockBlock {
        fn open_device(
            &self,
            mode: &str,
            options: HashMap<String, OwnedVariant>,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> std::result::Result<OwnedFd, MockAuthorizationError> {
            assert_eq!(mode, "r");
            let no_interaction = bool::try_from(&options["auth.no_user_interaction"]).unwrap();
            assert_eq!(
                header
                    .primary()
                    .flags()
                    .contains(zbus::message::Flags::ALLOW_INTERACTIVE_AUTH),
                !no_interaction
            );
            assert_eq!(
                i32::try_from(&options["flags"]).unwrap(),
                libc::O_NONBLOCK | libc::O_CLOEXEC
            );
            if no_interaction {
                Err(MockAuthorizationError::NotAuthorizedCanObtain(
                    "Simulated challenge".into(),
                ))
            } else if self.dismiss.load(std::sync::atomic::Ordering::Relaxed) {
                Err(MockAuthorizationError::NotAuthorizedDismissed(
                    "Simulated dismissal".into(),
                ))
            } else {
                Ok(OwnedFd::from(
                    self.file.as_fd().try_clone_to_owned().unwrap(),
                ))
            }
        }
    }

    #[test]
    fn open_device_sends_authorization_options_and_rejects_a_nonblock_fd() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let (client, server) = zbus::connection::socket::Channel::pair();
        let guid = zbus::Guid::generate();
        let fixture = tempfile::tempfile().unwrap();
        let path = "/org/freedesktop/UDisks2/block_devices/loop0";
        let dismiss = Arc::new(AtomicBool::new(false));
        let (_server, block) = block_on(async {
            let server = Builder::authenticated_socket(server, guid.clone())
                .p2p()
                .serve_at(
                    path,
                    MockBlock {
                        file: fixture,
                        dismiss: dismiss.clone(),
                    },
                )
                .build()
                .await
                .unwrap();
            let connection = Builder::authenticated_socket(client, guid)
                .p2p()
                .method_timeout(Duration::from_secs(3))
                .build()
                .await
                .unwrap();
            let block = zbus::proxy::Builder::<Proxy<'_>>::new(&connection)
                .destination(SERVICE)
                .path(path)
                .interface("org.freedesktop.UDisks2.Block")
                .cache_properties(zbus::proxy::CacheProperties::No)
                .build()
                .await
                .unwrap();
            (server, block)
        });
        let denied = open_device(&block, false).unwrap_err();
        assert!(!authorization_dismissed(&denied));
        let fd = open_device(&block, true).unwrap();
        let file = File::from(fd.as_fd().try_clone_to_owned().unwrap());
        let error = read_loop_info(&file, libc::makedev(7, 0)).err().unwrap();
        assert!(error
            .to_string()
            .contains("does not match the kernel device"));
        dismiss.store(true, Ordering::Relaxed);
        assert!(authorization_dismissed(
            &open_device(&block, true).unwrap_err()
        ));
    }

    #[test]
    fn missing_status_does_not_depend_on_the_device_inventory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.img");
        let profile = Profile {
            name: "Missing image".into(),
            path,
            read_only: false,
            identity: Some(FileIdentity::from_parts(7, 42)),
            header_backup: None,
            recovery_only: false,
            access_path: None,
        };
        assert_eq!(statuses(&[profile]), vec![State::Missing]);
    }

    #[test]
    fn image_preparation_preserves_an_existing_file_or_link() {
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("existing.img");
        let alias = directory.path().join("linked.img");
        fs::write(&image, b"preserve").unwrap();
        std::os::unix::fs::symlink(&image, &alias).unwrap();
        for path in [&image, &alias] {
            assert!(
                prepare_create(path, 128 * 1024 * 1024, true, "test".into(), false, |_| ())
                    .is_err()
            );
        }
        assert_eq!(fs::read(&image).unwrap(), b"preserve");
        assert_eq!(fs::read_link(&alias).unwrap(), image);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn unverified_detachment_is_reported_as_unconfirmed() {
        let status = cleanup_status(Err(anyhow!("NotAuthorizedCanObtain")));
        assert!(status.contains("could not confirm detachment"));
        assert!(status.contains("may still be attached or mounted"));
    }

    #[test]
    fn growth_requires_increase_and_nearly_full_capacity() {
        assert!(verified_growth(1048576, 2097152, 2097152));
        assert!(verified_growth(1048576, 2093056, 2097152));
        assert!(!verified_growth(2097152, 1048576, 2097152));
        assert!(!verified_growth(1048576, 1048576, 2097152));
        assert!(!verified_growth(1048576, 2097153, 2097152));
        assert!(!verified_growth(1048576, 1572864, 2097152));
    }

    #[test]
    fn keyfile_option_is_a_binary_dbus_array() {
        let bytes = [0u8, 255, 10, 128];
        let value = Variant::from(Array::from(&bytes[..]));
        assert_eq!(value.value_signature().to_string(), "ay");
    }

    #[test]
    fn automatic_close_never_requests_force_or_user_interaction() {
        let manual = close_options(false);
        let automatic = close_options(true);
        assert!(manual.is_empty());
        assert!(matches!(
            automatic.get("auth.no_user_interaction"),
            Some(Variant::Bool(true))
        ));
        assert!(!automatic.contains_key("force"));
    }
}
