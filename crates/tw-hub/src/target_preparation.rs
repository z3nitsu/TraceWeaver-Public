//! Bounded, non-executing preparation of one selected-calls Linux target.
//!
//! The descriptor records a file-object hash and structural ELF facts only.
//! It does not prove that the selected export exists, is a function, has the
//! asserted ABI, or is ready to hook. Runtime resolution is a later adapter
//! responsibility. Deserialized descriptors are metadata, never fresh proof.

use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
#[cfg(target_os = "linux")]
use std::io::{Read, Seek, SeekFrom};
#[cfg(target_os = "linux")]
use std::path::Path;
use tw_core::capture_profile::{CaptureProfileError, ProductTargetSpec, SelectedCallsProfile};

pub const TARGET_DESCRIPTOR_VERSION: u32 = 1;
pub const MAX_TARGET_DESCRIPTOR_BYTES: usize = 128 * 1024;
pub const MAX_TARGET_FILE_BYTES: u64 = crate::MAX_ADAPTER_TARGET_BYTES;
const MAX_ELF_PROGRAM_HEADERS: u16 = 1024;
const MAX_ELF_SECTION_HEADERS: u16 = 4096;
const MAX_ELF_INTERPRETER_BYTES: usize = 4096;
const TARGET_DESCRIPTOR_DIGEST_DOMAIN: &[u8] = b"TraceWeaver TargetDescriptor v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetPreparationError {
    UnsupportedPlatform,
    InvalidTargetSpec,
    UntrustedPath,
    OpenFailed,
    UnsafeTargetFile,
    TargetTooLarge,
    TargetChanged,
    InvalidElf,
    InvalidDescriptor,
    DescriptorTooLarge,
}

impl fmt::Display for TargetPreparationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedPlatform => "target preparation is supported only on Linux",
            Self::InvalidTargetSpec => "invalid selected-calls target specification",
            Self::UntrustedPath => "target path contains an unsupported or untrusted directory",
            Self::OpenFailed => "target object is missing or cannot be safely opened",
            Self::UnsafeTargetFile => {
                "target is not a readable, executable Node-owned regular file"
            }
            Self::TargetTooLarge => "target exceeds the bounded file size",
            Self::TargetChanged => "target object or pathname changed during preparation",
            Self::InvalidElf => "target is not a supported ELF64 little-endian x86-64 executable",
            Self::InvalidDescriptor => "unsupported or malformed target descriptor",
            Self::DescriptorTooLarge => "target descriptor serialization exceeds its bound",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for TargetPreparationError {}

impl From<CaptureProfileError> for TargetPreparationError {
    fn from(_: CaptureProfileError) -> Self {
        Self::InvalidTargetSpec
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparedElfType {
    EtExec,
    EtDynPie,
}

/// Honest preparation status. This packet has no export resolver or runtime
/// hook installation path, so a serialized `verified` state is unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportExistence {
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookReadiness {
    Unverified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetObjectMetadata {
    device: u64,
    inode: u64,
    size: u64,
    mode: u32,
    uid: u32,
    mtime_seconds: i64,
    mtime_nanoseconds: i64,
    ctime_seconds: i64,
    ctime_nanoseconds: i64,
}

impl TargetObjectMetadata {
    pub const fn device(&self) -> u64 {
        self.device
    }

    pub const fn inode(&self) -> u64 {
        self.inode
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub const fn mode(&self) -> u32 {
        self.mode
    }

    pub const fn uid(&self) -> u32 {
        self.uid
    }

    pub const fn mtime_seconds(&self) -> i64 {
        self.mtime_seconds
    }

    pub const fn mtime_nanoseconds(&self) -> i64 {
        self.mtime_nanoseconds
    }

    pub const fn ctime_seconds(&self) -> i64 {
        self.ctime_seconds
    }

    pub const fn ctime_nanoseconds(&self) -> i64 {
        self.ctime_nanoseconds
    }

    fn validate_structural(&self) -> Result<(), TargetPreparationError> {
        let file_type = self.mode & 0o170000;
        if file_type != 0o100000
            || self.size == 0
            || self.size > MAX_TARGET_FILE_BYTES
            || self.mode & 0o500 != 0o500
            || self.mode & 0o022 != 0
            || self.mode & 0o6000 != 0
            || self.mtime_nanoseconds < 0
            || self.mtime_nanoseconds >= 1_000_000_000
            || self.ctime_nanoseconds < 0
            || self.ctime_nanoseconds >= 1_000_000_000
        {
            return Err(TargetPreparationError::InvalidDescriptor);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetDescriptor {
    schema_version: u32,
    profile: SelectedCallsProfile,
    target: ProductTargetSpec,
    target_sha256: String,
    elf_type: PreparedElfType,
    object: TargetObjectMetadata,
    export_existence: ExportExistence,
    hook_readiness: HookReadiness,
    descriptor_sha256: String,
}

#[derive(Serialize)]
struct TargetDescriptorPayload<'a> {
    schema_version: u32,
    profile: &'a SelectedCallsProfile,
    target: &'a ProductTargetSpec,
    target_sha256: &'a str,
    elf_type: PreparedElfType,
    object: &'a TargetObjectMetadata,
    export_existence: ExportExistence,
    hook_readiness: HookReadiness,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetDescriptorWire {
    schema_version: u32,
    profile: SelectedCallsProfile,
    target: ProductTargetSpec,
    target_sha256: BoundedDigest,
    elf_type: PreparedElfType,
    object: TargetObjectMetadata,
    export_existence: ExportExistence,
    hook_readiness: HookReadiness,
    descriptor_sha256: BoundedDigest,
}

impl<'de> Deserialize<'de> for TargetDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = TargetDescriptorWire::deserialize(deserializer)?;
        let value = Self {
            schema_version: wire.schema_version,
            profile: wire.profile,
            target: wire.target,
            target_sha256: wire.target_sha256.0,
            elf_type: wire.elf_type,
            object: wire.object,
            export_existence: wire.export_existence,
            hook_readiness: wire.hook_readiness,
            descriptor_sha256: wire.descriptor_sha256.0,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

impl TargetDescriptor {
    pub fn validate(&self) -> Result<(), TargetPreparationError> {
        self.profile
            .validate()
            .map_err(|_| TargetPreparationError::InvalidDescriptor)?;
        self.target
            .validate()
            .map_err(|_| TargetPreparationError::InvalidDescriptor)?;
        self.object.validate_structural()?;
        if self.schema_version != TARGET_DESCRIPTOR_VERSION
            || !valid_digest(&self.target_sha256)
            || !valid_digest(&self.descriptor_sha256)
            || self.export_existence != ExportExistence::Unverified
            || self.hook_readiness != HookReadiness::Unverified
            || descriptor_digest(self).as_deref() != Some(self.descriptor_sha256.as_str())
        {
            return Err(TargetPreparationError::InvalidDescriptor);
        }
        Ok(())
    }

    pub fn profile(&self) -> &SelectedCallsProfile {
        &self.profile
    }

    pub fn target(&self) -> &ProductTargetSpec {
        &self.target
    }

    pub fn target_sha256(&self) -> &str {
        &self.target_sha256
    }

    pub const fn elf_type(&self) -> PreparedElfType {
        self.elf_type
    }

    pub fn object(&self) -> &TargetObjectMetadata {
        &self.object
    }

    pub const fn export_existence(&self) -> ExportExistence {
        self.export_existence
    }

    pub const fn hook_readiness(&self) -> HookReadiness {
        self.hook_readiness
    }

    pub fn descriptor_sha256(&self) -> &str {
        &self.descriptor_sha256
    }

    /// Deserialize only bounded structural metadata. The result must not be
    /// used as fresh filesystem proof; call `prepare_target` to reopen/hash.
    pub fn from_bounded_json(bytes: &[u8]) -> Result<Self, TargetPreparationError> {
        if bytes.len() > MAX_TARGET_DESCRIPTOR_BYTES {
            return Err(TargetPreparationError::DescriptorTooLarge);
        }
        serde_json::from_slice(bytes).map_err(|_| TargetPreparationError::InvalidDescriptor)
    }

    pub fn to_bounded_json(&self) -> Result<Vec<u8>, TargetPreparationError> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(self).map_err(|_| TargetPreparationError::InvalidDescriptor)?;
        if bytes.len() > MAX_TARGET_DESCRIPTOR_BYTES {
            return Err(TargetPreparationError::DescriptorTooLarge);
        }
        Ok(bytes)
    }
}

/// A fresh filesystem verification token. It cannot be deserialized, and no
/// OS handle survives preparation. It only attests to the opened object and
/// metadata checks completed during the current call; it is not an exec proof.
///
/// A serialized descriptor cannot recreate this fresh verification seal:
///
/// ```compile_fail
/// fn require_deserialize<T: serde::de::DeserializeOwned>() {}
/// require_deserialize::<tw_hub::target_preparation::PreparedTarget>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct PreparedTarget {
    descriptor: TargetDescriptor,
    seal: FreshVerificationSeal,
}

#[derive(Debug, PartialEq, Eq)]
struct FreshVerificationSeal {
    descriptor_sha256: String,
}

impl PreparedTarget {
    pub fn descriptor(&self) -> &TargetDescriptor {
        &self.descriptor
    }

    pub fn descriptor_sha256(&self) -> &str {
        &self.seal.descriptor_sha256
    }
}

/// Open, structurally validate and hash the executable without running it.
#[cfg(target_os = "linux")]
pub fn prepare_target(
    profile: &SelectedCallsProfile,
    target: &ProductTargetSpec,
) -> Result<PreparedTarget, TargetPreparationError> {
    prepare_target_with_post_read_hook(profile, target, || {})
}

/// Reopen a previously prepared descriptor and require all current object and
/// descriptor facts to match. This does not remove the future hash-to-exec race.
#[cfg(target_os = "linux")]
pub fn revalidate_prepared_target(
    prepared: &PreparedTarget,
) -> Result<PreparedTarget, TargetPreparationError> {
    let refreshed = prepare_target(&prepared.descriptor.profile, &prepared.descriptor.target)?;
    if refreshed.descriptor != prepared.descriptor {
        return Err(TargetPreparationError::TargetChanged);
    }
    Ok(refreshed)
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_target(
    _profile: &SelectedCallsProfile,
    _target: &ProductTargetSpec,
) -> Result<PreparedTarget, TargetPreparationError> {
    Err(TargetPreparationError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
pub fn revalidate_prepared_target(
    _prepared: &PreparedTarget,
) -> Result<PreparedTarget, TargetPreparationError> {
    Err(TargetPreparationError::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
fn prepare_target_with_post_read_hook<F>(
    profile: &SelectedCallsProfile,
    target: &ProductTargetSpec,
    post_read_hook: F,
) -> Result<PreparedTarget, TargetPreparationError>
where
    F: FnOnce(),
{
    use std::os::fd::{AsRawFd, FromRawFd};

    profile
        .validate()
        .map_err(|_| TargetPreparationError::InvalidTargetSpec)?;
    target
        .validate()
        .map_err(|_| TargetPreparationError::InvalidTargetSpec)?;
    let path = Path::new(target.executable_path());
    let mut components = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::RootDir => None,
            std::path::Component::Normal(value) => Some(value),
            _ => Some(std::ffi::OsStr::new("..")),
        })
        .collect::<Vec<_>>();
    if components.is_empty() {
        return Err(TargetPreparationError::InvalidTargetSpec);
    }
    let final_name = components
        .pop()
        .ok_or(TargetPreparationError::InvalidTargetSpec)?;
    let final_name = std::ffi::CString::new(final_name.as_encoded_bytes())
        .map_err(|_| TargetPreparationError::InvalidTargetSpec)?;

    let root_path =
        std::ffi::CString::new("/").map_err(|_| TargetPreparationError::InvalidTargetSpec)?;
    let root_fd = unsafe {
        libc::open(
            root_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(TargetPreparationError::OpenFailed);
    }
    // SAFETY: `open` returned a new owned descriptor.
    let root = unsafe { std::fs::File::from_raw_fd(root_fd) };
    let root_meta = file_snapshot(&root).map_err(|_| TargetPreparationError::OpenFailed)?;
    verify_trusted_directory(&root_meta, false)?;
    let mut directories = vec![root];
    let mut links = Vec::<DirectoryLink>::new();
    for component in components {
        let name = std::ffi::CString::new(component.as_encoded_bytes())
            .map_err(|_| TargetPreparationError::InvalidTargetSpec)?;
        let parent_index = directories.len() - 1;
        let opened_fd = unsafe {
            libc::openat(
                directories[parent_index].as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if opened_fd < 0 {
            return Err(TargetPreparationError::UntrustedPath);
        }
        // SAFETY: `openat` returned a new owned descriptor.
        let opened = unsafe { std::fs::File::from_raw_fd(opened_fd) };
        let snapshot = file_snapshot(&opened).map_err(|_| TargetPreparationError::UntrustedPath)?;
        verify_trusted_directory(&snapshot, false)?;
        let child_index = directories.len();
        links.push(DirectoryLink {
            parent_index,
            child_index,
            name,
            snapshot,
        });
        directories.push(opened);
    }

    let parent_index = directories.len() - 1;
    let opened_fd = unsafe {
        libc::openat(
            directories[parent_index].as_raw_fd(),
            final_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if opened_fd < 0 {
        return Err(TargetPreparationError::OpenFailed);
    }
    // SAFETY: `openat` returned a new owned descriptor.
    let mut file = unsafe { std::fs::File::from_raw_fd(opened_fd) };
    let before = file_snapshot(&file).map_err(|_| TargetPreparationError::OpenFailed)?;
    verify_target_object(&before)?;
    verify_final_parent(&directories[parent_index])?;
    let elf_type = validate_elf64_x86_64(&file, before.size)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| TargetPreparationError::OpenFailed)?;
    let target_sha256 = hash_bounded(&mut file, before.size)?;

    post_read_hook();

    let after = file_snapshot(&file).map_err(|_| TargetPreparationError::TargetChanged)?;
    if before != after || !same_file_path(&directories[parent_index], &final_name, &after) {
        return Err(TargetPreparationError::TargetChanged);
    }
    verify_directory_continuity(&directories, &links)?;
    // The shared sticky-ancestor exception is allowed only above the
    // immediate parent, including during the post-read continuity check.
    verify_final_parent(&directories[parent_index])?;

    let object = TargetObjectMetadata::from_snapshot(&before);
    let mut descriptor = TargetDescriptor {
        schema_version: TARGET_DESCRIPTOR_VERSION,
        profile: profile.clone(),
        target: target.clone(),
        target_sha256,
        elf_type,
        object,
        export_existence: ExportExistence::Unverified,
        hook_readiness: HookReadiness::Unverified,
        descriptor_sha256: String::new(),
    };
    descriptor.descriptor_sha256 =
        descriptor_digest(&descriptor).ok_or(TargetPreparationError::InvalidDescriptor)?;
    descriptor.validate()?;
    Ok(PreparedTarget {
        seal: FreshVerificationSeal {
            descriptor_sha256: descriptor.descriptor_sha256.clone(),
        },
        descriptor,
    })
}

#[cfg(target_os = "linux")]
impl TargetObjectMetadata {
    fn from_snapshot(snapshot: &FileSnapshot) -> Self {
        Self {
            device: snapshot.device,
            inode: snapshot.inode,
            size: snapshot.size,
            mode: snapshot.mode,
            uid: snapshot.uid,
            mtime_seconds: snapshot.mtime_seconds,
            mtime_nanoseconds: snapshot.mtime_nanoseconds,
            ctime_seconds: snapshot.ctime_seconds,
            ctime_nanoseconds: snapshot.ctime_nanoseconds,
        }
    }
}

fn descriptor_digest(descriptor: &TargetDescriptor) -> Option<String> {
    let payload = TargetDescriptorPayload {
        schema_version: descriptor.schema_version,
        profile: &descriptor.profile,
        target: &descriptor.target,
        target_sha256: &descriptor.target_sha256,
        elf_type: descriptor.elf_type,
        object: &descriptor.object,
        export_existence: descriptor.export_existence,
        hook_readiness: descriptor.hook_readiness,
    };
    let bytes = serde_json::to_vec(&payload).ok()?;
    let mut hash = Sha256::new();
    hash.update(TARGET_DESCRIPTOR_DIGEST_DOMAIN);
    hash.update(bytes);
    Some(hex_digest(hash.finalize()))
}

/// Validate a bounded, deserialized planning identity against the exact
/// request without creating a `PreparedTarget` or reopening the target. This
/// verifies only that the descriptor digest binds these stable metadata
/// fields; it is not fresh filesystem proof.
pub fn validate_descriptor_binding(
    profile: &SelectedCallsProfile,
    target: &ProductTargetSpec,
    target_sha256: &str,
    elf_type: PreparedElfType,
    object: &TargetObjectMetadata,
    descriptor_sha256: &str,
) -> Result<(), TargetPreparationError> {
    let descriptor = TargetDescriptor {
        schema_version: TARGET_DESCRIPTOR_VERSION,
        profile: profile.clone(),
        target: target.clone(),
        target_sha256: target_sha256.to_owned(),
        elf_type,
        object: object.clone(),
        export_existence: ExportExistence::Unverified,
        hook_readiness: HookReadiness::Unverified,
        descriptor_sha256: descriptor_sha256.to_owned(),
    };
    descriptor.validate()
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
fn hash_bytes(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes))
}

fn hex_digest(digest: impl IntoIterator<Item = u8>) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

struct BoundedDigest(String);

impl<'de> Deserialize<'de> for BoundedDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DigestVisitor;

        impl de::Visitor<'_> for DigestVisitor {
            type Value = BoundedDigest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a lowercase SHA-256 hexadecimal digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if !valid_digest(value) {
                    return Err(E::custom("invalid SHA-256 digest"));
                }
                Ok(BoundedDigest(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if !valid_digest(&value) {
                    return Err(E::custom("invalid SHA-256 digest"));
                }
                Ok(BoundedDigest(value))
            }
        }

        deserializer.deserialize_string(DigestVisitor)
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileSnapshot {
    device: u64,
    inode: u64,
    size: u64,
    mode: u32,
    uid: u32,
    mtime_seconds: i64,
    mtime_nanoseconds: i64,
    ctime_seconds: i64,
    ctime_nanoseconds: i64,
}

#[cfg(target_os = "linux")]
impl FileSnapshot {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            mtime_seconds: metadata.mtime(),
            mtime_nanoseconds: metadata.mtime_nsec(),
            ctime_seconds: metadata.ctime(),
            ctime_nanoseconds: metadata.ctime_nsec(),
        }
    }

    fn same_directory_identity(&self, other: &Self) -> bool {
        self.device == other.device
            && self.inode == other.inode
            && self.mode == other.mode
            && self.uid == other.uid
    }
}

#[cfg(target_os = "linux")]
fn file_snapshot(file: &std::fs::File) -> std::io::Result<FileSnapshot> {
    file.metadata()
        .map(|metadata| FileSnapshot::from_metadata(&metadata))
}

#[cfg(target_os = "linux")]
struct DirectoryLink {
    parent_index: usize,
    child_index: usize,
    name: std::ffi::CString,
    snapshot: FileSnapshot,
}

#[cfg(target_os = "linux")]
fn verify_trusted_directory(
    metadata: &FileSnapshot,
    immediate_parent: bool,
) -> Result<(), TargetPreparationError> {
    let directory_type = metadata.mode & libc::S_IFMT;
    let current_uid = unsafe { libc::geteuid() };
    let owner_trusted = metadata.uid == current_uid || metadata.uid == 0;
    let mode = metadata.mode;
    let sticky_root_shared = metadata.uid == 0 && mode & libc::S_ISVTX != 0;
    let writable_by_others = mode & 0o022 != 0;
    if directory_type != libc::S_IFDIR
        || !owner_trusted
        || (writable_by_others && (immediate_parent || !sticky_root_shared))
    {
        return Err(TargetPreparationError::UntrustedPath);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_final_parent(parent: &std::fs::File) -> Result<(), TargetPreparationError> {
    let metadata = file_snapshot(parent).map_err(|_| TargetPreparationError::UntrustedPath)?;
    verify_trusted_directory(&metadata, true)
}

#[cfg(target_os = "linux")]
fn verify_target_object(metadata: &FileSnapshot) -> Result<(), TargetPreparationError> {
    let file_type = metadata.mode & libc::S_IFMT;
    if file_type != libc::S_IFREG
        || metadata.uid != unsafe { libc::geteuid() }
        || metadata.size == 0
        || metadata.size > MAX_TARGET_FILE_BYTES
        || metadata.mode & 0o500 != 0o500
        || metadata.mode & 0o022 != 0
        || metadata.mode & 0o6000 != 0
    {
        return Err(if metadata.size > MAX_TARGET_FILE_BYTES {
            TargetPreparationError::TargetTooLarge
        } else {
            TargetPreparationError::UnsafeTargetFile
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn hash_bounded(
    file: &mut std::fs::File,
    expected_size: u64,
) -> Result<String, TargetPreparationError> {
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| TargetPreparationError::OpenFailed)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(TargetPreparationError::TargetTooLarge)?;
        if total > MAX_TARGET_FILE_BYTES || total > expected_size {
            return Err(TargetPreparationError::TargetChanged);
        }
        hash.update(&buffer[..count]);
    }
    if total != expected_size {
        return Err(TargetPreparationError::TargetChanged);
    }
    let digest = hash.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    Ok(output)
}

#[cfg(target_os = "linux")]
fn same_file_path(parent: &std::fs::File, name: &std::ffi::CStr, opened: &FileSnapshot) -> bool {
    let Ok(named) = stat_at(parent, name) else {
        return false;
    };
    &named == opened
}

#[cfg(target_os = "linux")]
fn verify_directory_continuity(
    directories: &[std::fs::File],
    links: &[DirectoryLink],
) -> Result<(), TargetPreparationError> {
    use std::os::fd::AsRawFd;

    for link in links {
        let parent = directories
            .get(link.parent_index)
            .ok_or(TargetPreparationError::TargetChanged)?;
        let child = directories
            .get(link.child_index)
            .ok_or(TargetPreparationError::TargetChanged)?;
        let current_child =
            file_snapshot(child).map_err(|_| TargetPreparationError::TargetChanged)?;
        let named_child =
            stat_at(parent, &link.name).map_err(|_| TargetPreparationError::TargetChanged)?;
        if !current_child.same_directory_identity(&link.snapshot)
            || !named_child.same_directory_identity(&link.snapshot)
        {
            return Err(TargetPreparationError::TargetChanged);
        }
    }
    for directory in directories {
        let metadata =
            file_snapshot(directory).map_err(|_| TargetPreparationError::TargetChanged)?;
        verify_trusted_directory(&metadata, false)?;
        let _ = directory.as_raw_fd();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn stat_at(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
) -> Result<FileSnapshot, TargetPreparationError> {
    use std::os::fd::AsRawFd;
    let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `value` is writable storage; parent FD/name are valid for this call.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(TargetPreparationError::TargetChanged);
    }
    // SAFETY: successful `fstatat` initialized the structure.
    let value = unsafe { value.assume_init() };
    Ok(FileSnapshot {
        device: value.st_dev,
        inode: value.st_ino,
        size: value.st_size.max(0) as u64,
        mode: value.st_mode,
        uid: value.st_uid,
        mtime_seconds: value.st_mtime,
        mtime_nanoseconds: value.st_mtime_nsec,
        ctime_seconds: value.st_ctime,
        ctime_nanoseconds: value.st_ctime_nsec,
    })
}

#[cfg(target_os = "linux")]
fn validate_elf64_x86_64(
    file: &std::fs::File,
    size: u64,
) -> Result<PreparedElfType, TargetPreparationError> {
    let mut header = [0u8; 64];
    read_exact_at(file, &mut header, 0)?;
    if &header[..4] != b"\x7fELF"
        || header[4] != 2
        || header[5] != 1
        || header[6] != 1
        || !matches!(header[7], 0 | 3)
        || header[8] != 0
        || read_u32(&header, 20)? != 1
        || read_u16(&header, 18)? != 62
        || read_u16(&header, 52)? != 64
    {
        return Err(TargetPreparationError::InvalidElf);
    }
    let object_type = read_u16(&header, 16)?;
    if object_type != 2 && object_type != 3 {
        return Err(TargetPreparationError::InvalidElf);
    }
    let entry = read_u64(&header, 24)?;
    let phoff = read_u64(&header, 32)?;
    let shoff = read_u64(&header, 40)?;
    let phentsize = read_u16(&header, 54)?;
    let phnum = read_u16(&header, 56)?;
    let shentsize = read_u16(&header, 58)?;
    let shnum = read_u16(&header, 60)?;
    let shstrndx = read_u16(&header, 62)?;
    if phentsize != 56 || phnum == 0 || phnum > MAX_ELF_PROGRAM_HEADERS || phoff < 64 {
        return Err(TargetPreparationError::InvalidElf);
    }
    let ph_bytes = u64::from(phentsize)
        .checked_mul(u64::from(phnum))
        .ok_or(TargetPreparationError::InvalidElf)?;
    let ph_end = phoff
        .checked_add(ph_bytes)
        .ok_or(TargetPreparationError::InvalidElf)?;
    if ph_end > size {
        return Err(TargetPreparationError::InvalidElf);
    }
    validate_section_table(shoff, shentsize, shnum, shstrndx, size)?;

    let mut executable_entry = false;
    let mut interpreter_count = 0u8;
    for index in 0..phnum {
        let offset = phoff
            .checked_add(u64::from(index) * u64::from(phentsize))
            .ok_or(TargetPreparationError::InvalidElf)?;
        let mut ph = [0u8; 56];
        read_exact_at(file, &mut ph, offset)?;
        let p_type = read_u32(&ph, 0)?;
        let p_flags = read_u32(&ph, 4)?;
        let p_offset = read_u64(&ph, 8)?;
        let p_vaddr = read_u64(&ph, 16)?;
        let p_filesz = read_u64(&ph, 32)?;
        let p_memsz = read_u64(&ph, 40)?;
        let p_align = read_u64(&ph, 48)?;
        if p_type == 1 {
            let segment_end = p_offset
                .checked_add(p_filesz)
                .ok_or(TargetPreparationError::InvalidElf)?;
            let virtual_end = p_vaddr
                .checked_add(p_memsz)
                .ok_or(TargetPreparationError::InvalidElf)?;
            if p_filesz > p_memsz
                || segment_end > size
                || (p_align > 1
                    && (!p_align.is_power_of_two() || p_offset % p_align != p_vaddr % p_align))
            {
                return Err(TargetPreparationError::InvalidElf);
            }
            if p_flags & 1 != 0 && entry >= p_vaddr && entry < virtual_end {
                executable_entry = true;
            }
        } else if p_type == 3 {
            interpreter_count = interpreter_count.saturating_add(1);
            validate_interpreter(file, size, p_offset, p_filesz)?;
        }
    }
    if !executable_entry {
        return Err(TargetPreparationError::InvalidElf);
    }
    match object_type {
        2 if interpreter_count <= 1 => Ok(PreparedElfType::EtExec),
        3 if interpreter_count == 1 => Ok(PreparedElfType::EtDynPie),
        _ => Err(TargetPreparationError::InvalidElf),
    }
}

#[cfg(target_os = "linux")]
fn validate_interpreter(
    file: &std::fs::File,
    size: u64,
    offset: u64,
    length: u64,
) -> Result<(), TargetPreparationError> {
    if length < 2 || length > MAX_ELF_INTERPRETER_BYTES as u64 {
        return Err(TargetPreparationError::InvalidElf);
    }
    let end = offset
        .checked_add(length)
        .ok_or(TargetPreparationError::InvalidElf)?;
    if end > size {
        return Err(TargetPreparationError::InvalidElf);
    }
    let mut interpreter = vec![0; length as usize];
    read_exact_at(file, &mut interpreter, offset)?;
    if interpreter.first() != Some(&b'/')
        || interpreter.last() != Some(&0)
        || interpreter[..interpreter.len() - 1].contains(&0)
    {
        return Err(TargetPreparationError::InvalidElf);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_section_table(
    offset: u64,
    entry_size: u16,
    count: u16,
    string_index: u16,
    file_size: u64,
) -> Result<(), TargetPreparationError> {
    if count == 0 {
        if offset != 0 || (entry_size != 0 && entry_size != 64) || string_index != 0 {
            return Err(TargetPreparationError::InvalidElf);
        }
        return Ok(());
    }
    if entry_size != 64 || count > MAX_ELF_SECTION_HEADERS || offset == 0 || string_index == 0xffff
    {
        return Err(TargetPreparationError::InvalidElf);
    }
    if string_index != 0 && string_index >= count {
        return Err(TargetPreparationError::InvalidElf);
    }
    let table_bytes = u64::from(entry_size)
        .checked_mul(u64::from(count))
        .ok_or(TargetPreparationError::InvalidElf)?;
    let end = offset
        .checked_add(table_bytes)
        .ok_or(TargetPreparationError::InvalidElf)?;
    if end > file_size {
        return Err(TargetPreparationError::InvalidElf);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_exact_at(
    file: &std::fs::File,
    mut bytes: &mut [u8],
    mut offset: u64,
) -> Result<(), TargetPreparationError> {
    use std::os::unix::fs::FileExt;
    while !bytes.is_empty() {
        let read = file
            .read_at(bytes, offset)
            .map_err(|_| TargetPreparationError::InvalidElf)?;
        if read == 0 {
            return Err(TargetPreparationError::InvalidElf);
        }
        offset = offset
            .checked_add(read as u64)
            .ok_or(TargetPreparationError::InvalidElf)?;
        bytes = &mut bytes[read..];
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, TargetPreparationError> {
    let raw: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or(TargetPreparationError::InvalidElf)?
        .try_into()
        .map_err(|_| TargetPreparationError::InvalidElf)?;
    Ok(u16::from_le_bytes(raw))
}

#[cfg(target_os = "linux")]
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, TargetPreparationError> {
    let raw: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or(TargetPreparationError::InvalidElf)?
        .try_into()
        .map_err(|_| TargetPreparationError::InvalidElf)?;
    Ok(u32::from_le_bytes(raw))
}

#[cfg(target_os = "linux")]
fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, TargetPreparationError> {
    let raw: [u8; 8] = bytes
        .get(offset..offset + 8)
        .ok_or(TargetPreparationError::InvalidElf)?
        .try_into()
        .map_err(|_| TargetPreparationError::InvalidElf)?;
    Ok(u64::from_le_bytes(raw))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tw_core::capture_profile::ProductTargetSpec;

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "traceweaver-target-preparation-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn target_path(&self) -> PathBuf {
            self.path().join("target")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn target_spec(path: &Path, duration: Option<u32>) -> ProductTargetSpec {
        ProductTargetSpec::new(
            path.to_str().unwrap().to_owned(),
            "calculate".into(),
            vec![
                String::new(),
                "$HOME; $(touch ignored)".into(),
                "row\nnext".into(),
            ],
            duration,
        )
        .unwrap()
    }

    fn write_elf(path: &Path, object_type: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 1024];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&object_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        let entry = if object_type == 2 {
            0x400100u64
        } else {
            0x100u64
        };
        bytes[24..32].copy_from_slice(&entry.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        let phnum = if object_type == 3 { 2u16 } else { 1u16 };
        bytes[56..58].copy_from_slice(&phnum.to_le_bytes());

        let mut load = [0u8; 56];
        load[0..4].copy_from_slice(&1u32.to_le_bytes());
        load[4..8].copy_from_slice(&5u32.to_le_bytes());
        load[8..16].copy_from_slice(&0u64.to_le_bytes());
        let base = if object_type == 2 { 0x400000u64 } else { 0u64 };
        load[16..24].copy_from_slice(&base.to_le_bytes());
        load[32..40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        load[40..48].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        load[48..56].copy_from_slice(&4096u64.to_le_bytes());
        let load_index = if object_type == 3 { 1 } else { 0 };
        let load_start = 64 + load_index * 56;
        bytes[load_start..load_start + 56].copy_from_slice(&load);

        if object_type == 3 {
            let interpreter = b"/lib64/ld.so\0";
            bytes[0x200..0x200 + interpreter.len()].copy_from_slice(interpreter);
            let mut interp = [0u8; 56];
            interp[0..4].copy_from_slice(&3u32.to_le_bytes());
            interp[4..8].copy_from_slice(&4u32.to_le_bytes());
            interp[8..16].copy_from_slice(&0x200u64.to_le_bytes());
            interp[32..40].copy_from_slice(&(interpreter.len() as u64).to_le_bytes());
            interp[40..48].copy_from_slice(&(interpreter.len() as u64).to_le_bytes());
            interp[48..56].copy_from_slice(&1u64.to_le_bytes());
            bytes[64..120].copy_from_slice(&interp);
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        bytes
    }

    fn prepare(path: &Path) -> Result<PreparedTarget, TargetPreparationError> {
        prepare_target(&SelectedCallsProfile::builtin(), &target_spec(path, None))
    }

    #[test]
    fn accepts_bounded_et_exec_and_pie_without_execution_or_symbol_claims() {
        for (object_type, expected) in
            [(2, PreparedElfType::EtExec), (3, PreparedElfType::EtDynPie)]
        {
            let directory = TestDirectory::new();
            write_elf(&directory.target_path(), object_type);
            let prepared = prepare(&directory.target_path()).unwrap();
            assert_eq!(prepared.descriptor().elf_type(), expected);
            assert_eq!(
                prepared.descriptor().export_existence(),
                ExportExistence::Unverified
            );
            assert_eq!(
                prepared.descriptor().hook_readiness(),
                HookReadiness::Unverified
            );
            assert_eq!(prepared.descriptor().target().duration_seconds(), 60);
            assert_eq!(
                prepared.descriptor_sha256(),
                prepared.descriptor().descriptor_sha256()
            );
            revalidate_prepared_target(&prepared).unwrap();
        }
    }

    #[test]
    fn streams_exact_content_hash_and_path_bound_descriptor() {
        let first = TestDirectory::new();
        let second = TestDirectory::new();
        let bytes = write_elf(&first.target_path(), 2);
        fs::write(second.target_path(), &bytes).unwrap();
        fs::set_permissions(second.target_path(), fs::Permissions::from_mode(0o700)).unwrap();
        let third_path = second.path().join("different-content");
        let mut different = bytes.clone();
        different[900] ^= 1;
        fs::write(&third_path, different).unwrap();
        fs::set_permissions(&third_path, fs::Permissions::from_mode(0o700)).unwrap();
        let first_prepared = prepare(&first.target_path()).unwrap();
        let second_prepared = prepare(&second.target_path()).unwrap();
        let third_prepared = prepare(&third_path).unwrap();
        assert_eq!(
            first_prepared.descriptor().target_sha256(),
            hash_bytes(&bytes)
        );
        assert_eq!(
            first_prepared.descriptor().target_sha256(),
            second_prepared.descriptor().target_sha256()
        );
        assert_ne!(
            first_prepared.descriptor().target_sha256(),
            third_prepared.descriptor().target_sha256()
        );
        assert_ne!(
            first_prepared.descriptor_sha256(),
            second_prepared.descriptor_sha256()
        );
    }

    #[test]
    fn rejects_missing_nonregular_fifo_and_symlinked_paths_without_blocking() {
        let directory = TestDirectory::new();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::OpenFailed
        );
        fs::create_dir(directory.target_path()).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::UnsafeTargetFile
        );
        fs::remove_dir(directory.target_path()).unwrap();

        let fifo = directory.path().join("fifo");
        let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o700) }, 0);
        assert_eq!(
            prepare(&fifo).unwrap_err(),
            TargetPreparationError::UnsafeTargetFile
        );

        let real = directory.path().join("real");
        write_elf(&real, 2);
        let final_link = directory.path().join("final-link");
        std::os::unix::fs::symlink(&real, &final_link).unwrap();
        assert_eq!(
            prepare(&final_link).unwrap_err(),
            TargetPreparationError::OpenFailed
        );

        let parent_link = directory.path().join("parent-link");
        std::os::unix::fs::symlink(directory.path(), &parent_link).unwrap();
        let through_parent = parent_link.join("real");
        assert_eq!(
            prepare(&through_parent).unwrap_err(),
            TargetPreparationError::UntrustedPath
        );
    }

    #[test]
    fn rejects_unsafe_parent_modes_file_permissions_and_setid() {
        let directory = TestDirectory::new();
        write_elf(&directory.target_path(), 2);
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::UntrustedPath
        );
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();

        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o300)).unwrap();
        assert!(matches!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::OpenFailed | TargetPreparationError::UnsafeTargetFile
        ));
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o4700)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::UnsafeTargetFile
        );
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o100)).unwrap();
        // Root with DAC override may open the file, but mode validation still
        // rejects its missing owner-read bit.
        assert!(matches!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::OpenFailed | TargetPreparationError::UnsafeTargetFile
        ));
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::UnsafeTargetFile
        );
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o720)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::UnsafeTargetFile
        );
    }

    #[test]
    fn root_owned_sticky_directory_is_only_trusted_as_an_ancestor() {
        let shared = FileSnapshot {
            device: 1,
            inode: 2,
            size: 0,
            mode: 0o040000 | 0o1777,
            uid: 0,
            mtime_seconds: 0,
            mtime_nanoseconds: 0,
            ctime_seconds: 0,
            ctime_nanoseconds: 0,
        };
        assert_eq!(verify_trusted_directory(&shared, false), Ok(()));
        assert_eq!(
            verify_trusted_directory(&shared, true),
            Err(TargetPreparationError::UntrustedPath)
        );
    }

    #[test]
    fn rejects_sparse_targets_above_the_existing_adapter_limit_before_hashing() {
        let directory = TestDirectory::new();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.target_path())
            .unwrap();
        file.set_len(MAX_TARGET_FILE_BYTES + 1).unwrap();
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::TargetTooLarge
        );
    }

    #[test]
    fn rejects_wrong_elf_headers_architecture_type_and_truncation() {
        let invalidators: [fn(&mut Vec<u8>); 11] = [
            |bytes| bytes[0] = 0,
            |bytes| bytes[4] = 1,
            |bytes| bytes[5] = 2,
            |bytes| bytes[6] = 2,
            |bytes| bytes[7] = 2,
            |bytes| bytes[8] = 1,
            |bytes| bytes[18..20].copy_from_slice(&3u16.to_le_bytes()),
            |bytes| bytes[16..18].copy_from_slice(&1u16.to_le_bytes()),
            |bytes| bytes[52..54].copy_from_slice(&63u16.to_le_bytes()),
            |bytes| bytes[54..56].copy_from_slice(&1u16.to_le_bytes()),
            |bytes| bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes()),
        ];
        for invalidate in invalidators {
            let directory = TestDirectory::new();
            let mut bytes = write_elf(&directory.target_path(), 2);
            invalidate(&mut bytes);
            fs::write(directory.target_path(), bytes).unwrap();
            fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(
                prepare(&directory.target_path()).unwrap_err(),
                TargetPreparationError::InvalidElf
            );
        }
        let directory = TestDirectory::new();
        fs::write(directory.target_path(), b"\x7fELF\x02\x01\x01").unwrap();
        fs::set_permissions(directory.target_path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            prepare(&directory.target_path()).unwrap_err(),
            TargetPreparationError::InvalidElf
        );
    }

    #[test]
    fn detects_object_and_parent_name_mutation_during_hash_without_sleeping() {
        let directory = TestDirectory::new();
        write_elf(&directory.target_path(), 2);
        let spec = target_spec(&directory.target_path(), None);
        let result =
            prepare_target_with_post_read_hook(&SelectedCallsProfile::builtin(), &spec, || {
                let file = OpenOptions::new()
                    .write(true)
                    .open(directory.target_path())
                    .unwrap();
                file.write_at(&[0], 0).unwrap();
            });
        assert_eq!(result.unwrap_err(), TargetPreparationError::TargetChanged);

        let ancestor_directory = TestDirectory::new();
        let nested = ancestor_directory.path().join("parent");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        let nested_target = nested.join("target");
        write_elf(&nested_target, 2);
        let moved = ancestor_directory.path().join("moved-parent");
        let nested_spec = target_spec(&nested_target, None);
        let ancestor_result = prepare_target_with_post_read_hook(
            &SelectedCallsProfile::builtin(),
            &nested_spec,
            || {
                fs::rename(&nested, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &nested).unwrap();
            },
        );
        assert_eq!(
            ancestor_result.unwrap_err(),
            TargetPreparationError::TargetChanged
        );
        fs::remove_file(&nested).unwrap();
        fs::rename(moved, nested).unwrap();

        let replacement_dir = TestDirectory::new();
        fs::remove_file(directory.target_path()).unwrap();
        write_elf(&directory.target_path(), 2);
        let replacement = replacement_dir.path().join("replacement");
        write_elf(&replacement, 2);
        let spec = target_spec(&directory.target_path(), None);
        let result =
            prepare_target_with_post_read_hook(&SelectedCallsProfile::builtin(), &spec, || {
                fs::rename(directory.target_path(), directory.path().join("old")).unwrap();
                fs::rename(replacement, directory.target_path()).unwrap();
            });
        assert_eq!(result.unwrap_err(), TargetPreparationError::TargetChanged);
    }

    #[test]
    fn descriptor_round_trip_is_bounded_and_digest_checked() {
        let directory = TestDirectory::new();
        write_elf(&directory.target_path(), 2);
        let prepared = prepare(&directory.target_path()).unwrap();
        let descriptor = prepared.descriptor();
        assert_eq!(descriptor.object().uid(), unsafe { libc::geteuid() });
        assert_eq!(
            descriptor.object().inode(),
            fs::metadata(directory.target_path()).unwrap().ino()
        );
        let encoded = descriptor.to_bounded_json().unwrap();
        let decoded = TargetDescriptor::from_bounded_json(&encoded).unwrap();
        assert_eq!(decoded, *descriptor);
        let cloned = decoded.clone();
        assert_eq!(cloned, decoded);
        let mut malformed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        malformed["schema_version"] = serde_json::json!(TARGET_DESCRIPTOR_VERSION + 1);
        assert_eq!(
            TargetDescriptor::from_bounded_json(&serde_json::to_vec(&malformed).unwrap())
                .unwrap_err(),
            TargetPreparationError::InvalidDescriptor
        );
        let mut unknown: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        unknown["unknown"] = serde_json::json!(true);
        assert!(
            TargetDescriptor::from_bounded_json(&serde_json::to_vec(&unknown).unwrap()).is_err()
        );
        let mut forged: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        forged["target_sha256"] = serde_json::json!("0".repeat(64));
        assert_eq!(
            TargetDescriptor::from_bounded_json(&serde_json::to_vec(&forged).unwrap()).unwrap_err(),
            TargetPreparationError::InvalidDescriptor
        );
        for (field, claim) in [
            ("export_existence", serde_json::json!("verified")),
            ("hook_readiness", serde_json::json!("ready")),
        ] {
            let mut forged: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            forged[field] = claim;
            assert!(
                TargetDescriptor::from_bounded_json(&serde_json::to_vec(&forged).unwrap()).is_err()
            );
        }
        assert_eq!(
            TargetDescriptor::from_bounded_json(&vec![b' '; MAX_TARGET_DESCRIPTOR_BYTES + 1])
                .unwrap_err(),
            TargetPreparationError::DescriptorTooLarge
        );
    }

    #[test]
    fn worst_case_json_escaping_fits_the_bounded_descriptor_and_round_trips_literally() {
        let directory = TestDirectory::new();
        let mut parent = directory.path().to_owned();
        for _ in 0..123 {
            parent.push("\u{1}".repeat(31));
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let executable = parent.join("target");
        write_elf(&executable, 2);
        let executable_path = executable.to_str().unwrap().to_owned();
        assert!(executable_path.len() <= tw_core::capture_profile::MAX_PRODUCT_TARGET_PATH_BYTES);
        assert!(
            executable_path
                .split('/')
                .filter(|component| !component.is_empty())
                .count()
                <= tw_core::capture_profile::MAX_PRODUCT_TARGET_PATH_COMPONENTS
        );
        let arguments = vec!["\u{1}".repeat(1023); 8];
        let spec = ProductTargetSpec::new(
            executable_path.clone(),
            "calculate".into(),
            arguments.clone(),
            None,
        )
        .unwrap();
        let prepared = prepare_target(&SelectedCallsProfile::builtin(), &spec).unwrap();
        let encoded = prepared.descriptor().to_bounded_json().unwrap();
        assert!(encoded.len() > 64 * 1024);
        assert!(encoded.len() <= MAX_TARGET_DESCRIPTOR_BYTES);
        let decoded = TargetDescriptor::from_bounded_json(&encoded).unwrap();
        assert_eq!(decoded, *prepared.descriptor());
        assert_eq!(decoded.target().executable_path(), executable_path);
        assert_eq!(decoded.target().literal_arguments(), arguments);
    }
}
