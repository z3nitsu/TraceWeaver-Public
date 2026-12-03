//! Local Hub/Node identities and bounded, versioned configuration.
//!
//! Identity creation is explicit through the initialization constructors.
//! Loading configuration never creates or replaces identity. Configuration
//! updates serialize writers in this process and, for Node configuration on
//! Unix, across cooperating processes through a stable adjacent lock file.
//! Writers then use a same-directory temporary file and rename. This protects
//! readers from partial writes but does not promise power-loss durability of
//! the containing directory entry.

use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const CONFIG_VERSION: u32 = 1;
pub const MAX_STATE_FILE_BYTES: usize = 256 * 1024;
pub const MAX_REGISTRY_ENTRIES: usize = 1024;
pub const MAX_REGISTRY_FINGERPRINTS: usize = 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_HUB_ID_BYTES: usize = 64;
const MAX_NODE_ID_BYTES: usize = 256;
const MAX_ENDPOINT_BYTES: usize = 4096;
const MAX_SERVER_NAME_BYTES: usize = 253;
const MAX_NODE_VERSION_BYTES: usize = 128;
const MAX_PLATFORM_BYTES: usize = 32;
const MAX_ARCHITECTURE_BYTES: usize = 64;
const MAX_LISTEN_ADDRESS_BYTES: usize = 256;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
static STATE_WRITE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
struct NodeConfigWriteLock(File);

#[cfg(unix)]
impl Drop for NodeConfigWriteLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
struct NodeConfigWriteLock;

#[cfg(unix)]
fn node_config_lock_path(path: &Path) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .ok_or("Node configuration path has no file name")?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".traceweaver.lock");
    Ok(path.with_file_name(lock_name))
}

#[cfg(unix)]
fn acquire_node_config_write_lock(path: &Path) -> Result<NodeConfigWriteLock, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let lock_path = node_config_lock_path(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|_| "cannot open Node configuration update lock")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect Node configuration update lock")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err("Node configuration update lock is not an owner-private regular file".into());
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err("cannot lock Node configuration updates".into());
    }
    let named = fs::symlink_metadata(&lock_path)
        .map_err(|_| "Node configuration update lock changed while locking")?;
    if !named.is_file()
        || named.dev() != metadata.dev()
        || named.ino() != metadata.ino()
        || named.uid() != metadata.uid()
        || named.permissions().mode() & 0o077 != 0
    {
        return Err("Node configuration update lock changed while locking".into());
    }
    Ok(NodeConfigWriteLock(file))
}

#[cfg(not(unix))]
fn acquire_node_config_write_lock(_path: &Path) -> Result<NodeConfigWriteLock, String> {
    Ok(NodeConfigWriteLock)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialFileRef {
    path: PathBuf,
}

impl CredentialFileRef {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, String> {
        let result = Self { path: path.into() };
        result.validate()?;
        Ok(result)
    }

    pub fn as_path(&self) -> &Path {
        &self.path
    }

    fn validate(&self) -> Result<(), String> {
        validate_path(&self.path, "credential file reference")
    }
}

impl fmt::Debug for CredentialFileRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialFileRef([redacted path])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    pub schema_version: u32,
    pub hub_id: String,
    pub listen_address: Option<String>,
    #[serde(default)]
    pub enrollment_listen_address: Option<String>,
    pub server_certificate: Option<CredentialFileRef>,
    pub server_private_key: Option<CredentialFileRef>,
    pub trusted_node_ca: Option<CredentialFileRef>,
    #[serde(default)]
    pub managed_ca_private_key: Option<CredentialFileRef>,
    /// SHA-256 of the exact encrypted PKCS#8 bytes; detects accidental replacement/corruption.
    #[serde(default)]
    pub managed_ca_private_key_sha256: Option<String>,
    /// SHA-256 of the Hub TLS SubjectPublicKeyInfo, preserving managed identity continuity.
    #[serde(default)]
    pub managed_server_spki_sha256: Option<String>,
    pub trust_registry: Option<PathBuf>,
    pub bundle_root: Option<PathBuf>,
}

impl HubConfig {
    /// Generate a new logical Hub identity for an explicit initialization flow.
    /// This does not write a file; callers must persist it with the create API
    /// and handle an existing-file error.
    pub fn for_initialization() -> Result<Self, String> {
        Ok(Self {
            schema_version: CONFIG_VERSION,
            hub_id: random_identity("hub")?,
            listen_address: None,
            enrollment_listen_address: None,
            server_certificate: None,
            server_private_key: None,
            trusted_node_ca: None,
            managed_ca_private_key: None,
            managed_ca_private_key_sha256: None,
            managed_server_spki_sha256: None,
            trust_registry: None,
            bundle_root: None,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CONFIG_VERSION || !valid_generated_identity(&self.hub_id, "hub") {
            return Err("invalid or unsupported Hub configuration".into());
        }
        if let Some(address) = &self.listen_address {
            if address.is_empty()
                || address.len() > MAX_LISTEN_ADDRESS_BYTES
                || address.parse::<std::net::SocketAddr>().is_err()
            {
                return Err("invalid Hub listen address".into());
            }
        }
        if let Some(address) = &self.enrollment_listen_address {
            if address.is_empty()
                || address.len() > MAX_LISTEN_ADDRESS_BYTES
                || address.parse::<std::net::SocketAddr>().is_err()
            {
                return Err("invalid Hub enrollment listen address".into());
            }
        }
        for reference in [
            self.server_certificate.as_ref(),
            self.server_private_key.as_ref(),
            self.trusted_node_ca.as_ref(),
            self.managed_ca_private_key.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            reference.validate()?;
        }
        for digest in [
            self.managed_ca_private_key_sha256.as_deref(),
            self.managed_server_spki_sha256.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !valid_fingerprint(digest) {
                return Err("invalid managed Hub certificate-key commitment".into());
            }
        }
        if self.managed_ca_private_key_sha256.is_some() && self.managed_ca_private_key.is_none() {
            return Err("managed CA-key commitment has no key reference".into());
        }
        if self.managed_server_spki_sha256.is_some()
            && (self.server_certificate.is_none() || self.server_private_key.is_none())
        {
            return Err("managed server-key commitment has no TLS key references".into());
        }
        if let Some(path) = &self.trust_registry {
            validate_path(path, "Hub trust-registry path")?;
        }
        if let Some(path) = &self.bundle_root {
            validate_path(path, "Hub bundle-root path")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub schema_version: u32,
    /// Uses the same bounded path-segment semantics as the Node ID.
    pub node_id: String,
    pub hub_endpoint: Option<String>,
    pub hub_ca: Option<CredentialFileRef>,
    pub node_certificate: Option<CredentialFileRef>,
    pub node_private_key: Option<CredentialFileRef>,
    pub expected_server_name: Option<String>,
    pub node_version: Option<String>,
    pub platform: Option<String>,
    pub architecture: Option<String>,
    pub spool_directory: Option<PathBuf>,
    /// Optional capability advertisement persisted with a configured Node.
    /// Older manual configurations omit this and retain their existing behavior.
    #[serde(default)]
    pub capability_model: Option<tw_core::NodeCapabilityModel>,
    /// Present only for Nodes finalized from an acknowledged guided enrollment.
    #[serde(default)]
    pub managed_enrollment: Option<ManagedNodeMetadata>,
}

/// Bounded public commitments for a completed guided Node join. The private
/// key remains in the owner-private credential file referenced by NodeConfig.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedNodeMetadata {
    pub schema_version: u32,
    pub hub_id: String,
    pub invitation_id: String,
    pub request_id: String,
    pub public_key_sha256: String,
    pub node_certificate_sha256: String,
    pub hub_ca_sha256: String,
    pub hub_server_spki_sha256: String,
}

impl ManagedNodeMetadata {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || !valid_generated_identity(&self.hub_id, "hub")
            || !crate::enrollment_request::valid_invitation_id(&self.invitation_id)
            || !crate::enrollment_request::valid_request_id(&self.request_id)
            || [
                &self.public_key_sha256,
                &self.node_certificate_sha256,
                &self.hub_ca_sha256,
                &self.hub_server_spki_sha256,
            ]
            .into_iter()
            .any(|value| !valid_fingerprint(value))
        {
            return Err("invalid managed Node identity metadata".into());
        }
        Ok(())
    }
}

impl NodeConfig {
    /// Generate a new random Node identity for an explicit initialization flow.
    /// Loading or reading configuration never generates a replacement ID.
    pub fn for_initialization() -> Result<Self, String> {
        Ok(Self {
            schema_version: CONFIG_VERSION,
            node_id: generate_node_id()?,
            hub_endpoint: None,
            hub_ca: None,
            node_certificate: None,
            node_private_key: None,
            expected_server_name: None,
            node_version: None,
            platform: None,
            architecture: None,
            spool_directory: None,
            capability_model: None,
            managed_enrollment: None,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CONFIG_VERSION || !valid_node_id(&self.node_id) {
            return Err("invalid or unsupported Node configuration".into());
        }
        if let Some(endpoint) = &self.hub_endpoint {
            let authority = endpoint
                .strip_prefix("https://")
                .and_then(|rest| rest.split(['/', '?', '#']).next())
                .unwrap_or_default();
            if endpoint.len() > MAX_ENDPOINT_BYTES
                || authority.is_empty()
                || authority.starts_with(':')
                || authority.contains('@')
                || tonic::transport::Endpoint::from_shared(endpoint.clone()).is_err()
            {
                return Err("invalid Node Hub endpoint".into());
            }
        }
        for reference in [
            self.hub_ca.as_ref(),
            self.node_certificate.as_ref(),
            self.node_private_key.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            reference.validate()?;
        }
        if let Some(server_name) = &self.expected_server_name {
            if !bounded_nonempty(server_name, MAX_SERVER_NAME_BYTES)
                || server_name.bytes().any(|byte| byte.is_ascii_whitespace())
            {
                return Err("invalid expected Hub server name".into());
            }
        }
        if self
            .node_version
            .as_ref()
            .is_some_and(|value| !bounded_nonempty(value, MAX_NODE_VERSION_BYTES))
            || self
                .platform
                .as_ref()
                .is_some_and(|value| !bounded_nonempty(value, MAX_PLATFORM_BYTES))
            || self
                .architecture
                .as_ref()
                .is_some_and(|value| !bounded_nonempty(value, MAX_ARCHITECTURE_BYTES))
        {
            return Err("invalid bounded Node metadata".into());
        }
        if let Some(path) = &self.spool_directory {
            validate_path(path, "Node spool-directory path")?;
        }
        if let Some(model) = &self.capability_model {
            model
                .validate()
                .map_err(|_| "invalid persisted Node capability model")?;
            if model.node_id.0 != self.node_id
                || model.architecture.len() > MAX_ARCHITECTURE_BYTES
                || model.adapters.len() > crate::MAX_NODE_ADAPTERS
                || model.capture_capabilities.len() + model.environment_capabilities.len()
                    > crate::MAX_NODE_CAPABILITIES
                || model
                    .capture_capabilities
                    .iter()
                    .chain(&model.environment_capabilities)
                    .any(|capability| {
                        capability.name.len() > crate::MAX_CAPABILITY_NAME_BYTES
                            || capability.detail.as_ref().is_some_and(|detail| {
                                detail.len() > crate::MAX_CAPABILITY_DETAIL_BYTES
                            })
                    })
            {
                return Err("invalid persisted Node capability model".into());
            }
        }
        if let Some(managed) = &self.managed_enrollment {
            managed.validate()?;
            if self.hub_endpoint.is_none()
                || self.hub_ca.is_none()
                || self.node_certificate.is_none()
                || self.node_private_key.is_none()
                || self.expected_server_name.is_none()
                || self.capability_model.is_none()
            {
                return Err("managed Node configuration is missing required references".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTrustRegistry {
    pub schema_version: u32,
    pub nodes: Vec<HubTrustEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTrustEntry {
    pub node_id: String,
    pub certificate_sha256: Vec<String>,
    #[serde(default)]
    pub guided_issued: bool,
}

impl HubTrustRegistry {
    pub fn new(nodes: Vec<HubTrustEntry>) -> Result<Self, String> {
        let registry = Self {
            schema_version: CONFIG_VERSION,
            nodes,
        };
        registry.validate()?;
        Ok(registry)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CONFIG_VERSION || self.nodes.len() > MAX_REGISTRY_ENTRIES {
            return Err("invalid or unsupported Hub trust registry".into());
        }
        let mut node_ids = BTreeSet::new();
        let mut fingerprints = BTreeSet::new();
        let mut total_fingerprints = 0usize;
        for entry in &self.nodes {
            if !valid_node_id(&entry.node_id)
                || !node_ids.insert(entry.node_id.as_str())
                || entry.certificate_sha256.is_empty()
            {
                return Err("invalid or duplicate Node in Hub trust registry".into());
            }
            total_fingerprints = total_fingerprints
                .checked_add(entry.certificate_sha256.len())
                .ok_or("Hub trust registry fingerprint count overflow")?;
            for fingerprint in &entry.certificate_sha256 {
                if !valid_fingerprint(fingerprint) || !fingerprints.insert(fingerprint.as_str()) {
                    return Err("invalid or duplicate certificate fingerprint".into());
                }
            }
        }
        if total_fingerprints > MAX_REGISTRY_FINGERPRINTS {
            return Err("Hub trust registry has too many certificate fingerprints".into());
        }
        Ok(())
    }

    /// Convert to the fingerprint-to-Node-ID bindings consumed by the
    /// mTLS Hub transport.
    pub fn mtls_bindings(&self) -> Result<BTreeMap<String, String>, String> {
        self.validate()?;
        let mut bindings = BTreeMap::new();
        for entry in &self.nodes {
            for fingerprint in &entry.certificate_sha256 {
                bindings.insert(fingerprint.clone(), entry.node_id.clone());
            }
        }
        Ok(bindings)
    }
    pub fn mtls_auth_bindings(&self) -> Result<BTreeMap<String, (String, bool)>, String> {
        self.validate()?;
        let mut bindings = BTreeMap::new();
        for entry in &self.nodes {
            for fingerprint in &entry.certificate_sha256 {
                bindings.insert(
                    fingerprint.clone(),
                    (entry.node_id.clone(), entry.guided_issued),
                );
            }
        }
        Ok(bindings)
    }
}

pub fn create_hub_config(path: &Path, config: &HubConfig) -> Result<(), String> {
    config.validate()?;
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    reject_symlink_target(path)?;
    write_new_atomic(path, config)
}

pub fn save_hub_config(path: &Path, config: &HubConfig) -> Result<(), String> {
    config.validate()?;
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    let previous = read_if_present::<HubConfig>(path)?
        .ok_or("Hub configuration does not exist; initialize it explicitly first")?;
    previous.validate()?;
    if previous.hub_id != config.hub_id {
        return Err("refusing to replace the existing Hub identity".into());
    }
    write_replace_atomic(path, config)
}

pub fn create_node_config(path: &Path, config: &NodeConfig) -> Result<(), String> {
    config.validate()?;
    if config.managed_enrollment.is_some() {
        validate_owner_private_node_config_path(path, false)?;
    }
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    reject_symlink_target(path)?;
    write_new_atomic(path, config)
}

pub fn save_node_config(path: &Path, config: &NodeConfig) -> Result<(), String> {
    config.validate()?;
    if config.managed_enrollment.is_some() {
        validate_owner_private_node_config_path(path, true)?;
    }
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    let _file_guard = acquire_node_config_write_lock(path)?;
    let previous = read_if_present::<NodeConfig>(path)?
        .ok_or("Node configuration does not exist; initialize it explicitly first")?;
    previous.validate()?;
    if previous.node_id != config.node_id {
        return Err("refusing to replace the existing Node identity".into());
    }
    write_replace_atomic(path, config)
}

pub fn save_node_config_if_unchanged(
    path: &Path,
    expected: &NodeConfig,
    config: &NodeConfig,
) -> Result<(), String> {
    expected.validate()?;
    config.validate()?;
    if config.managed_enrollment.is_some() {
        validate_owner_private_node_config_path(path, true)?;
    }
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    let _file_guard = acquire_node_config_write_lock(path)?;
    let previous = read_if_present::<NodeConfig>(path)?
        .ok_or("Node configuration does not exist; initialize it explicitly first")?;
    previous.validate()?;
    if previous.node_id != config.node_id || expected.node_id != config.node_id {
        return Err("refusing to replace the existing Node identity".into());
    }
    if &previous != expected {
        return Err("Node configuration changed; reload it before retrying the update".into());
    }
    write_replace_atomic(path, config)
}

pub fn load_hub_config(path: &Path) -> Result<HubConfig, String> {
    let config: HubConfig = read_bounded_json(path, "Hub configuration")?;
    config.validate()?;
    Ok(config)
}

pub fn load_node_config(path: &Path) -> Result<NodeConfig, String> {
    let config: NodeConfig = read_bounded_json(path, "Node configuration")?;
    config.validate()?;
    if config.managed_enrollment.is_some() {
        validate_owner_private_node_config_path(path, true)?;
    }
    Ok(config)
}

fn validate_owner_private_node_config_path(path: &Path, must_exist: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let metadata = fs::symlink_metadata(parent)
            .map_err(|_| "cannot inspect managed Node configuration directory")?;
        if metadata.file_type().is_symlink()
            || path_has_symlink_component(parent)
            || fs::canonicalize(parent).is_err()
            || !metadata.is_dir()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.permissions().mode() & 0o700 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("managed Node configuration directory is not owner-private".into());
        }
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || !metadata.is_file()
                    || metadata.permissions().mode() & 0o077 != 0
                    || metadata.permissions().mode() & 0o400 == 0
                    || metadata.uid() != unsafe { libc::geteuid() } =>
            {
                Err("managed Node configuration must be an owner-private regular file".into())
            }
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !must_exist => Ok(()),
            Err(_) => Err("cannot inspect managed Node configuration".into()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, must_exist);
        Err("managed Node configuration protection is unavailable on this platform".into())
    }
}

#[cfg(unix)]
fn path_has_symlink_component(path: &Path) -> bool {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let Ok(current) = env::current_dir() else {
            return true;
        };
        current.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => {
                current.pop();
                continue;
            }
            Component::Normal(value) => current.push(value),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}

pub fn save_trust_registry(path: &Path, registry: &HubTrustRegistry) -> Result<(), String> {
    registry.validate()?;
    let _guard = STATE_WRITE_LOCK
        .lock()
        .map_err(|_| "local-state writer lock poisoned")?;
    if let Some(previous) = read_if_present::<HubTrustRegistry>(path)? {
        previous.validate()?;
    }
    reject_symlink_target(path)?;
    write_replace_atomic(path, registry)
}

pub fn load_trust_registry(path: &Path) -> Result<HubTrustRegistry, String> {
    let value: serde_json::Value = read_bounded_json(path, "Hub trust registry")?;
    if value.get("hub_id").is_some() {
        let store: crate::enrollment_invitation::InvitationStore =
            serde_json::from_value(value).map_err(|_| "invalid Hub provisioning state")?;
        store.validate()?;
        if !matches!(
            store.schema_version,
            crate::enrollment_invitation::STORAGE_VERSION
                | crate::enrollment_invitation::DISABLED_STORAGE_VERSION
        ) || store.trust_registry_path != path
        {
            return Err("Hub provisioning state is bound to a different path or version".into());
        }
        return store
            .trust_registry
            .ok_or("unified provisioning state is missing its trust registry".into());
    }
    let registry: HubTrustRegistry =
        serde_json::from_value(value).map_err(|_| "invalid Hub trust registry")?;
    registry.validate()?;
    Ok(registry)
}

fn platform_path_is_absolute(os: &str, path: &Path) -> bool {
    if os != "windows" {
        return path.is_absolute();
    }
    let value = path.as_os_str().to_string_lossy();
    let bytes = value.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\'))
        || value.starts_with("\\\\")
        || value.starts_with("//")
}

fn absolute_user_directory(
    os: &str,
    value: Option<&std::ffi::OsStr>,
    variable: &str,
) -> Result<Option<PathBuf>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let path = PathBuf::from(value);
    if !platform_path_is_absolute(os, &path) {
        return Err(format!("{variable} must be absolute"));
    }
    Ok(Some(path))
}

/// Return an explicit file override, or the platform's normal per-user
/// configuration file. If no platform user directory can be discovered, no
/// implicit path is returned, allowing fully specified legacy CLI use.
pub fn config_path(explicit: Option<&Path>, file_name: &str) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit {
        validate_path(path, "configuration path")?;
        return Ok(Some(path.to_path_buf()));
    }
    let Some(directory) = platform_config_dir_from(
        env::consts::OS,
        env::var_os("HOME").as_deref(),
        env::var_os("APPDATA").as_deref(),
        env::var_os("XDG_CONFIG_HOME").as_deref(),
    )?
    else {
        return Ok(None);
    };
    Ok(Some(directory.join(file_name)))
}

pub fn default_node_spool_directory() -> Result<Option<PathBuf>, String> {
    default_node_spool_directory_from(
        env::consts::OS,
        env::var_os("HOME").as_deref(),
        env::var_os("APPDATA").as_deref(),
        env::var_os("LOCALAPPDATA").as_deref(),
        env::var_os("XDG_STATE_HOME").as_deref(),
    )
}

fn default_node_spool_directory_from(
    os: &str,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
    local_appdata: Option<&std::ffi::OsStr>,
    xdg_state: Option<&std::ffi::OsStr>,
) -> Result<Option<PathBuf>, String> {
    match os {
        "windows" => {
            Ok(
                absolute_user_directory(os, local_appdata.or(appdata), "LOCALAPPDATA/APPDATA")?
                    .map(|path| path.join("TraceWeaver").join("spool")),
            )
        }
        "macos" => Ok(absolute_user_directory(os, home, "HOME")?.map(|path| {
            path.join("Library")
                .join("Application Support")
                .join("TraceWeaver")
                .join("spool")
        })),
        _ => {
            if let Some(state) = xdg_state {
                let path = PathBuf::from(state);
                if !platform_path_is_absolute(os, &path) {
                    return Err("XDG_STATE_HOME must be absolute".into());
                }
                Ok(Some(path.join("traceweaver").join("spool")))
            } else {
                Ok(absolute_user_directory(os, home, "HOME")?.map(|path| {
                    path.join(".local")
                        .join("state")
                        .join("traceweaver")
                        .join("spool")
                }))
            }
        }
    }
}

fn platform_config_dir_from(
    os: &str,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
    xdg_config: Option<&std::ffi::OsStr>,
) -> Result<Option<PathBuf>, String> {
    match os {
        "windows" => {
            Ok(absolute_user_directory(os, appdata, "APPDATA")?
                .map(|path| path.join("TraceWeaver")))
        }
        "macos" => Ok(absolute_user_directory(os, home, "HOME")?.map(|path| {
            path.join("Library")
                .join("Application Support")
                .join("TraceWeaver")
        })),
        _ => {
            if let Some(config) = xdg_config {
                let path = PathBuf::from(config);
                if !platform_path_is_absolute(os, &path) {
                    return Err("XDG_CONFIG_HOME must be absolute".into());
                }
                Ok(Some(path.join("traceweaver")))
            } else {
                Ok(absolute_user_directory(os, home, "HOME")?
                    .map(|path| path.join(".config").join("traceweaver")))
            }
        }
    }
}

pub(crate) fn generate_node_id() -> Result<String, String> {
    random_identity("node")
}

fn random_identity(prefix: &str) -> Result<String, String> {
    let mut random = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| "operating-system random source unavailable".to_owned())?;
    let mut value = String::with_capacity(prefix.len() + 1 + random.len() * 2);
    value.push_str(prefix);
    value.push('-');
    for byte in random {
        use std::fmt::Write as _;
        write!(&mut value, "{byte:02x}").map_err(|_| "identity formatting failed")?;
    }
    Ok(value)
}

fn valid_generated_identity(value: &str, prefix: &str) -> bool {
    let Some(suffix) = value.strip_prefix(&format!("{prefix}-")) else {
        return false;
    };
    value.len() <= MAX_HUB_ID_BYTES
        && suffix.len() == 32
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_node_id(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_NODE_ID_BYTES
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn bounded_nonempty(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty() && value.len() <= maximum
}

fn validate_path(path: &Path, description: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_PATH_BYTES {
        return Err(format!("invalid bounded {description}"));
    }
    Ok(())
}

fn read_if_present<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_bounded_json(path, "existing local state").map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot inspect existing local state".into()),
    }
}

pub(crate) fn read_bounded_bytes(
    path: &Path,
    description: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    read_bounded_bytes_with_limit(path, description, MAX_STATE_FILE_BYTES)
}

fn read_bounded_bytes_with_limit(
    path: &Path,
    description: &str,
    maximum_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    validate_path(path, description)?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| format!("cannot inspect {description}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{description} must be a regular file, not a symlink"
        ));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    .map_err(|_| format!("cannot open {description}"))?;
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
            .open(path)
    }
    .map_err(|_| format!("cannot open {description}"))?;
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path).map_err(|_| format!("cannot open {description}"))?;
    let opened_metadata = file
        .metadata()
        .map_err(|_| format!("cannot inspect {description}"))?;
    if !opened_metadata.is_file() || opened_metadata.file_type().is_symlink() {
        return Err(format!(
            "{description} must be a regular file, not a symlink"
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(maximum_bytes.min(4096)));
    file.take((maximum_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("cannot read {description}"))?;
    if bytes.len() > maximum_bytes {
        return Err(format!(
            "{description} exceeds the {} KiB limit",
            maximum_bytes / 1024
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_json<T: DeserializeOwned>(
    path: &Path,
    description: &str,
) -> Result<T, String> {
    read_bounded_json_with_limit(path, description, MAX_STATE_FILE_BYTES)
}

pub(crate) fn read_bounded_json_with_limit<T: DeserializeOwned>(
    path: &Path,
    description: &str,
    maximum_bytes: usize,
) -> Result<T, String> {
    let bytes = read_bounded_bytes_with_limit(path, description, maximum_bytes)?;
    serde_json::from_slice(&bytes).map_err(|error| format!("invalid {description} JSON: {error}"))
}

fn write_new_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = bounded_json(value)?;
    let temporary = write_temporary(path, &bytes)?;
    match fs::hard_link(&temporary, path) {
        Ok(()) => {
            let _ = fs::remove_file(&temporary);
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Err("local state already exists; refusing to replace it".into())
            } else {
                Err("cannot atomically create local state".into())
            }
        }
    }
}

pub(crate) fn write_replace_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    write_replace_atomic_with_limit(path, value, MAX_STATE_FILE_BYTES)
}

pub(crate) fn write_replace_atomic_with_limit<T: Serialize>(
    path: &Path,
    value: &T,
    maximum_bytes: usize,
) -> Result<(), String> {
    write_replace_atomic_with_limit_preflight(path, value, maximum_bytes, || Ok(()))
}

pub(crate) fn write_replace_atomic_with_limit_preflight<T, F>(
    path: &Path,
    value: &T,
    maximum_bytes: usize,
    preflight: F,
) -> Result<(), String>
where
    T: Serialize,
    F: FnOnce() -> Result<(), String>,
{
    reject_symlink_target(path)?;
    preflight()?;
    let bytes = bounded_json_with_limit(value, maximum_bytes)?;
    let temporary = write_temporary(path, &bytes)?;
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(&temporary);
            Err("cannot atomically replace local state".into())
        }
    }
}

/// Atomically create bounded state without replacing a file that appeared
/// after the caller's existence check.
pub(crate) fn create_new_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    reject_symlink_target(path)?;
    write_new_atomic(path, value)
}

/// Require a local secret-bearing state file to live in an owner-private
/// directory and, when present, to be an owner-private regular file.
pub(crate) fn validate_owner_private_state_path(path: &Path) -> Result<(), String> {
    validate_path(path, "private local-state path")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata =
        fs::symlink_metadata(parent).map_err(|_| "cannot inspect private local-state parent")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("private local-state parent must be a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.permissions().mode() & 0o700 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("private local-state parent must be owner-private".into());
        }
        match fs::symlink_metadata(path) {
            Ok(file) => {
                if file.file_type().is_symlink()
                    || !file.is_file()
                    || file.permissions().mode() & 0o077 != 0
                    || file.uid() != unsafe { libc::geteuid() }
                {
                    return Err("private local state must be an owner-private regular file".into());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot inspect private local state".into()),
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Err("owner-private local-state validation is unavailable on this platform".into())
    }
}

fn bounded_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, String> {
    bounded_json_with_limit(value, MAX_STATE_FILE_BYTES)
}

fn bounded_json_with_limit<T: Serialize>(
    value: &T,
    maximum_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(value).map_err(|_| "cannot serialize local state".to_owned())?,
    );
    if bytes.len() > maximum_bytes {
        return Err(format!(
            "serialized local state exceeds the {} KiB limit",
            maximum_bytes / 1024
        ));
    }
    Ok(bytes)
}

fn write_temporary(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    validate_path(path, "local-state path")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    create_private_directories(parent)?;
    for _ in 0..32 {
        let serial = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = path
            .file_name()
            .ok_or("local-state path has no file name")?
            .to_string_lossy();
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), serial));
        match open_private_file(&temporary) {
            Ok(mut file) => {
                if file.write_all(bytes).is_err() || file.sync_all().is_err() {
                    let _ = fs::remove_file(&temporary);
                    return Err("cannot write local state".into());
                }
                drop(file);
                return Ok(temporary);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create temporary local state".into()),
        }
    }
    Err("cannot allocate a unique temporary local-state file".into())
}

fn reject_symlink_target(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err("local-state target must be a regular file, not a symlink".into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect local-state target".into()),
    }
}

#[cfg(unix)]
fn create_private_directories(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(path)
        .map_err(|_| "cannot create local-state directory".to_owned())
}

pub(crate) fn ensure_private_state_directory(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_PATH_BYTES {
        return Err("invalid private local-state directory".into());
    }
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directories(path)?
        }
        Err(_) => return Err("cannot inspect private local-state directory".into()),
    }
    validate_owner_private_state_path(&path.join("state.json"))
}

#[cfg(not(unix))]
fn create_private_directories(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|_| "cannot create local-state directory".to_owned())
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

pub(crate) fn valid_generated_node_id(value: &str) -> bool {
    valid_generated_identity(value, "node")
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("tw-{label}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn generated_node_ids_are_canonical_and_unique() {
        let mut ids = BTreeSet::new();
        for _ in 0..64 {
            let node_id = generate_node_id().unwrap();
            assert!(valid_generated_identity(&node_id, "node"));
            assert!(valid_node_id(&node_id));
            assert!(ids.insert(node_id), "generated duplicate Node ID");
        }
    }

    #[test]
    fn generated_identities_reload_stably_and_cannot_be_replaced() {
        let root = test_root("identity");
        fs::create_dir_all(&root).unwrap();
        let hub_path = root.join("hub.json");
        let node_path = root.join("node.json");
        let hub = HubConfig::for_initialization().unwrap();
        let node = NodeConfig::for_initialization().unwrap();
        assert!(valid_generated_identity(&hub.hub_id, "hub"));
        assert!(valid_generated_identity(&node.node_id, "node"));
        assert_ne!(hub.hub_id, HubConfig::for_initialization().unwrap().hub_id);
        assert_ne!(
            node.node_id,
            NodeConfig::for_initialization().unwrap().node_id
        );
        create_hub_config(&hub_path, &hub).unwrap();
        create_node_config(&node_path, &node).unwrap();
        assert_eq!(load_hub_config(&hub_path).unwrap().hub_id, hub.hub_id);
        assert_eq!(load_node_config(&node_path).unwrap().node_id, node.node_id);
        assert!(create_hub_config(&hub_path, &HubConfig::for_initialization().unwrap()).is_err());
        assert!(
            create_node_config(&node_path, &NodeConfig::for_initialization().unwrap()).is_err()
        );

        let mut replacement = HubConfig::for_initialization().unwrap();
        replacement.listen_address = Some("127.0.0.1:7443".into());
        assert!(save_hub_config(&hub_path, &replacement).is_err());
        let mut updated = hub.clone();
        updated.listen_address = Some("127.0.0.1:7443".into());
        save_hub_config(&hub_path, &updated).unwrap();
        assert_eq!(
            load_hub_config(&hub_path)
                .unwrap()
                .listen_address
                .as_deref(),
            Some("127.0.0.1:7443")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_and_trust_registry_round_trip_to_m6_bindings() {
        let root = test_root("registry");
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("hub.json");
        let registry_path = root.join("trust.json");
        let fingerprint = "ab".repeat(32);
        let registry = HubTrustRegistry::new(vec![HubTrustEntry {
            node_id: "node-existing-m6".into(),
            certificate_sha256: vec![fingerprint.clone()],
            guided_issued: false,
        }])
        .unwrap();
        save_trust_registry(&registry_path, &registry).unwrap();
        assert_eq!(load_trust_registry(&registry_path).unwrap(), registry);
        assert_eq!(
            registry
                .mtls_bindings()
                .unwrap()
                .get(&fingerprint)
                .map(String::as_str),
            Some("node-existing-m6")
        );
        let mut config = HubConfig::for_initialization().unwrap();
        config.listen_address = Some("127.0.0.1:7443".into());
        config.trust_registry = Some(registry_path);
        create_hub_config(&config_path, &config).unwrap();
        assert_eq!(load_hub_config(&config_path).unwrap(), config);
        let registry_path = config.trust_registry.as_ref().unwrap();
        fs::write(registry_path, b"{broken").unwrap();
        assert!(save_trust_registry(registry_path, &registry).is_err());
        assert_eq!(fs::read(registry_path).unwrap(), b"{broken");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unsupported_versions_values_unknown_fields_and_oversized_input() {
        let root = test_root("invalid");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("node.json");
        let mut node = NodeConfig::for_initialization().unwrap();
        node.schema_version = CONFIG_VERSION + 1;
        assert!(node.validate().is_err());
        node.schema_version = CONFIG_VERSION;
        node.hub_endpoint = Some("http://hub.invalid".into());
        assert!(node.validate().is_err());
        for endpoint in [
            "https://",
            "https:///path",
            "https://:7443",
            "https://user@hub:7443",
        ] {
            node.hub_endpoint = Some(endpoint.into());
            assert!(
                node.validate().is_err(),
                "accepted malformed endpoint {endpoint}"
            );
        }
        node.hub_endpoint = None;
        node.node_id = "../bad".into();
        assert!(node.validate().is_err());
        fs::write(&path, br#"{"schema_version":99}"#).unwrap();
        assert!(load_node_config(&path).is_err());
        fs::write(&path, vec![b' '; MAX_STATE_FILE_BYTES + 1]).unwrap();
        assert!(load_node_config(&path).unwrap_err().contains("256 KiB"));
        fs::write(
            &path,
            br#"{"schema_version":1,"node_id":"node-a","unexpected":true}"#,
        )
        .unwrap();
        assert!(load_node_config(&path).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn credential_references_store_paths_only_and_debug_redacts_them() {
        let root = test_root("credential");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("node.json");
        let mut config = NodeConfig::for_initialization().unwrap();
        config.node_private_key =
            Some(CredentialFileRef::new(root.join("node-private.pem")).unwrap());
        create_node_config(&path, &config).unwrap();
        let serialized = fs::read_to_string(&path).unwrap();
        assert!(serialized.contains("node-private.pem"));
        assert!(!serialized.contains("PRIVATE KEY"));
        let diagnostic = format!("{config:?}");
        assert!(diagnostic.contains("[redacted path]"));
        assert!(!diagnostic.contains("node-private.pem"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn platform_paths_use_explicit_overrides_and_user_locations() {
        let override_path = PathBuf::from("chosen/config.json");
        assert_eq!(
            config_path(Some(&override_path), "hub.json").unwrap(),
            Some(override_path.clone())
        );
        let home = Path::new("/home/analyst");
        assert_eq!(
            platform_config_dir_from("linux", Some(home.as_os_str()), None, None).unwrap(),
            Some(home.join(".config/traceweaver"))
        );
        assert_eq!(
            platform_config_dir_from(
                "linux",
                Some(home.as_os_str()),
                None,
                Some(std::ffi::OsStr::new("/custom/config"))
            )
            .unwrap(),
            Some(PathBuf::from("/custom/config/traceweaver"))
        );
        assert_eq!(
            platform_config_dir_from(
                "windows",
                None,
                Some(std::ffi::OsStr::new("C:/Users/a/AppData/Roaming")),
                None
            )
            .unwrap(),
            Some(PathBuf::from("C:/Users/a/AppData/Roaming/TraceWeaver"))
        );
        assert_eq!(
            platform_config_dir_from("macos", Some(home.as_os_str()), None, None).unwrap(),
            Some(home.join("Library/Application Support/TraceWeaver"))
        );
        assert!(platform_config_dir_from(
            "linux",
            Some(home.as_os_str()),
            None,
            Some(std::ffi::OsStr::new("relative"))
        )
        .is_err());

        let relative = std::ffi::OsStr::new("relative");
        assert!(platform_config_dir_from("linux", Some(relative), None, None).is_err());
        assert!(platform_config_dir_from("macos", Some(relative), None, None).is_err());
        assert!(platform_config_dir_from("windows", None, Some(relative), None).is_err());
        assert!(
            default_node_spool_directory_from("linux", Some(relative), None, None, None).is_err()
        );
        assert!(
            default_node_spool_directory_from("macos", Some(relative), None, None, None).is_err()
        );
        assert!(
            default_node_spool_directory_from("windows", None, Some(relative), None, None).is_err()
        );
        assert!(default_node_spool_directory_from(
            "windows",
            None,
            Some(std::ffi::OsStr::new("C:/Users/a/AppData/Roaming")),
            Some(relative),
            None
        )
        .is_err());
        assert_eq!(
            default_node_spool_directory_from(
                "windows",
                None,
                None,
                Some(std::ffi::OsStr::new("C:/Users/a/AppData/Local")),
                None
            )
            .unwrap(),
            Some(PathBuf::from("C:/Users/a/AppData/Local/TraceWeaver/spool"))
        );
    }

    #[test]
    fn accepts_manual_m6_node_ids_and_rejects_duplicate_registry_fingerprints() {
        let mut node = NodeConfig::for_initialization().unwrap();
        node.node_id = "node-existing-m6".into();
        node.hub_endpoint = Some("https://localhost:7443".into());
        node.hub_ca = Some(CredentialFileRef::new("hub-ca.pem").unwrap());
        node.node_certificate = Some(CredentialFileRef::new("node.pem").unwrap());
        node.node_private_key = Some(CredentialFileRef::new("node.key").unwrap());
        node.expected_server_name = Some("localhost".into());
        node.node_version = Some("0.1.0".into());
        node.platform = Some("linux".into());
        node.architecture = Some("x86_64".into());
        node.validate().unwrap();
        let duplicate = HubTrustRegistry {
            schema_version: CONFIG_VERSION,
            nodes: vec![
                HubTrustEntry {
                    node_id: "node-a".into(),
                    certificate_sha256: vec!["ab".repeat(32)],
                    guided_issued: false,
                },
                HubTrustEntry {
                    node_id: "node-b".into(),
                    certificate_sha256: vec!["ab".repeat(32)],
                    guided_issued: false,
                },
            ],
        };
        assert!(duplicate.validate().is_err());
        assert!(HubTrustRegistry::new(vec![HubTrustEntry {
            node_id: "node-a".into(),
            certificate_sha256: vec!["AB".repeat(32)],
            guided_issued: false,
        }])
        .is_err());
    }

    #[test]
    fn saves_require_existing_identity_and_symlinks_are_rejected() {
        let root = test_root("state-boundary");
        fs::create_dir_all(&root).unwrap();
        let missing_hub = root.join("missing-hub.json");
        assert!(save_hub_config(&missing_hub, &HubConfig::for_initialization().unwrap()).is_err());
        let missing_node = root.join("missing-node.json");
        assert!(
            save_node_config(&missing_node, &NodeConfig::for_initialization().unwrap()).is_err()
        );

        let actual = root.join("actual.json");
        create_node_config(&actual, &NodeConfig::for_initialization().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.join("linked.json");
            symlink(&actual, &link).unwrap();
            assert!(load_node_config(&link).is_err());
            assert!(save_node_config(&link, &load_node_config(&actual).unwrap()).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compare_and_save_refuses_to_overwrite_a_changed_node_config() {
        let root = test_root("node-compare-and-save");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("node.json");
        let original = NodeConfig::for_initialization().unwrap();
        create_node_config(&path, &original).unwrap();

        let mut concurrent = original.clone();
        concurrent.node_version = Some("concurrent-version".into());
        save_node_config(&path, &concurrent).unwrap();

        let mut stale_update = original.clone();
        stale_update.node_version = Some("stale-update".into());
        let error = save_node_config_if_unchanged(&path, &original, &stale_update).unwrap_err();
        assert!(error.contains("changed"));
        assert_eq!(load_node_config(&path).unwrap(), concurrent);

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[ignore]
    fn node_config_lock_child() {
        let Ok(path) = std::env::var("TRACEWEAVER_TEST_NODE_CONFIG_LOCK_PATH") else {
            return;
        };
        let ready = std::env::var("TRACEWEAVER_TEST_NODE_CONFIG_LOCK_READY").unwrap();
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(node_config_lock_path(Path::new(&path)).unwrap())
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        let error = std::io::Error::last_os_error().raw_os_error();
        assert!(error == Some(libc::EWOULDBLOCK) || error == Some(libc::EAGAIN));
        fs::write(ready, b"ready").unwrap();
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
    }

    #[cfg(unix)]
    #[test]
    fn node_config_lock_serializes_a_separate_process() {
        let root = test_root("node-config-process-lock");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("node.json");
        let ready = root.join("child-ready");
        let guard = acquire_node_config_write_lock(&path).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "identity_config::tests::node_config_lock_child",
            ])
            .env("TRACEWEAVER_TEST_NODE_CONFIG_LOCK_PATH", &path)
            .env("TRACEWEAVER_TEST_NODE_CONFIG_LOCK_READY", &ready)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !ready.is_file() && std::time::Instant::now() < ready_deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready.is_file(), "child reached the lock attempt");
        assert!(
            child.try_wait().unwrap().is_none(),
            "child blocked on the lock"
        );

        drop(guard);
        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= exit_deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("child did not acquire the released lock");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(status.success());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bounded_json_current_limit_edges() {
        const LIMIT: usize = 262_144;
        assert_eq!(MAX_STATE_FILE_BYTES, LIMIT);
        let mut samples = Vec::new();
        for (content_bytes, encoded_bytes, accepted) in [
            (262_141, 262_143, true),
            (262_142, 262_144, true),
            (262_143, 262_145, false),
        ] {
            let payload = "a".repeat(content_bytes);
            let oracle = serde_json::to_vec_pretty(&payload).unwrap();
            assert_eq!(oracle.len(), encoded_bytes);
            match bounded_json_with_limit(&payload, LIMIT) {
                Ok(bytes) => {
                    assert!(accepted, "above-limit input was accepted");
                    assert_eq!(bytes.len(), encoded_bytes);
                    assert!(
                        bytes.as_slice() == oracle.as_slice(),
                        "encoder bytes differ"
                    );
                    let decoded: String = serde_json::from_slice(&bytes).unwrap();
                    assert!(decoded == payload, "typed String round trip differs");
                }
                Err(error) => {
                    assert!(!accepted, "within-limit input was rejected");
                    assert_eq!(error, "serialized local state exceeds the 256 KiB limit");
                }
            }
            samples.push(serde_json::json!({
                "content_bytes": content_bytes, "encoded_bytes": encoded_bytes,
                "result": if accepted { "ok" } else {
                    "serialized local state exceeds the 256 KiB limit"
                },
            }));
        }
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "test": "identity_config::tests::bounded_json_current_limit_edges",
                "limit_bytes": LIMIT, "samples": samples,
            }))
            .unwrap()
        );
    }
}
