//! Supported command-line surface for the existing Node enrollment APIs.
//! This module adds no enrollment protocol or alternate trust model.

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::{Zeroize, Zeroizing};

const MAX_PATH_BYTES: usize = 4096;
const MAX_ARGUMENT_BYTES: usize = 4096;
const MAX_INVITATION_FILE_BYTES: usize = 96 * 1024;
const MAX_HUB_CA_PEM_BYTES: usize = 64 * 1024;
const INVITATION_FILE_VERSION: u32 = 1;
static INVITATION_TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationFileWire {
    schema_version: u32,
    invitation_id: String,
    code: String,
    bootstrap: tw_hub::enrollment_invitation::HubBootstrapView,
    hub_ca_pem: String,
}

impl Drop for InvitationFileWire {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct InvitationFileRef<'a> {
    schema_version: u32,
    invitation_id: &'a str,
    code: &'a str,
    bootstrap: &'a tw_hub::enrollment_invitation::HubBootstrapView,
    hub_ca_pem: &'a str,
}

/// Validate the HTTPS delivery endpoint before the caller creates an owner
/// invitation, so malformed overrides cannot consume a one-time code.
pub fn validate_enrollment_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty() || endpoint.len() > MAX_ARGUMENT_BYTES {
        return Err("invalid bounded enrollment endpoint".into());
    }
    let uri = tonic::transport::Endpoint::from_shared(endpoint.to_owned())
        .map_err(|_| "invalid enrollment endpoint")?
        .uri()
        .clone();
    if uri.scheme_str() != Some("https")
        || uri
            .authority()
            .is_none_or(|authority| authority.as_str().contains('@'))
        || uri.query().is_some()
    {
        return Err("enrollment endpoint must be a bounded HTTPS URL".into());
    }
    Ok(())
}

/// Check an output path before creating a one-use Hub invitation. The writer
/// repeats all checks after the owner RPC and uses an exclusive no-replace link.
pub fn validate_invitation_output_path(path: &Path) -> Result<(), String> {
    let parent = validate_private_parent(path)?;
    let _ = parent;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("invitation output already exists or cannot be inspected".into()),
    }
}

/// Persist the Hub's one-time invitation and immutable bootstrap pins in a
/// bounded owner-private file. The code is never returned by this function.
pub fn write_invitation_file(
    path: &Path,
    invitation: &tw_hub::enrollment_invitation::CreatedInvitation,
    hub_ca_pem: &[u8],
    endpoint_override: Option<&str>,
) -> Result<(), String> {
    validate_invitation_output_path(path)?;
    validate_invitation_file_parent(path)?;
    let mut bootstrap = invitation.bootstrap.clone();
    if let Some(endpoint) = endpoint_override {
        validate_enrollment_endpoint(endpoint)?;
        bootstrap.endpoint = endpoint.to_owned();
    }
    validate_ca_pem_pin(hub_ca_pem, &bootstrap.ca_certificate_sha256)?;
    let hub_ca_pem =
        std::str::from_utf8(hub_ca_pem).map_err(|_| "Hub CA PEM is not valid UTF-8")?;
    let record = InvitationFileRef {
        schema_version: INVITATION_FILE_VERSION,
        invitation_id: &invitation.invitation_id,
        code: invitation.code.as_str(),
        bootstrap: &bootstrap,
        hub_ca_pem,
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&record).map_err(|_| "cannot encode invitation file")?,
    );
    if bytes.is_empty() || bytes.len() > MAX_INVITATION_FILE_BYTES {
        return Err("invitation file exceeds its size limit".into());
    }
    write_private_file_new(path, &bytes)
}

/// Load the private invitation input, validating file identity and size before
/// allocation. The returned enrollment type redacts its secret from Debug.
pub fn read_node_invitation(
    path: &Path,
) -> Result<
    (
        tw_hub::enrollment_request::NodeEnrollmentInvitation,
        Vec<u8>,
    ),
    String,
> {
    let bytes = read_private_input(path, MAX_INVITATION_FILE_BYTES, "invitation input")?;
    let mut wire: InvitationFileWire =
        serde_json::from_slice(&bytes).map_err(|_| "invalid bounded invitation input")?;
    if wire.schema_version != INVITATION_FILE_VERSION
        || wire.invitation_id.is_empty()
        || wire.invitation_id.len() > 64
        || !valid_invitation_code(&wire.code)
    {
        return Err("invalid bounded invitation input".into());
    }
    let hub_ca_pem = wire.hub_ca_pem.as_bytes().to_vec();
    validate_ca_pem_pin(&hub_ca_pem, &wire.bootstrap.ca_certificate_sha256)?;
    let code = std::mem::take(&mut wire.code);
    let invitation = tw_hub::enrollment_request::NodeEnrollmentInvitation::new(
        wire.bootstrap.clone(),
        wire.invitation_id.clone(),
        code,
    )?;
    Ok((invitation, hub_ca_pem))
}

/// Validate the explicit owner-private enrollment transaction file; no XDG or
/// home-directory default is consulted.
pub fn node_enrollment_state_path(state_file: &Path) -> Result<PathBuf, String> {
    validate_private_state_file(state_file)?;
    Ok(state_file.to_path_buf())
}

/// Run a supported Node enrollment phase. Network is contacted only for
/// begin/fetch/ack after arguments, local state, and files have been bounded.
pub async fn node_enroll(args: Vec<String>) -> Result<(), String> {
    if args.is_empty()
        || args
            .first()
            .is_some_and(|arg| arg == "--help" || arg == "help")
    {
        print_node_enroll_help();
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--help") {
        print_node_enroll_help();
        return Ok(());
    }

    let mut iter = args.into_iter();
    let operation = iter.next().ok_or("node-enroll requires an operation")?;
    let rest = iter.collect::<Vec<_>>();
    let allowed = match operation.as_str() {
        "prepare" | "begin" => &["--state", "--invitation-file", "--alias"][..],
        "fetch" | "ack" => &["--state"][..],
        _ => return Err("node-enroll requires prepare, begin, fetch, or ack".into()),
    };
    let mut values = bounded_option_values(rest, allowed)?;
    let state_file = PathBuf::from(required_once(&mut values, "--state")?);
    let state_path = node_enrollment_state_path(&state_file)?;

    match operation.as_str() {
        "prepare" => {
            let invitation_file = PathBuf::from(required_once(&mut values, "--invitation-file")?);
            let alias = required_once(&mut values, "--alias")?;
            no_remaining(values)?;
            let (invitation, ca_pem) = read_node_invitation(&invitation_file)?;
            let request = tw_hub::enrollment_request::prepare_node_enrollment(
                &state_path,
                &invitation,
                &alias,
            )?;
            ensure_ca_sidecar(
                &state_path,
                &ca_pem,
                &invitation.bootstrap.ca_certificate_sha256,
            )?;
            let local_context =
                tw_hub::enrollment_request::node_enrollment_local_context(&state_path)?;
            println!(
                "Prepared Node enrollment request {} for Hub {} (invitation {})",
                request.request_id, request.hub_id, request.invitation_id
            );
            println!("Public-key SHA-256: {}", local_context.public_key_sha256);
            println!("No network request was sent; no owner approval was performed.");
        }
        "begin" => {
            let invitation_file = optional_once(&mut values, "--invitation-file")?;
            let alias = optional_once(&mut values, "--alias")?;
            no_remaining(values)?;
            let (invitation_file, alias) = match (invitation_file, alias) {
                (None, None) => {
                    let local_context =
                        tw_hub::enrollment_request::node_enrollment_local_context(&state_path)?;
                    if !local_context.pending_confirmed {
                        return Err(
                            "begin without an invitation file requires confirmed Pending state"
                                .into(),
                        );
                    }
                    println!(
                        "Enrollment request {} is already confirmed Pending; no new request was sent",
                        local_context.request_id
                    );
                    println!("Public-key SHA-256: {}", local_context.public_key_sha256);
                    return Ok(());
                }
                (Some(invitation_file), Some(alias)) => (invitation_file, alias),
                _ => return Err("begin requires --invitation-file and --alias together".into()),
            };
            let invitation_file = PathBuf::from(invitation_file);
            let (invitation, ca_pem) = read_node_invitation(&invitation_file)?;
            let local_context =
                tw_hub::enrollment_request::node_enrollment_local_context(&state_path)?;
            if local_context.bootstrap != invitation.bootstrap
                || local_context.invitation_id != invitation.invitation_id
                || local_context.requested_alias != alias
            {
                return Err(
                    "existing Node enrollment transaction conflicts with this invitation".into(),
                );
            }
            ensure_ca_sidecar(
                &state_path,
                &ca_pem,
                &invitation.bootstrap.ca_certificate_sha256,
            )?;
            if local_context.pending_confirmed {
                println!(
                    "Enrollment request {} is already confirmed Pending; no new request was sent",
                    local_context.request_id
                );
                println!("Public-key SHA-256: {}", local_context.public_key_sha256);
                return Ok(());
            }
            let request = tw_hub::enrollment_request::prepare_node_enrollment(
                &state_path,
                &invitation,
                &alias,
            )?;
            let receipt = tw_hub::enrollment_transport::submit_begin_enrollment(
                &invitation.bootstrap.endpoint,
                &invitation.bootstrap,
                &ca_pem,
                &request,
            )
            .await?;
            tw_hub::enrollment_request::confirm_pending_enrollment(&state_path, &receipt)?;
            println!(
                "Enrollment request {} is Pending and awaits explicit Hub owner approval",
                receipt.request_id
            );
            println!("Public-key SHA-256: {}", receipt.public_key_sha256);
            println!(
                "Approval deadline: {}",
                display_unix_time(receipt.approval_deadline_unix)
            );
        }
        "fetch" => {
            no_remaining(values)?;
            let context = tw_hub::enrollment_request::node_enrollment_local_context(&state_path)?;
            let ca_pem = read_ca_sidecar(&state_path, &context.bootstrap.ca_certificate_sha256)?;
            let installed = tw_hub::enrollment_transport::fetch_enrollment_result(
                &context.bootstrap.endpoint,
                &context.bootstrap,
                &ca_pem,
                &state_path,
            )
            .await?;
            println!(
                "Installed issued enrollment result for Node {} (certificate SHA-256 {})",
                installed.node_id, installed.certificate_sha256
            );
        }
        "ack" => {
            no_remaining(values)?;
            let context = tw_hub::enrollment_request::node_enrollment_local_context(&state_path)?;
            let ca_pem = read_ca_sidecar(&state_path, &context.bootstrap.ca_certificate_sha256)?;
            let installed = tw_hub::enrollment_transport::acknowledge_enrollment(
                &context.bootstrap.endpoint,
                &context.bootstrap,
                &ca_pem,
                &state_path,
            )
            .await?;
            println!(
                "Hub acknowledged Node {} enrollment request {} (certificate SHA-256 {})",
                installed.node_id, installed.request_id, installed.certificate_sha256
            );
        }
        _ => unreachable!("operation was checked above"),
    }
    Ok(())
}

/// Load the validated public CA PEM from explicit Hub configuration before
/// invitation creation, so a failed CA read does not consume an invitation.
pub fn hub_ca_pem_from_config(config_path: &Path) -> Result<Vec<u8>, String> {
    let config = tw_hub::managed_pki::inspect_hub_init(config_path)?
        .ok_or("managed Hub is not initialized")?;
    let ca_path = config
        .trusted_node_ca
        .as_ref()
        .ok_or("managed Hub has no configured Node CA")?
        .as_path();
    read_ca_pem(ca_path)
}

pub fn validate_ca_pem_pin(ca_pem: &[u8], expected_sha256: &str) -> Result<(), String> {
    if ca_pem.is_empty() || ca_pem.len() > MAX_HUB_CA_PEM_BYTES {
        return Err("Hub CA PEM is empty or exceeds its size limit".into());
    }
    let mut reader = BufReader::new(ca_pem);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Hub CA PEM is invalid")?;
    if certificates.len() != 1 || tw_core::sha256_hex(certificates[0].as_ref()) != expected_sha256 {
        return Err("Hub CA certificate does not match the invitation pin".into());
    }
    Ok(())
}

fn ca_sidecar_path(state_path: &Path) -> Result<PathBuf, String> {
    let file_name = state_path
        .file_name()
        .ok_or("Node enrollment state path has no file name")?;
    let sidecar_name = format!("{}.hub-ca.pem", file_name.to_string_lossy());
    Ok(state_path.with_file_name(sidecar_name))
}

fn ensure_ca_sidecar(
    state_path: &Path,
    ca_pem: &[u8],
    expected_sha256: &str,
) -> Result<(), String> {
    validate_ca_pem_pin(ca_pem, expected_sha256)?;
    let sidecar = ca_sidecar_path(state_path)?;
    match fs::symlink_metadata(&sidecar) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_file_new(&sidecar, ca_pem)
        }
        Ok(_) => {
            let stored = read_private_input(&sidecar, MAX_HUB_CA_PEM_BYTES, "Hub CA sidecar")?;
            if stored.as_slice() == ca_pem {
                Ok(())
            } else {
                Err("existing Hub CA sidecar conflicts with the Node enrollment state".into())
            }
        }
        Err(_) => Err("cannot inspect Hub CA sidecar".into()),
    }
}

fn read_ca_sidecar(state_path: &Path, expected_sha256: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let sidecar = ca_sidecar_path(state_path)?;
    let ca_pem = read_private_input(&sidecar, MAX_HUB_CA_PEM_BYTES, "Hub CA sidecar")?;
    validate_ca_pem_pin(&ca_pem, expected_sha256)?;
    Ok(ca_pem)
}

fn read_ca_pem(path: &Path) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_PATH_BYTES {
        return Err("invalid bounded Hub CA file path".into());
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| "cannot inspect Hub CA file")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_HUB_CA_PEM_BYTES as u64
    {
        return Err("Hub CA file must be a bounded regular file".into());
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "cannot open Hub CA file")?
    };
    #[cfg(not(unix))]
    let mut file = File::open(path).map_err(|_| "cannot open Hub CA file")?;
    let opened = file.metadata().map_err(|_| "cannot inspect Hub CA file")?;
    if !opened.is_file() || opened.len() != metadata.len() {
        return Err("Hub CA file changed while opening".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err("Hub CA file changed while opening".into());
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_HUB_CA_PEM_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read Hub CA file")?;
    let after = fs::symlink_metadata(path).map_err(|_| "cannot recheck Hub CA file")?;
    if bytes.is_empty()
        || bytes.len() > MAX_HUB_CA_PEM_BYTES
        || bytes.len() as u64 != metadata.len()
        || !after.is_file()
        || after.len() != metadata.len()
    {
        return Err("Hub CA file changed or exceeds its size limit".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if after.dev() != metadata.dev() || after.ino() != metadata.ino() {
            return Err("Hub CA file changed while reading".into());
        }
    }
    Ok(bytes)
}

fn read_private_input(
    path: &Path,
    maximum: usize,
    description: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let parent = validate_private_parent(path)?;
    let before = fs::symlink_metadata(path).map_err(|_| format!("cannot inspect {description}"))?;
    validate_private_file_metadata(&before, description)?;
    let mut file = open_read_nofollow(path, description)?;
    let opened = file
        .metadata()
        .map_err(|_| format!("cannot inspect {description}"))?;
    validate_private_file_metadata(&opened, description)?;
    if !same_file(&before, &opened) || opened.len() > maximum as u64 {
        return Err(format!("{description} changed or exceeds its size limit"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(opened.len() as usize));
    Read::by_ref(&mut file)
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("cannot read {description}"))?;
    let after = fs::symlink_metadata(path).map_err(|_| format!("cannot recheck {description}"))?;
    let opened_after = file
        .metadata()
        .map_err(|_| format!("cannot recheck {description}"))?;
    let parent_after = private_parent_metadata(path)?;
    if bytes.is_empty()
        || bytes.len() > maximum
        || bytes.len() as u64 != opened.len()
        || !same_file(&before, &after)
        || !same_file(&opened, &opened_after)
        || !same_directory(&parent, &DirectoryIdentity::from_metadata(&parent_after))
    {
        return Err(format!("{description} changed or exceeds its size limit"));
    }
    validate_private_file_metadata(&after, description)?;
    Ok(bytes)
}

fn open_read_nofollow(path: &Path, description: &str) -> Result<File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| format!("cannot open {description}"))
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|_| format!("cannot open {description}"))
    }
}

fn write_private_file_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_private_file_new_inner(path, bytes, || {})
}

fn write_private_file_new_inner<F>(path: &Path, bytes: &[u8], before_link: F) -> Result<(), String>
where
    F: FnOnce(),
{
    let parent = validate_private_parent(path)?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("invitation output already exists or cannot be inspected".into()),
    }
    let directory = path
        .parent()
        .ok_or("invitation output has no parent directory")?;
    let name = path
        .file_name()
        .ok_or("invitation output has no file name")?;
    let mut before_link = Some(before_link);
    for _ in 0..32 {
        let sequence = INVITATION_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = directory.join(format!(
            ".{}.{}.{}.tmp",
            name.to_string_lossy(),
            std::process::id(),
            sequence
        ));
        match open_private_new(&temporary) {
            Ok(mut file) => {
                let mut created_destination = None;
                let result = (|| {
                    file.write_all(bytes)
                        .map_err(|_| "cannot write invitation file")?;
                    file.sync_all()
                        .map_err(|_| "cannot persist invitation file")?;
                    let temp_metadata = file
                        .metadata()
                        .map_err(|_| "cannot inspect invitation file")?;
                    validate_private_file_metadata(&temp_metadata, "invitation output")?;
                    drop(file);
                    let parent_after = private_parent_metadata(path)?;
                    if !same_directory(&parent, &DirectoryIdentity::from_metadata(&parent_after)) {
                        return Err("invitation output directory changed".into());
                    }
                    if let Some(before_link) = before_link.take() {
                        before_link();
                    }
                    fs::hard_link(&temporary, path)
                        .map_err(|_| "cannot create invitation output without replacement")?;
                    let linked_metadata = fs::symlink_metadata(path)
                        .map_err(|_| "cannot inspect invitation output")?;
                    created_destination = Some(FileIdentity::from_metadata(&linked_metadata));
                    fs::remove_file(&temporary).map_err(|_| "cannot finalize invitation output")?;
                    let destination = fs::symlink_metadata(path)
                        .map_err(|_| "cannot inspect invitation output")?;
                    validate_private_file_metadata(&destination, "invitation output")?;
                    if !created_destination.is_some_and(|identity| identity.matches(&destination))
                        || destination.len() != bytes.len() as u64
                    {
                        return Err("invitation output is incomplete".into());
                    }
                    sync_directory(directory);
                    Ok(())
                })();
                if result.is_err() {
                    let _ = fs::remove_file(&temporary);
                    if let Some(identity) = created_destination {
                        if fs::symlink_metadata(path)
                            .is_ok_and(|metadata| identity.matches(&metadata))
                        {
                            let _ = fs::remove_file(path);
                        }
                    }
                }
                return result;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create private invitation output".into()),
        }
    }
    Err("cannot allocate a private invitation output".into())
}

fn validate_invitation_file_parent(path: &Path) -> Result<(), String> {
    let _ = validate_private_parent(path)?;
    Ok(())
}

fn validate_private_parent(path: &Path) -> Result<DirectoryIdentity, String> {
    validate_absolute_path(path, "private file path")?;
    let parent = path.parent().ok_or("private file path has no parent")?;
    let metadata = private_parent_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.permissions().mode() & 0o700 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("private file parent must be an owner-private directory".into());
        }
    }
    #[cfg(not(unix))]
    return Err("owner-private invitation files are unavailable on this platform".into());
    #[cfg(unix)]
    {
        let _ = parent;
        Ok(DirectoryIdentity::from_metadata(&metadata))
    }
}

fn private_parent_metadata(path: &Path) -> Result<fs::Metadata, String> {
    validate_absolute_path(path, "private file path")?;
    let parent = path.parent().ok_or("private file path has no parent")?;
    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => prefix.push(component.as_os_str()),
            Component::Normal(part) => {
                prefix.push(part);
                if prefix == parent {
                    break;
                }
                let metadata = fs::symlink_metadata(&prefix)
                    .map_err(|_| "cannot inspect private file path parent")?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(
                        "private file path parent contains a symlink or non-directory".into(),
                    );
                }
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("private file path contains an unsupported path component".into());
            }
        }
    }
    let metadata =
        fs::symlink_metadata(parent).map_err(|_| "cannot inspect private file parent")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("private file parent must be a real directory".into());
    }
    Ok(metadata)
}

fn validate_private_state_file(path: &Path) -> Result<(), String> {
    let _ = validate_private_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_file_metadata(&metadata, "Node enrollment state"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect Node enrollment state".into()),
    }
}

fn validate_absolute_path(path: &Path, description: &str) -> Result<(), String> {
    if path.as_os_str().is_empty()
        || path.as_os_str().len() > MAX_PATH_BYTES
        || !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(format!("invalid bounded {description}"));
    }
    Ok(())
}

fn validate_private_file_metadata(
    metadata: &fs::Metadata,
    description: &str,
) -> Result<(), String> {
    if !metadata.is_file() {
        return Err(format!("{description} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
        {
            return Err(format!(
                "{description} must be owner-private and unlinked elsewhere"
            ));
        }
    }
    #[cfg(not(unix))]
    return Err("owner-private invitation files are unavailable on this platform".into());
    Ok(())
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev() && left.ino() == right.ino() && left.nlink() == right.nlink()
    }
    #[cfg(not(unix))]
    {
        left.len() == right.len()
    }
}

#[derive(Clone, Copy)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

impl DirectoryIdentity {
    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

fn same_directory(left: &DirectoryIdentity, right: &DirectoryIdentity) -> bool {
    left.device == right.device && left.inode == right.inode
}

#[derive(Clone, Copy)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl FileIdentity {
    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    fn matches(self, metadata: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.device == metadata.dev() && self.inode == metadata.ino()
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            false
        }
    }
}

fn open_private_new(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().write(true).create_new(true).open(path)
    }
}

fn sync_directory(path: &Path) {
    if let Ok(directory) = File::open(path) {
        let _ = directory.sync_all();
    }
}

fn valid_invitation_code(code: &str) -> bool {
    if code.len() != 43
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(code) else {
        return false;
    };
    decoded.len() == 32 && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(decoded) == code
}

fn bounded_option_values(
    args: Vec<String>,
    allowed: &[&str],
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut values = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.into_iter();
    while let Some(flag) = iter.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err("unsupported node-enroll argument".into());
        }
        let value = iter
            .next()
            .ok_or("node-enroll option is missing its value")?;
        if value.is_empty() || value.len() > MAX_ARGUMENT_BYTES {
            return Err("node-enroll option is empty or exceeds its bound".into());
        }
        values.entry(flag).or_default().push(value);
    }
    Ok(values)
}

fn required_once(values: &mut BTreeMap<String, Vec<String>>, name: &str) -> Result<String, String> {
    match values.remove(name) {
        Some(mut entries) if entries.len() == 1 => Ok(entries.remove(0)),
        _ => Err("required node-enroll option must be supplied exactly once".into()),
    }
}

fn optional_once(
    values: &mut BTreeMap<String, Vec<String>>,
    name: &str,
) -> Result<Option<String>, String> {
    match values.remove(name) {
        None => Ok(None),
        Some(mut entries) if entries.len() == 1 => Ok(Some(entries.remove(0))),
        _ => Err("node-enroll option may be supplied only once".into()),
    }
}

fn no_remaining(values: BTreeMap<String, Vec<String>>) -> Result<(), String> {
    if values.is_empty() {
        Ok(())
    } else {
        Err("duplicate or unsupported node-enroll option".into())
    }
}

fn display_unix_time(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| format!("unix:{seconds}"))
}

pub fn print_node_enroll_help() {
    println!(
        "Usage:\n  tw-hub node-enroll prepare --state NODE_TRANSACTION_FILE --invitation-file PRIVATE_FILE --alias NODE_ALIAS\n  tw-hub node-enroll begin   --state NODE_TRANSACTION_FILE --invitation-file PRIVATE_FILE --alias NODE_ALIAS\n  tw-hub node-enroll fetch   --state NODE_TRANSACTION_FILE\n  tw-hub node-enroll ack     --state NODE_TRANSACTION_FILE\n\nCreate a private invitation bundle with `tw-hub hub-enroll create --config HUB_CONFIG --output FILE`.\nIt includes the public Hub CA and pinned bootstrap identity; the private invitation code is never printed.\nPrepare is offline. Begin sends over pinned HTTPS and prints the public-key SHA-256 for owner confirmation.\nApproval remains an explicit Hub owner action; this command never approves.\nAfter ack, run `tw-hub node-join-complete --state NODE_TRANSACTION_FILE --config NODE_CONFIG --hub-endpoint HTTPS_ENDPOINT`.\nState paths are explicit; no XDG config or state defaults are used by node-enroll."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn private_root() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tw-node-enrollment-cli-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    #[test]
    fn invitation_file_read_rejects_oversize_and_public_permissions() {
        let root = private_root();
        let path = root.join("invitation.json");
        fs::write(&path, vec![b'x'; MAX_INVITATION_FILE_BYTES + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(read_node_invitation(&path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_node_invitation(&path).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn node_state_file_is_explicit_private_and_not_xdg_derived() {
        let root = private_root();
        let state_dir = root.join("node-state");
        fs::create_dir(&state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let state_file = state_dir.join("transaction.json");
        assert_eq!(node_enrollment_state_path(&state_file).unwrap(), state_file);
        assert!(node_enrollment_state_path(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn late_invitation_output_collision_never_removes_foreign_destination() {
        let root = private_root();
        let path = root.join("invitation.json");
        let foreign_bytes = b"foreign file won the race";
        let error = write_private_file_new_inner(&path, b"our invitation", || {
            let mut file = open_private_new(&path).unwrap();
            file.write_all(foreign_bytes).unwrap();
        });
        assert!(error.is_err());
        assert_eq!(fs::read(&path).unwrap(), foreign_bytes);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enrollment_endpoint_requires_https_without_userinfo_or_query() {
        assert!(validate_enrollment_endpoint("https://hub.example:7444").is_ok());
        assert!(validate_enrollment_endpoint("http://hub.example:7444").is_err());
        assert!(validate_enrollment_endpoint("https://user@hub.example:7444").is_err());
        assert!(validate_enrollment_endpoint("https://hub.example:7444/?token=x").is_err());
    }

    #[tokio::test]
    async fn help_and_invalid_operations_are_local_and_bounded() {
        assert!(node_enroll(vec!["--help".into()]).await.is_ok());
        assert!(node_enroll(vec!["prepare".into(), "--help".into()])
            .await
            .is_ok());
        let error = node_enroll(vec!["unknown-operation".into()])
            .await
            .unwrap_err();
        assert_eq!(error, "node-enroll requires prepare, begin, fetch, or ack");
        let secret_like = "very-secret-looking-value";
        let error = node_enroll(vec![
            "prepare".into(),
            "--state".into(),
            "/tmp/state.json".into(),
            "--unsupported".into(),
            secret_like.into(),
        ])
        .await
        .unwrap_err();
        assert!(!error.contains(secret_like));
    }
}
