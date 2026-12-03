//! Finalization of a completed guided Node identity into the ordinary Node
//! configuration used by the existing mTLS registration and delivery paths.
//!
//! This module never allocates identity or issues a certificate. It projects
//! the exact protected, acknowledged result and keeps the private key in a
//! separate owner-private file. Managed paths intentionally fail closed off
//! Unix until equivalent native ACL validation is available.

use crate::enrollment_request::{self, CompletedNodeJoinMaterial};
use crate::identity_config::{self, CredentialFileRef, ManagedNodeMetadata, NodeConfig};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

const MAX_MANAGED_CREDENTIAL_BYTES: usize = 64 * 1024;
const MAX_IDENTITY_MATERIAL_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedNodeIdentity {
    pub node_id: String,
    pub metadata: ManagedNodeMetadata,
}

/// Create or validate the canonical ordinary Node configuration from a
/// locally acknowledged protected transaction. `normal_hub_endpoint` is
/// required explicitly and must not target the enrollment listener.
#[cfg(unix)]
pub fn complete_node_join(
    state_path: Option<&Path>,
    config_path: &Path,
    normal_hub_endpoint: &str,
) -> Result<NodeConfig, String> {
    validate_normal_endpoint(normal_hub_endpoint)?;
    match state_path {
        Some(path) => {
            let material = enrollment_request::completed_node_join_material(path)?;
            if same_listener(normal_hub_endpoint, &material.bootstrap.endpoint)? {
                return Err("normal Hub endpoint must be distinct from enrollment".into());
            }
            finalize_material(path, &material, config_path, normal_hub_endpoint)
        }
        None => {
            let config = identity_config::load_node_config(config_path)?;
            if config.hub_endpoint.as_deref() != Some(normal_hub_endpoint) {
                return Err(
                    "normal Hub endpoint conflicts with the canonical Node configuration".into(),
                );
            }
            validate_managed_node_config(&config)?;
            Ok(config)
        }
    }
}

#[cfg(not(unix))]
pub fn complete_node_join(
    _state_path: Option<&Path>,
    _config_path: &Path,
    _normal_hub_endpoint: &str,
) -> Result<NodeConfig, String> {
    Err("managed Node join finalization is unavailable on this platform".into())
}

#[cfg(unix)]
fn finalize_material(
    state_path: &Path,
    material: &CompletedNodeJoinMaterial,
    config_path: &Path,
    normal_hub_endpoint: &str,
) -> Result<NodeConfig, String> {
    validate_node_material(material)?;
    let key_pem = Zeroizing::new(pem::encode(&pem::Pem::new(
        "PRIVATE KEY",
        material.private_key_pkcs8_der.as_slice().to_vec(),
    )));
    let ca_pem = pem::encode(&pem::Pem::new(
        "CERTIFICATE",
        material.ca_certificate_der.clone(),
    ));
    let certificate_pem = pem::encode(&pem::Pem::new(
        "CERTIFICATE",
        material.node_certificate_der.clone(),
    ));
    if [key_pem.len(), ca_pem.len(), certificate_pem.len()]
        .into_iter()
        .any(|length| length > MAX_MANAGED_CREDENTIAL_BYTES)
    {
        return Err("managed Node credentials exceed their size limit".into());
    }
    let paths = managed_credential_paths(config_path)?;
    let node_id = material.node_id.clone();
    let platform = current_platform();
    let architecture = std::env::consts::ARCH.to_owned();
    let model = tw_core::NodeCapabilityModel {
        node_id: tw_core::NodeId(node_id.clone()),
        platform: platform.clone(),
        architecture: architecture.clone(),
        adapters: vec![tw_core::CaptureAdapterKind::Local],
        capture_capabilities: vec![tw_core::NodeCapability {
            name: "capture".into(),
            status: tw_core::CapabilityStatus::Unsupported,
            detail: Some("capture execution is not part of join validation".into()),
        }],
        environment_capabilities: Vec::new(),
    };
    let metadata = ManagedNodeMetadata {
        schema_version: 1,
        hub_id: material.bootstrap.hub_id.clone(),
        invitation_id: material.invitation_id.clone(),
        request_id: material.request_id.clone(),
        public_key_sha256: material.public_key_sha256.clone(),
        node_certificate_sha256: material.node_certificate_sha256.clone(),
        hub_ca_sha256: material.bootstrap.ca_certificate_sha256.clone(),
        hub_server_spki_sha256: material.bootstrap.server_spki_sha256.to_ascii_lowercase(),
    };
    let candidate = NodeConfig {
        schema_version: identity_config::CONFIG_VERSION,
        node_id,
        hub_endpoint: Some(normal_hub_endpoint.to_owned()),
        hub_ca: Some(CredentialFileRef::new(paths.ca.clone())?),
        node_certificate: Some(CredentialFileRef::new(paths.certificate.clone())?),
        node_private_key: Some(CredentialFileRef::new(paths.private_key.clone())?),
        expected_server_name: Some(material.bootstrap.expected_tls_server_name.clone()),
        node_version: Some(env!("CARGO_PKG_VERSION").into()),
        platform: Some(std::env::consts::OS.into()),
        architecture: Some(architecture),
        spool_directory: identity_config::default_node_spool_directory()?,
        capability_model: Some(model),
        managed_enrollment: Some(metadata),
    };
    candidate.validate()?;
    if let Some(existing) = read_existing_node_config(config_path)? {
        if !same_managed_identity(&existing, &candidate) {
            return Err("existing Node configuration conflicts with completed enrollment".into());
        }
        validate_managed_node_config(&existing)?;
    } else {
        write_managed_credentials(
            &paths,
            ca_pem.as_bytes(),
            certificate_pem.as_bytes(),
            key_pem.as_bytes(),
        )?;
        validate_managed_node_config(&candidate)?;
        identity_config::create_node_config(config_path, &candidate)?;
        let persisted = identity_config::load_node_config(config_path)?;
        if persisted != candidate {
            return Err("Node configuration changed during finalization".into());
        }
        validate_managed_node_config(&persisted)?;
    }
    // Removing the enrollment transaction is only a post-commit cleanup. If
    // interrupted, exact retry validates the committed config and then removes
    // this same protected file.
    let committed = identity_config::load_node_config(config_path)?;
    validate_managed_node_config(&committed)?;
    if !same_managed_identity(&committed, &candidate) {
        return Err("Node configuration changed during finalization".into());
    }
    enrollment_request::remove_completed_node_join_state(state_path, material)?;
    Ok(committed)
}

fn same_managed_identity(existing: &NodeConfig, expected: &NodeConfig) -> bool {
    existing.schema_version == expected.schema_version
        && existing.node_id == expected.node_id
        && existing.hub_endpoint == expected.hub_endpoint
        && existing.hub_ca == expected.hub_ca
        && existing.node_certificate == expected.node_certificate
        && existing.node_private_key == expected.node_private_key
        && existing.expected_server_name == expected.expected_server_name
        && existing.managed_enrollment == expected.managed_enrollment
}

#[cfg(unix)]
fn read_existing_node_config(path: &Path) -> Result<Option<NodeConfig>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => identity_config::load_node_config(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot inspect Node configuration".into()),
    }
}

#[cfg(unix)]
struct CredentialPaths {
    ca: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
}

#[cfg(unix)]
fn write_managed_credentials(
    paths: &CredentialPaths,
    ca: &[u8],
    certificate: &[u8],
    private_key: &[u8],
) -> Result<CredentialPaths, String> {
    let directory = paths
        .ca
        .parent()
        .ok_or("managed credential path has no parent")?;
    ensure_private_directory(directory)?;
    write_or_reuse_exact(&paths.ca, ca)?;
    write_or_reuse_exact(&paths.certificate, certificate)?;
    write_or_reuse_exact(&paths.private_key, private_key)?;
    Ok(CredentialPaths {
        ca: paths.ca.clone(),
        certificate: paths.certificate.clone(),
        private_key: paths.private_key.clone(),
    })
}

#[cfg(unix)]
fn managed_credential_paths(config_path: &Path) -> Result<CredentialPaths, String> {
    let config_parent = config_path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let canonical_parent = fs::canonicalize(config_parent)
        .map_err(|_| "cannot resolve Node configuration directory")?;
    validate_private_directory(&canonical_parent)?;
    let name = config_path
        .file_stem()
        .ok_or("Node configuration path has no file name")?
        .to_string_lossy();
    let directory = canonical_parent.join(format!("{name}.credentials"));
    Ok(CredentialPaths {
        ca: directory.join("hub-ca.pem"),
        certificate: directory.join("node-cert.pem"),
        private_key: directory.join("node-key.pem"),
    })
}

#[cfg(unix)]
fn ensure_private_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.permissions().mode() & 0o077 != 0
                || metadata.permissions().mode() & 0o700 != 0o700
                || metadata.uid() != unsafe { libc::geteuid() }
            {
                return Err("managed Node credential directory is not owner-private".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(false).mode(0o700);
            builder
                .create(path)
                .map_err(|_| "cannot create managed Node credential directory")?;
        }
        Err(_) => return Err("cannot inspect managed Node credential directory".into()),
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "cannot inspect managed Node credential directory")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.permissions().mode() & 0o700 != 0o700
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("managed Node credential directory is not owner-private".into());
    }
    Ok(())
}

#[cfg(unix)]
fn write_or_reuse_exact(path: &Path, expected: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let existing = read_managed_credential(path)?;
            if existing != expected {
                return Err("existing managed credential conflicts; refusing replacement".into());
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let serial = rand::random::<u64>();
            let temporary = path.with_extension(format!("{}.{}.tmp", std::process::id(), serial));
            let write_result = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&temporary)
                    .map_err(|_| "cannot create managed Node credential")?;
                file.write_all(expected)
                    .and_then(|_| file.sync_all())
                    .map_err(|_| "cannot persist managed Node credential")?;
                drop(file);
                match fs::hard_link(&temporary, path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if read_managed_credential(path)? == expected {
                            Ok(())
                        } else {
                            Err(
                                "existing managed credential conflicts; refusing replacement"
                                    .into(),
                            )
                        }
                    }
                    Err(_) => Err("cannot atomically install managed Node credential".into()),
                }
            })();
            let _ = fs::remove_file(&temporary);
            write_result
        }
        Err(_) => Err("cannot inspect managed Node credential".into()),
    }
}

#[cfg(unix)]
fn read_managed_credential(path: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let before =
        fs::symlink_metadata(path).map_err(|_| "cannot inspect managed Node credential")?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.permissions().mode() & 0o077 != 0
        || before.permissions().mode() & 0o400 == 0
        || before.uid() != unsafe { libc::geteuid() }
    {
        return Err("managed Node credential must be an owner-private regular file".into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot open managed Node credential")?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot inspect managed Node credential")?;
    if !opened.is_file()
        || opened.permissions().mode() & 0o077 != 0
        || opened.permissions().mode() & 0o400 == 0
        || opened.uid() != unsafe { libc::geteuid() }
    {
        return Err("managed Node credential must be an owner-private regular file".into());
    }
    let mut bytes = Vec::with_capacity(4096);
    Read::by_ref(&mut file)
        .take((MAX_MANAGED_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read managed Node credential")?;
    if bytes.is_empty() || bytes.len() > MAX_MANAGED_CREDENTIAL_BYTES {
        return Err("managed Node credential is empty or too large".into());
    }
    Ok(bytes)
}

/// Validate the persisted managed identity and its protected PEM references.
/// This is used on every normal startup as well as finalization; it is
/// intentionally independent of the enrollment transaction.
pub fn validate_managed_node_config(config: &NodeConfig) -> Result<(), String> {
    config.validate()?;
    validate_normal_endpoint(
        config
            .hub_endpoint
            .as_deref()
            .ok_or("managed Node configuration is missing its Hub endpoint")?,
    )?;
    let metadata = config
        .managed_enrollment
        .as_ref()
        .ok_or("Node configuration is not managed enrollment")?;
    metadata.validate()?;
    let (ca_ref, cert_ref, key_ref) = (
        config.hub_ca.as_ref().ok_or("missing managed Hub CA")?,
        config
            .node_certificate
            .as_ref()
            .ok_or("missing managed Node certificate")?,
        config
            .node_private_key
            .as_ref()
            .ok_or("missing managed Node private key")?,
    );
    let ca_path = ca_ref.as_path();
    let cert_path = cert_ref.as_path();
    let key_path = key_ref.as_path();
    if ca_path.parent() != cert_path.parent()
        || ca_path.parent() != key_path.parent()
        || ca_path.file_name().is_none_or(|name| name != "hub-ca.pem")
        || cert_path
            .file_name()
            .is_none_or(|name| name != "node-cert.pem")
        || key_path
            .file_name()
            .is_none_or(|name| name != "node-key.pem")
    {
        return Err("managed Node credentials must use the canonical sibling references".into());
    }
    #[cfg(unix)]
    {
        let credential_directory = ca_path
            .parent()
            .ok_or("managed credential path has no parent")?;
        validate_private_directory(credential_directory)?;
        if fs::canonicalize(credential_directory)
            .map_err(|_| "cannot resolve managed Node credential directory")?
            != credential_directory
            || !ca_path.is_absolute()
            || !cert_path.is_absolute()
            || !key_path.is_absolute()
        {
            return Err("managed Node credential paths must be canonical absolute paths".into());
        }
        let config_parent = config_parent_for_credentials(credential_directory)?;
        validate_private_directory(&config_parent)?;
        let ca = read_managed_credential(ca_path)?;
        let certificate = read_managed_credential(cert_path)?;
        let private_key = read_managed_credential(key_path)?;
        validate_managed_node_pem_material(
            &config.node_id,
            metadata,
            &ca,
            &certificate,
            &private_key,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (config, metadata, ca_path, cert_path, key_path);
        Err("managed Node credential validation is unavailable on this platform".into())
    }
}

#[cfg(unix)]
fn validate_private_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "cannot inspect managed Node credential directory")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.permissions().mode() & 0o700 != 0o700
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("managed Node credential directory is not owner-private".into());
    }
    Ok(())
}

#[cfg(unix)]
fn config_parent_for_credentials(credential_directory: &Path) -> Result<PathBuf, String> {
    let parent = credential_directory
        .parent()
        .ok_or("managed Node credential directory has no parent")?;
    Ok(parent.to_path_buf())
}

/// Validate the PEM material against the exact public commitments stored in
/// NodeConfig and enforce the constrained guided-issued client certificate.
pub fn validate_managed_node_pem_material(
    node_id: &str,
    metadata: &ManagedNodeMetadata,
    ca_pem: &[u8],
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<(), String> {
    metadata.validate()?;
    let ca_der = parse_one_pem(ca_pem, "CERTIFICATE")?;
    let certificate_der = parse_one_pem(certificate_pem, "CERTIFICATE")?;
    let private_key_der = parse_one_pem(private_key_pem, "PRIVATE KEY")?;
    validate_der_material(
        node_id,
        metadata,
        &ca_der,
        &certificate_der,
        &private_key_der,
    )
}

fn validate_node_material(material: &CompletedNodeJoinMaterial) -> Result<(), String> {
    if material.ca_certificate_der.len() > MAX_IDENTITY_MATERIAL_BYTES
        || material.node_certificate_der.len() > MAX_IDENTITY_MATERIAL_BYTES
        || material.private_key_pkcs8_der.len() > MAX_IDENTITY_MATERIAL_BYTES
    {
        return Err("completed Node identity material exceeds its size limit".into());
    }
    let metadata = ManagedNodeMetadata {
        schema_version: 1,
        hub_id: material.bootstrap.hub_id.clone(),
        invitation_id: material.invitation_id.clone(),
        request_id: material.request_id.clone(),
        public_key_sha256: material.public_key_sha256.clone(),
        node_certificate_sha256: material.node_certificate_sha256.clone(),
        hub_ca_sha256: material.bootstrap.ca_certificate_sha256.clone(),
        hub_server_spki_sha256: material.bootstrap.server_spki_sha256.to_ascii_lowercase(),
    };
    metadata.validate()?;
    validate_der_material(
        &material.node_id,
        &metadata,
        &material.ca_certificate_der,
        &material.node_certificate_der,
        material.private_key_pkcs8_der.as_slice(),
    )
}

fn parse_one_pem(bytes: &[u8], tag: &str) -> Result<Vec<u8>, String> {
    if bytes.is_empty() || bytes.len() > MAX_MANAGED_CREDENTIAL_BYTES {
        return Err("managed Node credential is empty or too large".into());
    }
    let parsed = pem::parse_many(bytes).map_err(|_| "invalid managed Node PEM credential")?;
    if parsed.len() != 1 || parsed[0].tag() != tag || parsed[0].contents().is_empty() {
        return Err("managed Node PEM credential has an invalid structure".into());
    }
    Ok(parsed[0].contents().to_vec())
}

fn validate_der_material(
    node_id: &str,
    metadata: &ManagedNodeMetadata,
    ca_der: &[u8],
    certificate_der: &[u8],
    private_key_der: &[u8],
) -> Result<(), String> {
    if ca_der.len() > MAX_IDENTITY_MATERIAL_BYTES
        || certificate_der.len() > MAX_IDENTITY_MATERIAL_BYTES
        || private_key_der.len() > MAX_IDENTITY_MATERIAL_BYTES
        || digest_hex(ca_der) != metadata.hub_ca_sha256
        || digest_hex(certificate_der) != metadata.node_certificate_sha256
    {
        return Err("managed Node certificate fingerprint mismatch".into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "local clock is invalid")?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "local clock is invalid")?;
    let (ca_remaining, ca) =
        parse_x509_certificate(ca_der).map_err(|_| "invalid managed Hub CA")?;
    let (certificate_remaining, certificate) =
        parse_x509_certificate(certificate_der).map_err(|_| "invalid managed Node certificate")?;
    let expected_ca_name = format!("TraceWeaver Hub CA {}", metadata.hub_id);
    let mut ca_common_names = ca.subject().iter_common_name();
    if !ca_remaining.is_empty()
        || ca_common_names.next().and_then(|value| value.as_str().ok())
            != Some(expected_ca_name.as_str())
        || ca_common_names.next().is_some()
        || ca.verify_signature(None).is_err()
        || ca.validity().not_before.timestamp() > now
        || ca.validity().not_after.timestamp() <= now
        || !ca
            .basic_constraints()
            .map_err(|_| "invalid managed Hub CA constraints")?
            .is_some_and(|extension| {
                extension.value.ca && extension.value.path_len_constraint == Some(0)
            })
        || !ca
            .key_usage()
            .map_err(|_| "invalid managed Hub CA key usage")?
            .is_some_and(|extension| extension.value.key_cert_sign())
    {
        return Err("managed Hub CA failed validation".into());
    }
    let key_pair = rcgen::KeyPair::try_from(private_key_der)
        .map_err(|_| "invalid managed Node private key")?;
    if key_pair.algorithm() != &rcgen::PKCS_ECDSA_P256_SHA256 {
        return Err("managed Node private key algorithm is unsupported".into());
    }
    let key_spki = key_pair.public_key_der();
    let leaf = &certificate.tbs_certificate;
    let san_valid = certificate
        .subject_alternative_name()
        .map_err(|_| "invalid managed Node URI SAN")?
        .is_some_and(|extension| {
            matches!(
                extension.value.general_names.as_slice(),
                [GeneralName::URI(uri)] if *uri == format!("urn:traceweaver:node:{node_id}")
            )
        });
    if !certificate_remaining.is_empty()
        || leaf.subject_pki.raw != key_spki.as_slice()
        || digest_hex(&key_spki) != metadata.public_key_sha256
        || certificate.issuer() != ca.subject()
        || certificate.verify_signature(Some(ca.public_key())).is_err()
        || certificate.validity().not_before.timestamp() > now
        || certificate.validity().not_after.timestamp() <= now
        || certificate.validity().not_before.timestamp() < ca.validity().not_before.timestamp()
        || certificate.validity().not_after.timestamp() > ca.validity().not_after.timestamp()
        || certificate
            .basic_constraints()
            .map_err(|_| "invalid managed Node certificate constraints")?
            .is_none_or(|extension| {
                extension.value.ca || extension.value.path_len_constraint.is_some()
            })
        || certificate
            .key_usage()
            .map_err(|_| "invalid managed Node certificate key usage")?
            .is_none_or(|extension| extension.value.flags != 1)
        || certificate
            .extended_key_usage()
            .map_err(|_| "invalid managed Node certificate extended key usage")?
            .is_none_or(|extension| {
                !extension.value.client_auth
                    || extension.value.any
                    || extension.value.server_auth
                    || extension.value.code_signing
                    || extension.value.email_protection
                    || extension.value.time_stamping
                    || extension.value.ocsp_signing
                    || !extension.value.other.is_empty()
            })
        || !san_valid
        || certificate.extensions_map().is_err()
        || certificate.extensions().iter().any(|extension| {
            extension.parsed_extension().error().is_some()
                || (extension.critical
                    && !matches!(
                        extension.parsed_extension(),
                        ParsedExtension::BasicConstraints(_) | ParsedExtension::KeyUsage(_)
                    ))
        })
    {
        return Err("managed Node certificate failed constrained validation".into());
    }
    Ok(())
}

fn digest_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn validate_normal_endpoint(endpoint: &str) -> Result<(), String> {
    let uri = endpoint
        .parse::<http::Uri>()
        .map_err(|_| "normal Hub endpoint must be a valid HTTPS URL")?;
    if endpoint.len() > 4096
        || uri.scheme_str() != Some("https")
        || uri
            .authority()
            .is_none_or(|authority| authority.as_str().contains('@'))
        || uri.query().is_some()
        || uri.path() != "/"
        || tonic::transport::Endpoint::from_shared(endpoint.to_owned()).is_err()
    {
        return Err("normal Hub endpoint must be a bounded explicit HTTPS URL".into());
    }
    Ok(())
}

fn same_listener(left: &str, right: &str) -> Result<bool, String> {
    let left = left
        .parse::<http::Uri>()
        .map_err(|_| "invalid normal Hub endpoint")?;
    let right = right
        .parse::<http::Uri>()
        .map_err(|_| "invalid enrollment endpoint")?;
    Ok(left.authority() == right.authority())
}

fn current_platform() -> tw_core::NodePlatform {
    match std::env::consts::OS {
        "windows" => tw_core::NodePlatform::Windows,
        "linux" => tw_core::NodePlatform::Linux,
        "macos" => tw_core::NodePlatform::Macos,
        "android" => tw_core::NodePlatform::Android,
        "ios" => tw_core::NodePlatform::Ios,
        _ => tw_core::NodePlatform::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    use time::{Duration, OffsetDateTime};

    #[test]
    fn managed_startup_rejects_untrusted_leaf_roles_dates_and_node_claims() {
        let now = OffsetDateTime::now_utc();
        let hub_id = format!("hub-{}", "a".repeat(32));
        let node_id = format!("node-{}", "b".repeat(32));
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.not_before = now - Duration::minutes(5);
        ca_params.not_after = now + Duration::days(3650);
        let mut ca_name = DistinguishedName::new();
        ca_name.push(DnType::CommonName, format!("TraceWeaver Hub CA {hub_id}"));
        ca_params.distinguished_name = ca_name;
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
        let node_key = KeyPair::generate().unwrap();
        let key_der = node_key.serialize_der();
        let ca_der = ca_certificate.der().as_ref().to_vec();

        let make_leaf = |is_ca: IsCa,
                         key_usages: Vec<KeyUsagePurpose>,
                         extended_key_usages: Vec<ExtendedKeyUsagePurpose>,
                         not_before: OffsetDateTime,
                         not_after: OffsetDateTime,
                         claimed_node_id: &str| {
            let mut params = CertificateParams::default();
            params.is_ca = is_ca;
            params.key_usages = key_usages;
            params.extended_key_usages = extended_key_usages;
            params.subject_alt_names = vec![SanType::URI(
                format!("urn:traceweaver:node:{claimed_node_id}")
                    .try_into()
                    .unwrap(),
            )];
            params.not_before = not_before;
            params.not_after = not_after;
            params.use_authority_key_identifier_extension = true;
            params
                .signed_by(&node_key, &ca_certificate, &ca_key)
                .unwrap()
                .der()
                .as_ref()
                .to_vec()
        };
        let validate_leaf = |claimed_node_id: &str, certificate_der: &[u8]| {
            let metadata = ManagedNodeMetadata {
                schema_version: 1,
                hub_id: hub_id.clone(),
                invitation_id: format!("inv-{}", "c".repeat(32)),
                request_id: format!("req-{}", "d".repeat(32)),
                public_key_sha256: digest_hex(&node_key.public_key_der()),
                node_certificate_sha256: digest_hex(certificate_der),
                hub_ca_sha256: digest_hex(&ca_der),
                hub_server_spki_sha256: "e".repeat(64),
            };
            validate_der_material(
                claimed_node_id,
                &metadata,
                &ca_der,
                certificate_der,
                &key_der,
            )
        };
        let valid_leaf = make_leaf(
            IsCa::ExplicitNoCa,
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            now - Duration::minutes(1),
            now + Duration::days(30),
            &node_id,
        );
        validate_leaf(&node_id, &valid_leaf).unwrap();

        let server_only = make_leaf(
            IsCa::ExplicitNoCa,
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            now - Duration::minutes(1),
            now + Duration::days(30),
            &node_id,
        );
        assert!(validate_leaf(&node_id, &server_only).is_err());

        let ca_capable = make_leaf(
            IsCa::Ca(BasicConstraints::Unconstrained),
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
            ],
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            now - Duration::minutes(1),
            now + Duration::days(30),
            &node_id,
        );
        assert!(validate_leaf(&node_id, &ca_capable).is_err());

        let expired = make_leaf(
            IsCa::ExplicitNoCa,
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            now - Duration::days(3),
            now - Duration::days(1),
            &node_id,
        );
        assert!(validate_leaf(&node_id, &expired).is_err());

        let not_yet_valid = make_leaf(
            IsCa::ExplicitNoCa,
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            now + Duration::days(1),
            now + Duration::days(30),
            &node_id,
        );
        assert!(validate_leaf(&node_id, &not_yet_valid).is_err());

        let unbound_claim = make_leaf(
            IsCa::ExplicitNoCa,
            vec![KeyUsagePurpose::DigitalSignature],
            vec![ExtendedKeyUsagePurpose::ClientAuth],
            now - Duration::minutes(1),
            now + Duration::days(30),
            &format!("node-{}", "f".repeat(32)),
        );
        assert!(validate_leaf(&node_id, &unbound_claim).is_err());
    }
}
