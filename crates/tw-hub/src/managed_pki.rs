//! Managed Hub certificate authority and server identity initialization.
use crate::identity_config::{
    self, CredentialFileRef, HubConfig, HubTrustRegistry, CONFIG_VERSION,
};
use ::time::{Duration, OffsetDateTime};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pkcs8::der::Decode;
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

const DEFAULT_LISTEN: &str = "127.0.0.1:7443";
const MAX_SAN_COUNT: usize = 32;
const MAX_CERT_FILE_BYTES: usize = 64 * 1024;
const MAX_CA_PASSPHRASE_BYTES: usize = 1024;
const MIN_CA_PASSPHRASE_BYTES: usize = 12;
const CA_CERT_FILE: &str = "ca.pem";
const CA_KEY_FILE: &str = "ca-key.encrypted.pem";
const SERVER_CERT_FILE: &str = "hub-server.pem";
const SERVER_KEY_FILE: &str = "hub-server-key.pem";
const TRUST_FILE: &str = "trust-registry.json";
type ValidatedSans = (Vec<String>, Vec<IpAddr>, Vec<SanType>);
const INVITATION_STATE_SUFFIX: &str = ".enrollment-v1.json";
const INVITATION_LOCK_SUFFIX: &str = ".enrollment.lock";

/// Validated paths and public pins for the pre-issuance invitation CLI.
pub struct EnrollmentBootstrapInfo {
    pub view: crate::enrollment_invitation::HubBootstrapView,
    pub paths: crate::enrollment_invitation::InvitationStorePaths,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubInitOptions {
    pub config_path: PathBuf,
    pub listen_address: SocketAddr,
    pub enrollment_listen_address: Option<SocketAddr>,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
}

impl HubInitOptions {
    pub fn loopback(config_path: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            listen_address: DEFAULT_LISTEN.parse().expect("static socket address"),
            enrollment_listen_address: None,
            dns_sans: Vec::new(),
            ip_sans: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubInitOutcome {
    Created {
        hub_id: String,
        config_path: PathBuf,
    },
    AlreadyInitialized {
        hub_id: String,
        config_path: PathBuf,
    },
}

struct Layout {
    config: PathBuf,
    state_dir: PathBuf,
    ca_cert: PathBuf,
    ca_key: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    trust: PathBuf,
}

struct StagingDirectory(PathBuf);

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn inspect_hub_init(config_path: &Path) -> Result<Option<HubConfig>, String> {
    let layout = layout(config_path)?;
    match fs::symlink_metadata(&layout.config) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(&layout.state_dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Ok(_) => Err("partial Hub PKI state exists without Hub configuration".into()),
                Err(_) => Err("cannot inspect Hub PKI state".into()),
            }
        }
        Err(_) => Err("cannot inspect Hub configuration".into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err("Hub configuration must be a regular file, not a symlink".into())
        }
        Ok(_) => {
            let config = identity_config::load_hub_config(&layout.config)?;
            validate_managed_config(&layout, &config)?;
            validate_state(&layout, &config)?;
            let provisioning: serde_json::Value =
                identity_config::read_bounded_json(&layout.trust, "Hub provisioning state")?;
            if provisioning.get("hub_id").is_none() {
                crate::enrollment_invitation::validate_optional_store(
                    &invitation_state_path(&layout),
                    &config.hub_id,
                    config
                        .trust_registry
                        .as_deref()
                        .ok_or("Hub trust registry path missing")?,
                )?;
            }
            Ok(Some(config))
        }
    }
}

pub fn initialize_hub(
    options: &HubInitOptions,
    ca_passphrase: &str,
) -> Result<HubInitOutcome, String> {
    let layout = layout(&options.config_path)?;
    if let Some(config) = inspect_hub_init(&layout.config)? {
        return Ok(HubInitOutcome::AlreadyInitialized {
            hub_id: config.hub_id,
            config_path: layout.config,
        });
    }
    let (_, _, rcgen_sans) = validate_options(options)?;
    validate_passphrase(ca_passphrase)?;
    ensure_private_directories(
        layout
            .config
            .parent()
            .ok_or("Hub configuration path has no parent")?,
    )?;
    ensure_private_directories(
        layout
            .state_dir
            .parent()
            .ok_or("Hub PKI path has no parent")?,
    )?;

    match fs::symlink_metadata(&layout.state_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("Hub PKI state already exists or cannot be inspected".into()),
    }

    let stage_path = create_staging_directory(&layout)?;
    let stage = StagingDirectory(stage_path.clone());
    let mut config = HubConfig::for_initialization()?;
    let hub_id = config.hub_id.clone();
    let (ca_certificate, encrypted_ca_key) =
        create_ca(&hub_id, ca_passphrase).map_err(|_| "cannot create managed Hub CA")?;
    let ca_pem = ca_certificate.pem();
    let (server_pem, server_key_pem) = create_server_identity(
        &ca_certificate,
        &encrypted_ca_key,
        ca_passphrase,
        &rcgen_sans,
    )
    .map_err(|_| "cannot create Hub TLS identity")?;
    let ca_key_sha256 = tw_core::sha256_hex(encrypted_ca_key.as_bytes());

    write_private_file(&stage_path.join(CA_CERT_FILE), ca_pem.as_bytes())?;
    write_private_file(&stage_path.join(CA_KEY_FILE), encrypted_ca_key.as_bytes())?;
    write_private_file(&stage_path.join(SERVER_CERT_FILE), server_pem.as_bytes())?;
    write_private_file(&stage_path.join(SERVER_KEY_FILE), server_key_pem.as_bytes())?;
    let trust_bytes = crate::enrollment_invitation::initial_provisioning_state_bytes(
        &hub_id,
        &layout.trust,
        OffsetDateTime::now_utc().unix_timestamp(),
    )?;
    write_private_file(&stage_path.join(TRUST_FILE), &trust_bytes)?;
    let initial_state: crate::enrollment_invitation::InvitationStore =
        serde_json::from_slice(&trust_bytes)
            .map_err(|_| "invalid initial Hub provisioning state")?;
    initial_state.validate()?;
    let managed_server_spki_sha256 = validate_material_files(
        &stage_path.join(CA_CERT_FILE),
        &stage_path.join(CA_KEY_FILE),
        &stage_path.join(SERVER_CERT_FILE),
        &stage_path.join(SERVER_KEY_FILE),
        &hub_id,
        &ca_key_sha256,
        None,
    )?;
    let staged_registry: HubTrustRegistry =
        identity_config::load_trust_registry(&stage_path.join(TRUST_FILE)).or_else(|_| {
            Ok::<_, String>(
                initial_state
                    .trust_registry
                    .clone()
                    .ok_or("initial trust registry missing")?,
            )
        })?;
    staged_registry.validate()?;

    create_private_directory_new(&layout.state_dir)?;
    for name in [
        CA_CERT_FILE,
        CA_KEY_FILE,
        SERVER_CERT_FILE,
        SERVER_KEY_FILE,
        TRUST_FILE,
    ] {
        fs::hard_link(stage_path.join(name), layout.state_dir.join(name))
            .map_err(|_| "cannot commit managed Hub PKI state without replacement")?;
    }
    validate_material_files(
        &layout.ca_cert,
        &layout.ca_key,
        &layout.server_cert,
        &layout.server_key,
        &config.hub_id,
        &ca_key_sha256,
        Some(&managed_server_spki_sha256),
    )?;
    let committed_registry = identity_config::load_trust_registry(&layout.trust)?;
    if !committed_registry.nodes.is_empty() {
        return Err("initial Hub trust registry is not empty".into());
    }

    config.listen_address = Some(options.listen_address.to_string());
    config.enrollment_listen_address = options
        .enrollment_listen_address
        .map(|address| address.to_string());
    config.server_certificate = Some(CredentialFileRef::new(layout.server_cert.clone())?);
    config.server_private_key = Some(CredentialFileRef::new(layout.server_key.clone())?);
    config.trusted_node_ca = Some(CredentialFileRef::new(layout.ca_cert.clone())?);
    config.managed_ca_private_key = Some(CredentialFileRef::new(layout.ca_key.clone())?);
    config.managed_ca_private_key_sha256 = Some(ca_key_sha256);
    config.managed_server_spki_sha256 = Some(managed_server_spki_sha256);
    config.trust_registry = Some(layout.trust.clone());
    config.validate()?;
    identity_config::create_hub_config(&layout.config, &config)?;
    drop(stage);
    Ok(HubInitOutcome::Created {
        hub_id: config.hub_id,
        config_path: layout.config,
    })
}

pub fn validate_options(options: &HubInitOptions) -> Result<ValidatedSans, String> {
    if options.listen_address.port() == 0 || options.listen_address.ip().is_unspecified() {
        return Err("Hub bind address must use a nonzero port and a specific IP address".into());
    }
    if options
        .enrollment_listen_address
        .is_some_and(|address| address.port() == 0 || address.ip().is_unspecified())
    {
        return Err(
            "Hub enrollment bind address must use a nonzero port and a specific IP address".into(),
        );
    }
    if options
        .enrollment_listen_address
        .is_some_and(|address| address.port() == options.listen_address.port())
    {
        return Err(
            "Hub enrollment listener must use a different port from the Node listener".into(),
        );
    }
    if options.dns_sans.len() + options.ip_sans.len() > MAX_SAN_COUNT {
        return Err("Hub server SAN list exceeds the 32-name limit".into());
    }
    let explicit_sans = !options.dns_sans.is_empty() || !options.ip_sans.is_empty();
    if !options.listen_address.ip().is_loopback() && !explicit_sans {
        return Err(
            "a non-loopback Hub listener requires explicit advertised DNS or IP SANs".into(),
        );
    }

    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    if !explicit_sans {
        dns_sans.push("localhost".to_owned());
        ip_sans.push(options.listen_address.ip());
    } else {
        for name in &options.dns_sans {
            let canonical = name.to_ascii_lowercase();
            if !valid_dns_name(&canonical) || name.parse::<IpAddr>().is_ok() {
                return Err("invalid Hub DNS SAN".into());
            }
            dns_sans.push(canonical);
        }
        for address in &options.ip_sans {
            if address.is_unspecified() {
                return Err("wildcard Hub IP SANs are not allowed".into());
            }
            ip_sans.push(*address);
        }
    }
    let mut unique = BTreeSet::new();
    for name in &dns_sans {
        if !unique.insert(format!("dns:{name}")) {
            return Err("duplicate Hub SAN".into());
        }
    }
    for address in &ip_sans {
        if !unique.insert(format!("ip:{address}")) {
            return Err("duplicate Hub SAN".into());
        }
    }
    let mut rcgen_sans = dns_sans
        .iter()
        .map(|name| {
            let ia5 = name
                .as_str()
                .try_into()
                .map_err(|_| "invalid Hub DNS SAN")?;
            Ok(SanType::DnsName(ia5))
        })
        .collect::<Result<Vec<_>, String>>()?;
    rcgen_sans.extend(ip_sans.iter().copied().map(SanType::IpAddress));
    Ok((dns_sans, ip_sans, rcgen_sans))
}

fn valid_dns_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.is_ascii()
        && !value.contains('*')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.len() < MIN_CA_PASSPHRASE_BYTES
        || passphrase.len() > MAX_CA_PASSPHRASE_BYTES
        || passphrase.contains('\0')
        || passphrase.trim() != passphrase
    {
        return Err("CA passphrase must be 12 to 1024 bytes without surrounding whitespace".into());
    }
    Ok(())
}

fn create_ca(hub_id: &str, passphrase: &str) -> Result<(Certificate, String), String> {
    let ca_key = KeyPair::generate().map_err(|_| "key generation failed")?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
    params.use_authority_key_identifier_extension = true;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, format!("TraceWeaver Hub CA {hub_id}"));
    params.distinguished_name = name;
    let certificate = params
        .self_signed(&ca_key)
        .map_err(|_| "CA certificate generation failed")?;

    let key_der = Zeroizing::new(ca_key.serialize_der());
    let key_info = pkcs8::PrivateKeyInfo::from_der(key_der.as_slice())
        .map_err(|_| "CA private-key encoding failed")?;
    let encrypted = key_info
        .encrypt(rand::rngs::OsRng, passphrase.as_bytes())
        .map_err(|_| "CA private-key encryption failed")?;
    let encrypted_pem = encrypted
        .to_pem("ENCRYPTED PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
        .map_err(|_| "CA private-key PEM encoding failed")?;
    Ok((certificate, encrypted_pem.to_string()))
}

fn create_server_identity(
    ca_certificate: &Certificate,
    encrypted_ca_key_pem: &str,
    passphrase: &str,
    san_types: &[SanType],
) -> Result<(String, String), String> {
    let parsed = ::pem::parse(encrypted_ca_key_pem).map_err(|_| "encrypted CA key is invalid")?;
    let encrypted = pkcs8::EncryptedPrivateKeyInfo::from_der(parsed.contents())
        .map_err(|_| "encrypted CA key is invalid")?;
    let decrypted = encrypted
        .decrypt(passphrase.as_bytes())
        .map_err(|_| "cannot unlock managed CA")?;
    let ca_key_pem = Zeroizing::new(
        decrypted
            .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
            .map_err(|_| "cannot encode temporary CA key")?,
    );
    let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(|_| "cannot load managed CA key")?;
    let (_, parsed_ca) = parse_x509_certificate(ca_certificate.der().as_ref())
        .map_err(|_| "generated Hub CA certificate is invalid")?;
    if parsed_ca.public_key().raw != ca_key.public_key_der().as_slice() {
        return Err("generated Hub CA and encrypted signing key do not match".into());
    }

    let server_key = KeyPair::generate().map_err(|_| "key generation failed")?;
    let mut params = CertificateParams::default();
    params.subject_alt_names = san_types.to_vec();
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(90);
    params.use_authority_key_identifier_extension = true;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "TraceWeaver Hub");
    params.distinguished_name = name;
    let certificate = params
        .signed_by(&server_key, ca_certificate, &ca_key)
        .map_err(|_| "Hub server certificate signing failed")?;
    Ok((certificate.pem(), server_key.serialize_pem()))
}

pub(crate) struct SignedNodeCertificate {
    pub(crate) der: Vec<u8>,
    pub(crate) certificate_sha256: String,
    pub(crate) serial_hex: String,
    pub(crate) not_before_unix: i64,
    pub(crate) not_after_unix: i64,
}

/// Revalidate the exact approved CSR and sign a constrained, client-only leaf.
/// The CA key is decrypted only in this call and is never returned or stored.
pub(crate) fn sign_enrollment_certificate(
    config_path: &Path,
    csr_der: &[u8],
    expected_public_key_sha256: &str,
    node_id: &str,
    now_unix: i64,
    passphrase: &str,
) -> Result<SignedNodeCertificate, String> {
    validate_passphrase(passphrase)?;
    if csr_der.is_empty()
        || csr_der.len() > crate::enrollment_request::MAX_CSR_BYTES
        || !identity_config::valid_generated_node_id(node_id)
    {
        return Err("invalid bounded approved enrollment material".into());
    }
    let spki = crate::enrollment_request::csr_subject_public_key_info(csr_der)?;
    if tw_core::sha256_hex(&spki) != expected_public_key_sha256 {
        return Err("approved CSR public key does not match the approved digest".into());
    }
    let csr = CertificateSigningRequestParams::from_der(&csr_der.into())
        .map_err(|_| "approved CSR is invalid")?;
    if csr.public_key.algorithm() != &PKCS_ECDSA_P256_SHA256
        || csr.params.distinguished_name.iter().next().is_some()
        || !csr.params.subject_alt_names.is_empty()
        || !csr.params.key_usages.is_empty()
        || !csr.params.extended_key_usages.is_empty()
        || csr.params.is_ca != IsCa::NoCa
    {
        return Err("approved CSR contains unsupported identity or extensions".into());
    }
    let issued_at =
        OffsetDateTime::from_unix_timestamp(now_unix).map_err(|_| "invalid current Hub time")?;

    let config = inspect_hub_init(config_path)?.ok_or("managed Hub is not initialized")?;
    let layout = layout(config_path)?;
    validate_managed_config(&layout, &config)?;
    validate_state(&layout, &config)?;
    let ca_pem = read_regular_bounded(
        &layout.ca_cert,
        MAX_CERT_FILE_BYTES,
        "Hub CA certificate",
        false,
    )?;
    let ca_der = first_certificate(&ca_pem)?;
    let (_, parsed_ca) =
        parse_x509_certificate(&ca_der).map_err(|_| "invalid managed Hub CA certificate")?;
    if issued_at < parsed_ca.validity().not_before.to_datetime()
        || issued_at >= parsed_ca.validity().not_after.to_datetime()
    {
        return Err("managed Hub CA is not currently valid".into());
    }
    let requested_not_after = issued_at
        .checked_add(Duration::days(90))
        .ok_or("Node certificate validity is out of range")?;
    let ca_not_after = parsed_ca.validity().not_after.to_datetime();
    let not_after = requested_not_after.min(ca_not_after);
    if not_after <= issued_at {
        return Err("managed Hub CA cannot cover a Node certificate validity period".into());
    }
    let ca_key_pem = read_regular_bounded(
        &layout.ca_key,
        MAX_CERT_FILE_BYTES,
        "encrypted Hub CA key",
        true,
    )?;
    let encrypted_pem = ::pem::parse(&ca_key_pem).map_err(|_| "invalid encrypted Hub CA key")?;
    let encrypted = pkcs8::EncryptedPrivateKeyInfo::from_der(encrypted_pem.contents())
        .map_err(|_| "invalid encrypted Hub CA key")?;
    let decrypted = encrypted
        .decrypt(passphrase.as_bytes())
        .map_err(|_| "cannot unlock managed Hub CA")?;
    let private_key_pem = Zeroizing::new(
        decrypted
            .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
            .map_err(|_| "cannot decode managed Hub CA key")?,
    );
    let ca_key =
        KeyPair::from_pem(&private_key_pem).map_err(|_| "cannot decode managed Hub CA key")?;
    if parsed_ca.public_key().raw != ca_key.public_key_der().as_slice() {
        return Err("managed Hub CA certificate and signing key do not match".into());
    }

    let ca_params = CertificateParams::from_ca_cert_der(&ca_der.as_slice().into())
        .map_err(|_| "cannot load managed Hub CA issuer metadata")?;
    let issuer = ca_params
        .self_signed(&ca_key)
        .map_err(|_| "cannot prepare managed Hub CA issuer")?;
    let mut serial = [0u8; 20];
    rand::rngs::OsRng
        .try_fill_bytes(&mut serial)
        .map_err(|_| "cannot generate Node certificate serial")?;
    serial[0] &= 0x7f;
    if serial[0] & 0x70 == 0 {
        serial[0] |= 0x10;
    }

    let uri = crate::enrollment_invitation::node_uri_san(node_id);
    let uri_san = uri
        .as_str()
        .try_into()
        .map_err(|_| "invalid assigned Node URI")?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names = vec![SanType::URI(uri_san)];
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, "TraceWeaver Node");
    params.distinguished_name = subject;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = issued_at;
    params.not_after = not_after;
    params.use_authority_key_identifier_extension = true;
    let certificate = params
        .signed_by(&csr.public_key, &issuer, &ca_key)
        .map_err(|_| "managed Hub CA could not sign the approved CSR")?;
    let der = certificate.der().as_ref().to_vec();
    if der.is_empty() || der.len() > 4 * 1024 {
        return Err("issued Node certificate exceeds its 4 KiB limit".into());
    }
    let (_, leaf) =
        parse_x509_certificate(&der).map_err(|_| "issued Node certificate is malformed")?;
    let serial_hex = hex_lower(leaf.raw_serial());
    if leaf.issuer() != parsed_ca.subject()
        || leaf.verify_signature(Some(parsed_ca.public_key())).is_err()
        || leaf.tbs_certificate.subject_pki.raw != spki
        || leaf.validity().not_before.timestamp() != now_unix
        || leaf.validity().not_after.timestamp() != not_after.unix_timestamp()
        || !leaf
            .subject_alternative_name()
            .map_err(|_| "invalid issued Node URI SAN")?
            .is_some_and(|extension| {
                matches!(
                    extension.value.general_names.as_slice(),
                    [GeneralName::URI(value)] if *value == uri
                )
            })
        || leaf
            .basic_constraints()
            .map_err(|_| "invalid issued Node CA constraints")?
            .is_none_or(|extension| extension.value.ca)
        || !leaf
            .key_usage()
            .map_err(|_| "invalid issued Node key usage")?
            .is_some_and(|extension| extension.value.digital_signature())
        || !leaf
            .extended_key_usage()
            .map_err(|_| "invalid issued Node extended key usage")?
            .is_some_and(|extension| extension.value.client_auth && !extension.value.server_auth)
        || serial_hex.starts_with('0')
    {
        return Err("issued Node certificate failed constrained validation".into());
    }
    Ok(SignedNodeCertificate {
        certificate_sha256: tw_core::sha256_hex(&der),
        serial_hex,
        not_before_unix: leaf.validity().not_before.timestamp(),
        not_after_unix: leaf.validity().not_after.timestamp(),
        der,
    })
}

fn validate_managed_config(layout: &Layout, config: &HubConfig) -> Result<(), String> {
    config.validate()?;
    let expected = [
        (&config.server_certificate, &layout.server_cert),
        (&config.server_private_key, &layout.server_key),
        (&config.trusted_node_ca, &layout.ca_cert),
        (&config.managed_ca_private_key, &layout.ca_key),
    ];
    if expected.iter().any(|(reference, path)| {
        reference.as_ref().map(CredentialFileRef::as_path) != Some(path.as_path())
    }) || config.trust_registry.as_deref() != Some(layout.trust.as_path())
        || config.listen_address.is_none()
        || config.managed_ca_private_key_sha256.is_none()
        || config.managed_server_spki_sha256.is_none()
    {
        return Err(
            "Hub configuration is incomplete or inconsistent with managed PKI state".into(),
        );
    }
    Ok(())
}

/// Inspect a fully validated managed Hub and derive public first-contact
/// material. The endpoint and expected TLS name are shown separately so an
/// operator can deliver them together through an authenticated channel.
pub fn enrollment_bootstrap_info(config_path: &Path) -> Result<EnrollmentBootstrapInfo, String> {
    let config = inspect_hub_init(config_path)?.ok_or("managed Hub is not initialized")?;
    let layout = layout(config_path)?;
    let listen_address = config
        .listen_address
        .as_deref()
        .ok_or("Hub listen address missing")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid Hub listen address")?;
    if listen_address.ip().is_unspecified() || listen_address.port() == 0 {
        return Err("managed Hub endpoint is not a specific usable listener address".into());
    }
    let ca_pem = read_regular_bounded(
        &layout.ca_cert,
        MAX_CERT_FILE_BYTES,
        "Hub CA certificate",
        false,
    )?;
    let ca_der = first_certificate(&ca_pem)?;
    let server_pem = read_regular_bounded(
        &layout.server_cert,
        MAX_CERT_FILE_BYTES,
        "Hub server certificate",
        false,
    )?;
    let enrollment_address = match config.enrollment_listen_address.as_deref() {
        Some(address) => address
            .parse::<SocketAddr>()
            .map_err(|_| "invalid Hub enrollment listen address")?,
        None => listen_address,
    };
    if enrollment_address.ip().is_unspecified() || enrollment_address.port() == 0 {
        return Err("Hub enrollment endpoint is not a specific usable listener address".into());
    }
    let expected_tls_server_name = expected_server_name(&server_pem, enrollment_address)?;
    let trust_registry = config
        .trust_registry
        .clone()
        .ok_or("Hub trust registry path missing")?;
    let view = crate::enrollment_invitation::HubBootstrapView {
        hub_id: config.hub_id,
        endpoint: format!("https://{enrollment_address}"),
        expected_tls_server_name,
        ca_certificate_sha256: tw_core::sha256_hex(&ca_der),
        server_spki_sha256: config
            .managed_server_spki_sha256
            .ok_or("managed Hub server-key commitment is missing")?,
    };
    let paths = crate::enrollment_invitation::InvitationStorePaths {
        provisioning_state: trust_registry.clone(),
        invitation_state: invitation_state_path(&layout),
        lock_file: invitation_lock_path(&layout),
        trust_registry,
        operator_control_directory: owner_control_directory(&layout),
        operator_socket: owner_control_directory(&layout).join("control.sock"),
    };
    validate_invitation_parent(&paths.invitation_state)?;
    Ok(EnrollmentBootstrapInfo { view, paths })
}

fn validate_invitation_parent(state_path: &Path) -> Result<(), String> {
    let parent = state_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| "cannot inspect enrollment state parent directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("enrollment state parent must be a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0
            || mode & 0o700 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("enrollment state parent must be owner-private".into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Err(
            "owner-private enrollment state parent validation is unavailable on this platform"
                .into(),
        )
    }
}

fn invitation_state_path(layout: &Layout) -> PathBuf {
    let parent = layout.state_dir.parent().unwrap_or(Path::new("."));
    let name = layout
        .state_dir
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("hub-pki");
    parent.join(format!("{name}{INVITATION_STATE_SUFFIX}"))
}

fn invitation_lock_path(layout: &Layout) -> PathBuf {
    let parent = layout.state_dir.parent().unwrap_or(Path::new("."));
    let name = layout
        .state_dir
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("hub-pki");
    parent.join(format!(".{name}{INVITATION_LOCK_SUFFIX}"))
}

fn owner_control_directory(layout: &Layout) -> PathBuf {
    let parent = layout.state_dir.parent().unwrap_or(Path::new("."));
    let name = layout
        .state_dir
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("hub-pki");
    parent.join(format!(".{name}-operator"))
}

/// Validate the derived analyst socket path before initializing a new Hub.
pub fn validate_new_hub_socket_path(config_path: &Path) -> Result<(), String> {
    let control_directory = owner_control_directory(&layout(config_path)?);
    crate::analyst_query::analyst_socket_path_from_control_directory(&control_directory).map(|_| ())
}

fn expected_server_name(server_pem: &[u8], listen_address: SocketAddr) -> Result<String, String> {
    let der = first_certificate(server_pem)?;
    let (_, server) = parse_x509_certificate(&der).map_err(|_| "invalid Hub server certificate")?;
    let san = server
        .subject_alternative_name()
        .map_err(|_| "invalid Hub SAN extension")?
        .ok_or("Hub certificate has no SAN extension")?;
    let mut dns_names = Vec::new();
    let mut listen_ip_is_pinned = false;
    for name in &san.value.general_names {
        match name {
            GeneralName::DNSName(value) => dns_names.push(value.to_ascii_lowercase()),
            GeneralName::IPAddress(bytes) => {
                let address = match bytes {
                    [a, b, c, d] => Some(IpAddr::V4(std::net::Ipv4Addr::new(*a, *b, *c, *d))),
                    [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] => {
                        Some(IpAddr::V6(std::net::Ipv6Addr::from([
                            *a, *b, *c, *d, *e, *f, *g, *h, *i, *j, *k, *l, *m, *n, *o, *p,
                        ])))
                    }
                    _ => None,
                };
                if address == Some(listen_address.ip()) {
                    listen_ip_is_pinned = true;
                }
            }
            _ => return Err("Hub certificate contains an invalid SAN".into()),
        }
    }
    if listen_ip_is_pinned {
        return Ok(listen_address.ip().to_string());
    }
    dns_names.sort();
    dns_names.dedup();
    if listen_address.ip().is_loopback() && dns_names.iter().any(|name| name == "localhost") {
        return Ok("localhost".into());
    }
    if dns_names.len() == 1 {
        return Ok(dns_names.remove(0));
    }
    Err("cannot derive one expected TLS server name from the managed Hub certificate".into())
}
fn validate_state(layout: &Layout, config: &HubConfig) -> Result<(), String> {
    let metadata = fs::symlink_metadata(&layout.state_dir)
        .map_err(|_| "cannot inspect managed Hub PKI directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("managed Hub PKI path must be a directory, not a symlink".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("managed Hub PKI directory permissions are too broad".into());
        }
    }
    let mut actual = fs::read_dir(&layout.state_dir)
        .map_err(|_| "cannot inspect managed Hub PKI files")?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "cannot inspect managed Hub PKI files")?;
    actual.sort();
    let mut expected = [
        CA_CERT_FILE,
        CA_KEY_FILE,
        SERVER_CERT_FILE,
        SERVER_KEY_FILE,
        TRUST_FILE,
    ]
    .map(std::ffi::OsString::from)
    .to_vec();
    expected.sort();
    if actual != expected {
        return Err("managed Hub PKI directory is partial or contains unexpected files".into());
    }
    validate_material_files(
        &layout.ca_cert,
        &layout.ca_key,
        &layout.server_cert,
        &layout.server_key,
        &config.hub_id,
        config
            .managed_ca_private_key_sha256
            .as_deref()
            .ok_or("managed CA-key commitment is missing")?,
        Some(
            config
                .managed_server_spki_sha256
                .as_deref()
                .ok_or("managed Hub server-key commitment is missing")?,
        ),
    )?;
    let registry = identity_config::load_trust_registry(&layout.trust)?;
    if registry.schema_version != CONFIG_VERSION {
        return Err("invalid managed Hub trust registry".into());
    }
    validate_persisted_issued_certificates(&layout.ca_cert, &layout.trust)?;
    let address = config
        .listen_address
        .as_deref()
        .ok_or("Hub listen address missing")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid Hub listen address")?;
    let _ = address;
    Ok(())
}

fn validate_persisted_issued_certificates(ca_path: &Path, state_path: &Path) -> Result<(), String> {
    let raw: serde_json::Value =
        identity_config::read_bounded_json(state_path, "Hub provisioning state")?;
    if raw.get("hub_id").is_none() {
        return Ok(());
    }
    let store: crate::enrollment_invitation::InvitationStore =
        serde_json::from_value(raw).map_err(|_| "invalid Hub provisioning state")?;
    store.validate()?;
    if !matches!(
        store.schema_version,
        crate::enrollment_invitation::STORAGE_VERSION
            | crate::enrollment_invitation::DISABLED_STORAGE_VERSION
    ) {
        return Err("unsupported Hub provisioning state during certificate validation".into());
    }
    let ca_der = first_certificate(&read_regular_bounded(
        ca_path,
        MAX_CERT_FILE_BYTES,
        "Hub CA certificate",
        false,
    )?)?;
    let (remaining, ca) =
        parse_x509_certificate(&ca_der).map_err(|_| "invalid managed Hub CA certificate")?;
    if !remaining.is_empty() || ca.verify_signature(None).is_err() {
        return Err("managed Hub CA signature is invalid".into());
    }
    let constraints = ca
        .basic_constraints()
        .map_err(|_| "invalid managed Hub CA constraints")?
        .ok_or("managed Hub CA constraints are missing")?;
    let usage = ca
        .key_usage()
        .map_err(|_| "invalid managed Hub CA key usage")?
        .ok_or("managed Hub CA key usage is missing")?;
    if !constraints.value.ca
        || constraints.value.path_len_constraint != Some(0)
        || !usage.value.key_cert_sign()
    {
        return Err("managed Hub CA constraints are invalid".into());
    }
    for record in store.invitations.iter().filter(|record| {
        matches!(
            record.state,
            crate::enrollment_invitation::InvitationState::Issued
                | crate::enrollment_invitation::InvitationState::Acknowledged
                | crate::enrollment_invitation::InvitationState::Disabled
        )
    }) {
        let issued = record
            .issued
            .as_ref()
            .ok_or("Issued invitation is missing its certificate binding")?;
        let der = URL_SAFE_NO_PAD
            .decode(&issued.certificate_der_base64url)
            .map_err(|_| "invalid persisted issued certificate encoding")?;
        let (remaining, leaf) =
            parse_x509_certificate(&der).map_err(|_| "invalid persisted issued certificate")?;
        let issued_at = issued.issued_at_unix;
        if !remaining.is_empty()
            || leaf.issuer() != ca.subject()
            || leaf.verify_signature(Some(ca.public_key())).is_err()
            || issued_at < ca.validity().not_before.timestamp()
            || issued_at >= ca.validity().not_after.timestamp()
            || leaf.validity().not_before.timestamp() < ca.validity().not_before.timestamp()
            || leaf.validity().not_after.timestamp() > ca.validity().not_after.timestamp()
            || issued_at < leaf.validity().not_before.timestamp()
            || issued_at >= leaf.validity().not_after.timestamp()
        {
            return Err("persisted Node certificate is not signed by the managed CA".into());
        }
    }
    Ok(())
}

fn validate_material_files(
    ca_cert: &Path,
    ca_key: &Path,
    server_cert: &Path,
    server_key: &Path,
    hub_id: &str,
    expected_ca_key_sha256: &str,
    expected_server_spki_sha256: Option<&str>,
) -> Result<String, String> {
    let ca_pem = read_regular_bounded(ca_cert, MAX_CERT_FILE_BYTES, "Hub CA certificate", false)?;
    let ca_key_pem =
        read_regular_bounded(ca_key, MAX_CERT_FILE_BYTES, "encrypted Hub CA key", true)?;
    let server_pem = read_regular_bounded(
        server_cert,
        MAX_CERT_FILE_BYTES,
        "Hub server certificate",
        false,
    )?;
    let server_key_pem =
        read_regular_bounded(server_key, MAX_CERT_FILE_BYTES, "Hub server key", true)?;
    let parsed_key = ::pem::parse(&ca_key_pem).map_err(|_| "invalid encrypted Hub CA key")?;
    if parsed_key.tag() != "ENCRYPTED PRIVATE KEY" {
        return Err("Hub CA key is not encrypted PKCS#8".into());
    }
    pkcs8::EncryptedPrivateKeyInfo::from_der(parsed_key.contents())
        .map_err(|_| "invalid encrypted Hub CA key")?;
    if tw_core::sha256_hex(&ca_key_pem) != expected_ca_key_sha256 {
        return Err("managed CA-key commitment does not match".into());
    }
    let server_spki_sha256 =
        validate_certificates_and_server_key(&ca_pem, &server_pem, &server_key_pem, hub_id)?;
    if expected_server_spki_sha256.is_some_and(|expected| expected != server_spki_sha256) {
        return Err("managed Hub server-key commitment does not match".into());
    }
    Ok(server_spki_sha256)
}

fn validate_certificates_and_server_key(
    ca_pem: &[u8],
    server_pem: &[u8],
    server_key_pem: &[u8],
    hub_id: &str,
) -> Result<String, String> {
    let ca_der = first_certificate(ca_pem)?;
    let server_der = first_certificate(server_pem)?;
    let (_, ca) = parse_x509_certificate(&ca_der).map_err(|_| "invalid Hub CA certificate")?;
    let (_, server) =
        parse_x509_certificate(&server_der).map_err(|_| "invalid Hub server certificate")?;
    let expected_ca_name = format!("TraceWeaver Hub CA {hub_id}");
    let mut common_names = ca.subject().iter_common_name();
    if common_names.next().and_then(|value| value.as_str().ok()) != Some(expected_ca_name.as_str())
        || common_names.next().is_some()
    {
        return Err("managed Hub CA identity does not match Hub configuration".into());
    }
    if ca.verify_signature(None).is_err() || server.verify_signature(Some(ca.public_key())).is_err()
    {
        return Err("managed Hub certificate chain is inconsistent".into());
    }
    let ca_constraints = ca
        .basic_constraints()
        .map_err(|_| "invalid Hub CA constraints")?
        .ok_or("Hub CA constraints are missing")?;
    let ca_usage = ca
        .key_usage()
        .map_err(|_| "invalid Hub CA key usage")?
        .ok_or("Hub CA key usage is missing")?;
    if !ca_constraints.value.ca
        || ca_constraints.value.path_len_constraint != Some(0)
        || !ca_usage.value.key_cert_sign()
    {
        return Err("Hub CA constraints are invalid".into());
    }
    if server
        .basic_constraints()
        .map_err(|_| "invalid Hub server constraints")?
        .is_some_and(|extension| extension.value.ca)
    {
        return Err("Hub server certificate must not be a CA".into());
    }
    let server_usage = server
        .key_usage()
        .map_err(|_| "invalid Hub server key usage")?
        .ok_or("Hub server key usage is missing")?;
    let server_eku = server
        .extended_key_usage()
        .map_err(|_| "invalid Hub server EKU")?
        .ok_or("Hub server EKU is missing")?;
    if !server_usage.value.digital_signature()
        || !server_eku.value.server_auth
        || server_eku.value.client_auth
    {
        return Err("Hub server certificate usage is invalid".into());
    }
    let san = server
        .subject_alternative_name()
        .map_err(|_| "invalid Hub SAN extension")?
        .ok_or("Hub certificate has no SAN extension")?;
    if san.value.general_names.is_empty() || san.value.general_names.len() > MAX_SAN_COUNT {
        return Err("Hub certificate has no bounded DNS or IP SAN".into());
    }
    let mut unique_sans = BTreeSet::new();
    for name in &san.value.general_names {
        let unique_key = match name {
            GeneralName::DNSName(name) if valid_dns_name(&name.to_ascii_lowercase()) => {
                format!("dns:{}", name.to_ascii_lowercase())
            }
            GeneralName::IPAddress(bytes) if matches!(bytes.len(), 4 | 16) => format!(
                "ip:{}",
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
            _ => return Err("Hub certificate contains an invalid SAN".into()),
        };
        if !unique_sans.insert(unique_key) {
            return Err("Hub certificate contains a duplicate SAN".into());
        }
    }
    let key_text = std::str::from_utf8(server_key_pem).map_err(|_| "invalid Hub server key")?;
    let key = KeyPair::from_pem(key_text).map_err(|_| "invalid Hub server key")?;
    if server.public_key().raw != key.public_key_der().as_slice() {
        return Err("Hub server certificate and private key do not match".into());
    }
    Ok(tw_core::sha256_hex(key.public_key_der().as_slice()))
}

fn first_certificate(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut reader = std::io::Cursor::new(bytes);
    let mut certs = rustls_pemfile::certs(&mut reader);
    let certificate = certs
        .next()
        .ok_or("certificate PEM is missing")?
        .map_err(|_| "invalid certificate PEM")?;
    if certs.next().is_some() {
        return Err("unexpected additional certificate in PEM".into());
    }
    Ok(certificate.as_ref().to_vec())
}

fn read_regular_bounded(
    path: &Path,
    limit: usize,
    description: &str,
    private: bool,
) -> Result<Vec<u8>, String> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| format!("cannot inspect {description}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{description} must be a regular file, not a symlink"
        ));
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| format!("cannot open {description}"))?
    };
    #[cfg(not(unix))]
    let mut file = File::open(path).map_err(|_| format!("cannot open {description}"))?;
    let opened_metadata = file
        .metadata()
        .map_err(|_| format!("cannot inspect {description}"))?;
    if !opened_metadata.is_file() {
        return Err(format!("{description} must be a regular file"));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if opened_metadata.permissions().mode() & 0o077 != 0 {
            return Err(format!("{description} permissions are too broad"));
        }
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("cannot read {description}"))?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(format!("{description} is empty or too large"));
    }
    Ok(bytes)
}

fn layout(config_path: &Path) -> Result<Layout, String> {
    if config_path.as_os_str().is_empty() || config_path.as_os_str().len() > 4096 {
        return Err("invalid bounded Hub configuration path".into());
    }
    let absolute = if config_path.is_absolute() {
        config_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| "cannot resolve Hub configuration path")?
            .join(config_path)
    };
    let parent = absolute
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or("Hub configuration path has no parent")?;
    let stem = absolute
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 80
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .ok_or("Hub configuration filename must have a bounded ASCII stem")?;
    let sibling_state_dir = parent.join(format!("{stem}-pki"));
    let default_hub_config_path = if cfg!(windows) {
        identity_config::config_path(None, "hub.json")?
    } else {
        None
    };
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let state_dir = managed_state_dir_for(
        &absolute,
        default_hub_config_path.as_deref(),
        local_appdata.as_deref(),
        cfg!(windows),
        &sibling_state_dir,
    )?;
    Ok(Layout {
        config: absolute,
        ca_cert: state_dir.join(CA_CERT_FILE),
        ca_key: state_dir.join(CA_KEY_FILE),
        server_cert: state_dir.join(SERVER_CERT_FILE),
        server_key: state_dir.join(SERVER_KEY_FILE),
        trust: state_dir.join(TRUST_FILE),
        state_dir,
    })
}

fn managed_state_dir_for(
    config_path: &Path,
    default_config_path: Option<&Path>,
    local_appdata: Option<&Path>,
    is_windows: bool,
    sibling_state_dir: &Path,
) -> Result<PathBuf, String> {
    if !is_windows || default_config_path != Some(config_path) {
        return Ok(sibling_state_dir.to_path_buf());
    }
    let local_appdata = local_appdata.ok_or("LOCALAPPDATA is required for default Hub PKI")?;
    if !local_appdata.is_absolute() || local_appdata.as_os_str().len() > 4096 {
        return Err("invalid bounded LOCALAPPDATA path for Hub PKI".into());
    }
    let state_dir = local_appdata.join("TraceWeaver").join("hub-pki");
    if state_dir.as_os_str().len() > 4096 {
        return Err("invalid bounded Hub PKI state path".into());
    }
    Ok(state_dir)
}

fn create_staging_directory(layout: &Layout) -> Result<PathBuf, String> {
    use rand::RngCore;
    for _ in 0..32 {
        let mut random = [0u8; 12];
        rand::rngs::OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| "operating-system random source unavailable")?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = layout
            .state_dir
            .parent()
            .ok_or("Hub PKI path has no parent")?
            .join(format!(".hub-init-{suffix}.tmp"));
        match create_private_directory_new(&path) {
            Ok(()) => return Ok(path),
            Err(_) if path.exists() => continue,
            Err(_) => return Err("cannot create private Hub PKI staging directory".into()),
        }
    }
    Err("cannot allocate a unique Hub PKI staging directory".into())
}

fn ensure_private_directories(path: &Path) -> Result<(), String> {
    if path.exists() {
        let metadata =
            fs::symlink_metadata(path).map_err(|_| "cannot inspect Hub configuration directory")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("Hub configuration parent must be a directory".into());
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(path)
            .map_err(|_| "cannot create private Hub configuration directory".into())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|_| "cannot create Hub configuration directory".into())
    }
}

fn create_private_directory_new(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(path)
            .map_err(|_| "cannot create private Hub PKI directory".into())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path).map_err(|_| "cannot create Hub PKI directory".into())
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "cannot create private Hub PKI file")?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "cannot create Hub PKI file")?;
    file.write_all(bytes)
        .map_err(|_| "cannot write Hub PKI file")?;
    file.sync_all().map_err(|_| "cannot sync Hub PKI file")?;
    Ok(())
}

fn hex_lower(value: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(&mut result, "{byte:02x}");
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("tw-managed-pki-{}-{nonce}", std::process::id()))
    }

    fn options(root: &Path) -> HubInitOptions {
        HubInitOptions::loopback(root.join("hub.json"))
    }

    #[test]
    fn validates_default_loopback_and_requires_explicit_routable_identity() {
        let root = test_root();
        let default_sans = validate_options(&options(&root)).unwrap();
        assert_eq!(default_sans.0, vec!["localhost"]);
        assert_eq!(default_sans.1, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        let mut routable = options(&root);
        routable.listen_address = "192.0.2.4:7443".parse().unwrap();
        assert!(validate_options(&routable).is_err());
        routable.dns_sans = vec!["hub.example.test".into()];
        assert!(validate_options(&routable).is_ok());
        routable.dns_sans = vec!["*.example.test".into()];
        assert!(validate_options(&routable).is_err());
    }

    #[test]
    fn enrollment_listener_must_use_a_distinct_port() {
        let root = test_root();
        let mut options = options(&root);
        options.enrollment_listen_address = Some("127.0.0.1:7443".parse().unwrap());
        assert!(validate_options(&options).is_err());
        options.enrollment_listen_address = Some("127.0.0.1:7444".parse().unwrap());
        assert!(validate_options(&options).is_ok());
    }

    #[test]
    fn windows_default_state_prefers_localappdata_but_explicit_keeps_sibling() {
        let default_config = Path::new("/roaming/TraceWeaver/hub.json");
        let local_appdata = Path::new("/local");
        let sibling = Path::new("/roaming/TraceWeaver/hub-pki");
        assert_eq!(
            managed_state_dir_for(
                default_config,
                Some(default_config),
                Some(local_appdata),
                true,
                sibling
            )
            .unwrap(),
            PathBuf::from("/local/TraceWeaver/hub-pki")
        );
        let explicit = Path::new("/custom/hub.json");
        assert_eq!(
            managed_state_dir_for(
                explicit,
                Some(default_config),
                None,
                true,
                Path::new("/custom/hub-pki")
            )
            .unwrap(),
            PathBuf::from("/custom/hub-pki")
        );
    }

    #[test]
    fn signs_exact_csr_key_with_constrained_client_certificate() {
        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        let options = options(&root);
        let passphrase = "long-test-passphrase";
        initialize_hub(&options, passphrase).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut csr_params = CertificateParams::default();
        csr_params.distinguished_name = DistinguishedName::new();
        let csr = csr_params.serialize_request(&key).unwrap();
        let csr_der = csr.der().as_ref().to_vec();
        let spki = crate::enrollment_request::csr_subject_public_key_info(&csr_der).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let node_id = identity_config::generate_node_id().unwrap();
        let issued = sign_enrollment_certificate(
            &options.config_path,
            &csr_der,
            &tw_core::sha256_hex(&spki),
            &node_id,
            now,
            passphrase,
        )
        .unwrap();
        assert!(issued.der.len() <= 4 * 1024);
        assert!(issued.not_after_unix - issued.not_before_unix <= 90 * 24 * 60 * 60);
        let (_, certificate) = parse_x509_certificate(&issued.der).unwrap();
        assert_eq!(certificate.tbs_certificate.subject_pki.raw, spki);
        let ca_path = identity_config::load_hub_config(&options.config_path)
            .unwrap()
            .trusted_node_ca
            .unwrap();
        let ca_der = first_certificate(&fs::read(ca_path.as_path()).unwrap()).unwrap();
        let (_, ca) = parse_x509_certificate(&ca_der).unwrap();
        assert!(certificate.verify_signature(Some(ca.public_key())).is_ok());
        assert!(!certificate.basic_constraints().unwrap().unwrap().value.ca);
        assert_eq!(certificate.key_usage().unwrap().unwrap().value.flags, 1);
        let eku = certificate.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.client_auth);
        assert!(!eku.value.server_auth);
        let san = certificate.subject_alternative_name().unwrap().unwrap();
        assert!(matches!(
            san.value.general_names.as_slice(),
            [GeneralName::URI(uri)] if *uri == crate::enrollment_invitation::node_uri_san(&node_id)
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn initializes_encrypted_ca_empty_registry_and_is_byte_idempotent() {
        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        let options = options(&root);
        let passphrase = "long-test-passphrase";
        let result = initialize_hub(&options, passphrase).unwrap();
        let returned_hub_id = match result {
            HubInitOutcome::Created { hub_id, .. } => hub_id,
            _ => panic!("first initialization must create the Hub"),
        };
        let config = identity_config::load_hub_config(&root.join("hub.json")).unwrap();
        assert_eq!(returned_hub_id, config.hub_id);
        assert!(config.hub_id.starts_with("hub-"));
        assert_eq!(config.listen_address.as_deref(), Some("127.0.0.1:7443"));
        assert!(
            identity_config::load_trust_registry(config.trust_registry.as_ref().unwrap())
                .unwrap()
                .nodes
                .is_empty()
        );
        let encrypted_pem =
            fs::read_to_string(config.managed_ca_private_key.as_ref().unwrap().as_path()).unwrap();
        assert!(encrypted_pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assert!(!encrypted_pem.contains(passphrase));
        let ca_key_digest = tw_core::sha256_hex(encrypted_pem.as_bytes());
        assert_eq!(
            config.managed_ca_private_key_sha256.as_deref(),
            Some(ca_key_digest.as_str())
        );
        let encrypted = ::pem::parse(encrypted_pem.as_bytes()).unwrap();
        pkcs8::EncryptedPrivateKeyInfo::from_der(encrypted.contents())
            .unwrap()
            .decrypt(passphrase.as_bytes())
            .unwrap();
        let ca_cert = first_certificate(
            &fs::read(config.trusted_node_ca.as_ref().unwrap().as_path()).unwrap(),
        )
        .unwrap();
        let (_, parsed_ca) = parse_x509_certificate(&ca_cert).unwrap();
        let ca_common_name = parsed_ca
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(
            ca_common_name,
            format!("TraceWeaver Hub CA {}", config.hub_id)
        );
        let paths = [
            root.join("hub.json"),
            root.join("hub-pki").join(CA_CERT_FILE),
            root.join("hub-pki").join(CA_KEY_FILE),
            root.join("hub-pki").join(SERVER_CERT_FILE),
            root.join("hub-pki").join(SERVER_KEY_FILE),
            root.join("hub-pki").join(TRUST_FILE),
        ];
        let before: Vec<Vec<u8>> = paths
            .iter()
            .map(fs::read)
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(matches!(
            initialize_hub(&options, "wrong passphrase").unwrap(),
            HubInitOutcome::AlreadyInitialized { .. }
        ));
        let after: Vec<Vec<u8>> = paths
            .iter()
            .map(fs::read)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(before, after);
        let (_, replacement_ca_key) = create_ca(&config.hub_id, passphrase).unwrap();
        let replacement_pem = ::pem::parse(&replacement_ca_key).unwrap();
        assert_eq!(replacement_pem.tag(), "ENCRYPTED PRIVATE KEY");
        pkcs8::EncryptedPrivateKeyInfo::from_der(replacement_pem.contents())
            .unwrap()
            .decrypt(passphrase.as_bytes())
            .unwrap();
        fs::write(
            config.managed_ca_private_key.as_ref().unwrap().as_path(),
            replacement_ca_key,
        )
        .unwrap();
        assert!(inspect_hub_init(&options.config_path).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_partial_and_corrupt_state() {
        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        let options = options(&root);
        fs::create_dir(root.join("hub-pki")).unwrap();
        assert!(inspect_hub_init(&options.config_path).is_err());
        fs::remove_dir(root.join("hub-pki")).unwrap();
        initialize_hub(&options, "long-test-passphrase").unwrap();
        fs::write(root.join("hub-pki").join(TRUST_FILE), b"{broken").unwrap();
        assert!(inspect_hub_init(&options.config_path).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_permissions_and_symlink_rejection() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        let options = options(&root);
        initialize_hub(&options, "long-test-passphrase").unwrap();
        let state = root.join("hub-pki");
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in [CA_KEY_FILE, SERVER_KEY_FILE] {
            assert_eq!(
                fs::metadata(state.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::set_permissions(
            state.join(SERVER_KEY_FILE),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(inspect_hub_init(&options.config_path).is_err());
        fs::set_permissions(
            state.join(SERVER_KEY_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let link = root.join("linked.json");
        symlink(root.join("hub.json"), &link).unwrap();
        assert!(inspect_hub_init(&link).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn generated_identity_loads_in_tonic_and_empty_registry_rejects_node_rpc() {
        use std::collections::BTreeMap;
        use std::time::Duration as StdDuration;

        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        let options = options(&root);
        let passphrase = "tls-integration-test-passphrase";
        initialize_hub(&options, passphrase).unwrap();
        let config = identity_config::load_hub_config(&options.config_path).unwrap();
        let ca_path = config.trusted_node_ca.as_ref().unwrap().as_path();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.use_authority_key_identifier_extension = true;
        let mut ca_name = DistinguishedName::new();
        ca_name.push(
            DnType::CommonName,
            format!("TraceWeaver Hub CA {}", config.hub_id),
        );
        ca_params.distinguished_name = ca_name;
        let encrypted_ca_pem =
            fs::read_to_string(config.managed_ca_private_key.as_ref().unwrap().as_path()).unwrap();
        let encrypted_ca = ::pem::parse(encrypted_ca_pem.as_bytes()).unwrap();
        let ca_key_info =
            pkcs8::EncryptedPrivateKeyInfo::from_der(encrypted_ca.contents()).unwrap();
        let unlocked_ca = ca_key_info.decrypt(passphrase.as_bytes()).unwrap();
        let ca_key_pem = Zeroizing::new(
            unlocked_ca
                .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
                .unwrap(),
        );
        let ca_key = KeyPair::from_pem(&ca_key_pem).unwrap();
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();

        // This certificate exists only in the test to exercise client TLS. The
        // init command itself does not issue Node credentials.
        let node_key = KeyPair::generate().unwrap();
        let mut node_params = CertificateParams::default();
        node_params.is_ca = IsCa::NoCa;
        node_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        node_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let node_certificate = node_params
            .signed_by(&node_key, &ca_certificate, &ca_key)
            .unwrap();
        let server_config = crate::MtlsHubTransportConfig {
            server_certificate_pem: fs::read(config.server_certificate.as_ref().unwrap().as_path())
                .unwrap(),
            server_private_key_pem: fs::read(config.server_private_key.as_ref().unwrap().as_path())
                .unwrap(),
            trusted_node_ca_pem: fs::read(ca_path).unwrap(),
            node_certificate_sha256: BTreeMap::new(),
        };
        assert!(server_config.validate().is_ok());
        let node_config = crate::MtlsNodeTransportConfig {
            hub_ca_pem: fs::read(ca_path).unwrap(),
            node_certificate_pem: node_certificate.pem().into_bytes(),
            node_private_key_pem: node_key.serialize_pem().into_bytes(),
            expected_server_name: "localhost".into(),
            managed_identity: None,
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(crate::serve_mtls_with_service(
            address,
            crate::HubService::default(),
            server_config,
        ));
        tokio::time::timeout(StdDuration::from_secs(5), async {
            loop {
                if tokio::net::TcpStream::connect(address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let mut client = crate::connect_mtls_node_registry_client(
            format!("https://localhost:{}", address.port()),
            &node_config,
        )
        .await
        .unwrap();
        let error = client
            .register_node(crate::protocol::RegisterNodeRequest {
                supported_run_control_versions: Vec::new(),
                protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                node_id: "unregistered-test-node".into(),
                node_version: "test".into(),
                platform: "test".into(),
                architecture: "test".into(),
                capture_adapters: Vec::new(),
                capture_capabilities: Vec::new(),
                environment_capabilities: Vec::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        let replacement_key = KeyPair::generate().unwrap();
        let mut replacement_params =
            CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
        replacement_params.is_ca = IsCa::NoCa;
        replacement_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        replacement_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let replacement_certificate = replacement_params
            .signed_by(&replacement_key, &ca_certificate, &ca_key)
            .unwrap();
        fs::write(
            config.server_certificate.as_ref().unwrap().as_path(),
            replacement_certificate.pem(),
        )
        .unwrap();
        fs::write(
            config.server_private_key.as_ref().unwrap().as_path(),
            replacement_key.serialize_pem(),
        )
        .unwrap();
        let error = inspect_hub_init(&options.config_path).unwrap_err();
        assert!(error.contains("managed Hub server-key commitment"));
        server.abort();
        fs::remove_dir_all(root).unwrap();
    }
}
