//! Durable Hub provisioning state: the trust registry and enrollment lifecycle
//! share one validated, atomically replaced file.

use crate::enrollment_request::PendingEnrollmentBinding;
use crate::identity_config::{
    self, MAX_REGISTRY_ENTRIES, MAX_REGISTRY_FINGERPRINTS, MAX_STATE_FILE_BYTES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const INVITATION_LIFETIME_SECONDS: i64 = 10 * 60;
pub const MAX_ACTIVE_INVITATIONS: usize = 16;
pub const MAX_INVITATION_RECORDS: usize = 512;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
pub const MAX_INVITATION_METADATA_BYTES: usize = 4 * 1024;
const MAX_ISSUED_CERTIFICATE_BYTES: usize = 4 * 1024;
const MAX_CERTIFICATE_VALIDITY_SECONDS: i64 = 90 * 24 * 60 * 60;
pub(crate) const STORAGE_VERSION: u32 = 4;
pub(crate) const DISABLED_STORAGE_VERSION: u32 = 5;
const APPROVAL_STORAGE_VERSION: u32 = 3;
const REQUEST_BINDING_STORAGE_VERSION: u32 = 2;
const LEGACY_STORAGE_VERSION: u32 = 1;
const ID_RANDOM_BYTES: usize = 16;
const SECRET_RANDOM_BYTES: usize = 32;
const VERIFIER_BYTES: usize = 32;
const FUTURE_ISSUANCE_RESERVATION_BYTES: usize = 8 * 1024;
const MAX_UNIX_TIMESTAMP: i64 = 253_402_300_799;

/// Contract states, including lifecycle stages reserved for later packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationState {
    Created,
    Pending,
    Approved,
    Issued,
    Acknowledged,
    Rejected,
    Expired,
    Cancelled,
    Disabled,
}

/// Validate a state-machine edge. Protocol stages exist in the model but are
/// not reachable from this packet's CLI/API surface.
pub fn transition(current: InvitationState, requested: InvitationState) -> Result<(), String> {
    use InvitationState::*;
    let allowed = matches!(
        (current, requested),
        (Created, Pending | Expired | Cancelled)
            | (Pending, Approved | Rejected | Expired | Cancelled)
            | (Approved, Issued | Expired | Cancelled)
            | (Issued, Acknowledged | Disabled)
            | (Acknowledged, Disabled)
    );
    if allowed {
        Ok(())
    } else {
        Err("invalid enrollment invitation state transition".into())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvitationRecord {
    pub(crate) invitation_id: String,
    pub(crate) verifier_sha256: String,
    pub(crate) created_at_unix: i64,
    pub(crate) expires_at_unix: i64,
    pub(crate) state: InvitationState,
    pub(crate) display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<PendingEnrollmentBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) approval: Option<ApprovalBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) issued: Option<IssuedBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rejected_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disabled: Option<DisabledBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisabledBinding {
    pub(crate) disabled_at_unix: i64,
    pub(crate) reason: NodeDisableReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NodeDisableReason {
    OwnerRequested,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IssuedBinding {
    pub(crate) node_id: String,
    pub(crate) request_id: String,
    pub(crate) csr_sha256: String,
    pub(crate) public_key_sha256: String,
    pub(crate) begin_request_sha256: String,
    pub(crate) certificate_der_base64url: String,
    pub(crate) certificate_sha256: String,
    pub(crate) serial_hex: String,
    pub(crate) not_before_unix: i64,
    pub(crate) not_after_unix: i64,
    pub(crate) issued_at_unix: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalBinding {
    pub(crate) node_id: String,
    pub(crate) request_id: String,
    pub(crate) csr_sha256: String,
    pub(crate) public_key_sha256: String,
    pub(crate) begin_request_sha256: String,
    pub(crate) approved_at_unix: i64,
    pub(crate) approval_deadline_unix: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvitationStore {
    pub(crate) schema_version: u32,
    pub(crate) hub_id: String,
    pub(crate) trust_registry_path: PathBuf,
    pub(crate) last_observed_time_unix: i64,
    #[serde(default)]
    pub(crate) trust_registry: Option<identity_config::HubTrustRegistry>,
    pub(crate) invitations: Vec<InvitationRecord>,
}

impl InvitationStore {
    fn empty(hub_id: &str, trust_registry_path: &Path, now: i64) -> Result<Self, String> {
        let store = Self {
            schema_version: STORAGE_VERSION,
            hub_id: hub_id.to_owned(),
            trust_registry_path: trust_registry_path.to_path_buf(),
            last_observed_time_unix: now,
            trust_registry: Some(identity_config::HubTrustRegistry::new(Vec::new())?),
            invitations: Vec::new(),
        };
        store.validate()?;
        Ok(store)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.schema_version,
            LEGACY_STORAGE_VERSION
                | REQUEST_BINDING_STORAGE_VERSION
                | APPROVAL_STORAGE_VERSION
                | STORAGE_VERSION
                | DISABLED_STORAGE_VERSION
        ) {
            return Err(format!(
                "unsupported enrollment invitation storage version {}",
                self.schema_version
            ));
        }
        if !valid_generated_id(&self.hub_id, "hub")
            || self.trust_registry_path.as_os_str().is_empty()
            || self.trust_registry_path.as_os_str().len() > 4096
            || !valid_timestamp(self.last_observed_time_unix)
            || self.invitations.len() > MAX_INVITATION_RECORDS
        {
            return Err("invalid enrollment invitation store metadata".into());
        }
        if let Some(registry) = &self.trust_registry {
            registry.validate()?;
        } else if self.schema_version >= STORAGE_VERSION {
            return Err("unified provisioning state is missing its trust registry".into());
        }

        let mut ids = BTreeSet::new();
        let mut verifiers = BTreeSet::new();
        let mut request_ids = BTreeSet::new();
        let mut node_ids = BTreeSet::new();
        let mut issued_serials = BTreeSet::new();
        let mut issued_fingerprints = BTreeSet::new();
        let mut total_metadata = 0usize;
        let mut active = 0usize;
        let mut pending_count = 0usize;
        for record in &self.invitations {
            if record.state != InvitationState::Disabled && record.disabled.is_some() {
                return Err("disable metadata exists outside Disabled state".into());
            }
            if !valid_invitation_id(&record.invitation_id)
                || !ids.insert(record.invitation_id.as_str())
                || !valid_digest(&record.verifier_sha256)
                || !verifiers.insert(record.verifier_sha256.as_str())
                || !valid_timestamp(record.created_at_unix)
                || !valid_timestamp(record.expires_at_unix)
                || record.created_at_unix > self.last_observed_time_unix
                || record
                    .created_at_unix
                    .checked_add(INVITATION_LIFETIME_SECONDS)
                    != Some(record.expires_at_unix)
            {
                return Err("invalid or duplicate enrollment invitation record".into());
            }
            if let Some(name) = &record.display_name {
                if !valid_display_name(name) {
                    return Err("invalid enrollment invitation display name".into());
                }
                total_metadata = total_metadata
                    .checked_add(name.len())
                    .ok_or("enrollment invitation metadata size overflow")?;
            }

            if self.schema_version < APPROVAL_STORAGE_VERSION
                && (record.approval.is_some() || record.rejected_at_unix.is_some())
            {
                return Err("legacy invitation state cannot contain approval metadata".into());
            }

            match record.state {
                InvitationState::Created => {
                    if record.pending.is_some()
                        || record.approval.is_some()
                        || record.issued.is_some()
                        || record.rejected_at_unix.is_some()
                    {
                        return Err("created invitation has enrollment request metadata".into());
                    }
                    active += 1;
                }
                InvitationState::Pending => {
                    if self.schema_version < REQUEST_BINDING_STORAGE_VERSION
                        || record.approval.is_some()
                        || record.issued.is_some()
                        || record.rejected_at_unix.is_some()
                    {
                        return Err("invalid Pending enrollment state metadata".into());
                    }
                    let pending = record
                        .pending
                        .as_ref()
                        .ok_or("Pending invitation is missing its request binding")?;
                    validate_pending_record(self, record, pending, &mut request_ids)?;
                    active += 1;
                    pending_count += 1;
                }
                InvitationState::Approved => {
                    if self.schema_version < APPROVAL_STORAGE_VERSION
                        || record.rejected_at_unix.is_some()
                        || record.issued.is_some()
                    {
                        return Err("invalid Approved enrollment state metadata".into());
                    }
                    let pending = record
                        .pending
                        .as_ref()
                        .ok_or("Approved invitation is missing its request binding")?;
                    let approval = record
                        .approval
                        .as_ref()
                        .ok_or("Approved invitation is missing its approval binding")?;
                    validate_pending_record(self, record, pending, &mut request_ids)?;
                    validate_approval_binding(
                        record,
                        pending,
                        approval,
                        self.last_observed_time_unix,
                        &mut node_ids,
                    )?;
                    active += 1;
                    pending_count += 1;
                }
                InvitationState::Rejected => {
                    if self.schema_version < APPROVAL_STORAGE_VERSION
                        || record.approval.is_some()
                        || record.issued.is_some()
                    {
                        return Err("invalid Rejected enrollment state metadata".into());
                    }
                    let pending = record
                        .pending
                        .as_ref()
                        .ok_or("Rejected invitation is missing its request binding")?;
                    validate_pending_record(self, record, pending, &mut request_ids)?;
                    let rejected_at = record
                        .rejected_at_unix
                        .ok_or("Rejected invitation is missing its rejection time")?;
                    if !valid_timestamp(rejected_at)
                        || rejected_at < pending.first_presented_at_unix
                        || rejected_at >= pending.approval_deadline_unix
                        || rejected_at > self.last_observed_time_unix
                    {
                        return Err("invalid Rejected enrollment timestamp".into());
                    }
                }
                InvitationState::Expired | InvitationState::Cancelled => {
                    if record.rejected_at_unix.is_some() {
                        return Err("terminal invitation has conflicting rejection metadata".into());
                    }
                    if self.schema_version == LEGACY_STORAGE_VERSION && record.pending.is_some() {
                        return Err(
                            "legacy invitation state cannot contain Pending requests".into()
                        );
                    }
                    if let Some(pending) = &record.pending {
                        validate_pending_record(self, record, pending, &mut request_ids)?;
                    }
                    if let Some(approval) = &record.approval {
                        let pending = record
                            .pending
                            .as_ref()
                            .ok_or("approved tombstone is missing its request binding")?;
                        validate_approval_binding(
                            record,
                            pending,
                            approval,
                            self.last_observed_time_unix,
                            &mut node_ids,
                        )?;
                    }
                    if record.issued.is_some() {
                        return Err(
                            "non-Issued tombstone contains issued certificate material".into()
                        );
                    }
                }
                InvitationState::Issued | InvitationState::Acknowledged => {
                    if self.schema_version < STORAGE_VERSION
                        || record.rejected_at_unix.is_some()
                        || record.disabled.is_some()
                    {
                        return Err("invalid Issued enrollment state metadata".into());
                    }
                    let pending = record
                        .pending
                        .as_ref()
                        .ok_or("Issued invitation is missing its request binding")?;
                    let approval = record
                        .approval
                        .as_ref()
                        .ok_or("Issued invitation is missing its approval binding")?;
                    let issued = record
                        .issued
                        .as_ref()
                        .ok_or("Issued invitation is missing its certificate binding")?;
                    validate_pending_record(self, record, pending, &mut request_ids)?;
                    validate_approval_binding(
                        record,
                        pending,
                        approval,
                        self.last_observed_time_unix,
                        &mut node_ids,
                    )?;
                    validate_issued_binding(
                        record,
                        pending,
                        approval,
                        issued,
                        self.last_observed_time_unix,
                        self.trust_registry
                            .as_ref()
                            .ok_or("unified provisioning state is missing its trust registry")?,
                    )?;
                    if !issued_serials.insert(issued.serial_hex.as_str())
                        || !issued_fingerprints.insert(issued.certificate_sha256.as_str())
                    {
                        return Err("duplicate issued certificate serial or fingerprint".into());
                    }
                }
                InvitationState::Disabled => {
                    if self.schema_version != DISABLED_STORAGE_VERSION
                        || record.rejected_at_unix.is_some()
                    {
                        return Err("invalid Disabled enrollment state metadata".into());
                    }
                    let pending = record
                        .pending
                        .as_ref()
                        .ok_or("Disabled invitation is missing its request binding")?;
                    let approval = record
                        .approval
                        .as_ref()
                        .ok_or("Disabled invitation is missing its approval binding")?;
                    let issued = record
                        .issued
                        .as_ref()
                        .ok_or("Disabled invitation is missing its certificate binding")?;
                    let disabled = record
                        .disabled
                        .as_ref()
                        .ok_or("Disabled invitation is missing its disable tombstone")?;
                    if !valid_timestamp(disabled.disabled_at_unix)
                        || disabled.disabled_at_unix < issued.issued_at_unix
                        || disabled.disabled_at_unix > self.last_observed_time_unix
                    {
                        return Err("invalid Disabled enrollment timestamp".into());
                    }
                    validate_pending_record(self, record, pending, &mut request_ids)?;
                    validate_approval_binding(
                        record,
                        pending,
                        approval,
                        self.last_observed_time_unix,
                        &mut node_ids,
                    )?;
                    let registry = self
                        .trust_registry
                        .as_ref()
                        .ok_or("unified provisioning state is missing its trust registry")?;
                    validate_issued_binding(
                        record,
                        pending,
                        approval,
                        issued,
                        self.last_observed_time_unix,
                        registry,
                    )?;
                    if registry.nodes.iter().any(|entry| {
                        entry.node_id == issued.node_id
                            || entry
                                .certificate_sha256
                                .iter()
                                .any(|fingerprint| fingerprint == &issued.certificate_sha256)
                    }) {
                        return Err(
                            "Disabled Node identity remains authorized in the trust registry"
                                .into(),
                        );
                    }
                    if !issued_serials.insert(issued.serial_hex.as_str())
                        || !issued_fingerprints.insert(issued.certificate_sha256.as_str())
                    {
                        return Err("duplicate issued certificate serial or fingerprint".into());
                    }
                }
            }
        }
        if let Some(registry) = &self.trust_registry {
            validate_guided_registry_bindings(registry, &self.invitations, &node_ids)?;
        }
        if active > MAX_ACTIVE_INVITATIONS {
            return Err("too many active enrollment invitations".into());
        }
        if pending_count > crate::enrollment_request::MAX_PENDING_ENROLLMENTS {
            return Err("too many Pending enrollment requests".into());
        }
        if total_metadata > MAX_INVITATION_METADATA_BYTES {
            return Err("enrollment invitation metadata exceeds its aggregate limit".into());
        }
        Ok(())
    }

    fn serialized_len(&self) -> Result<usize, String> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|_| "cannot serialize enrollment invitation state")?;
        if bytes.len() > MAX_STATE_FILE_BYTES {
            return Err("serialized enrollment invitation state exceeds 256 KiB".into());
        }
        Ok(bytes.len())
    }
}

fn validate_guided_registry_bindings(
    registry: &identity_config::HubTrustRegistry,
    invitations: &[InvitationRecord],
    approved_node_ids: &BTreeSet<String>,
) -> Result<(), String> {
    for entry in &registry.nodes {
        let matching_issued = invitations.iter().any(|record| {
            matches!(
                record.state,
                InvitationState::Issued | InvitationState::Acknowledged
            ) && record
                .approval
                .as_ref()
                .is_some_and(|approval| approval.node_id == entry.node_id)
                && record.issued.as_ref().is_some_and(|issued| {
                    entry.guided_issued
                        && entry.certificate_sha256.as_slice()
                            == [issued.certificate_sha256.as_str()]
                })
        });
        if entry.guided_issued && !matching_issued {
            return Err("orphan guided Node trust binding".into());
        }
        if approved_node_ids.contains(&entry.node_id) && (!entry.guided_issued || !matching_issued)
        {
            return Err("approved Node ID conflicts with the Hub trust registry".into());
        }
    }
    Ok(())
}

fn validate_pending_record(
    store: &InvitationStore,
    record: &InvitationRecord,
    pending: &PendingEnrollmentBinding,
    request_ids: &mut BTreeSet<String>,
) -> Result<(), String> {
    pending.validate(&store.hub_id, &record.invitation_id, record.created_at_unix)?;
    if pending.first_presented_at_unix > store.last_observed_time_unix
        || !request_ids.insert(pending.request_id.clone())
    {
        return Err("duplicate or future-dated Pending enrollment".into());
    }
    Ok(())
}

fn validate_issued_binding(
    record: &InvitationRecord,
    pending: &PendingEnrollmentBinding,
    approval: &ApprovalBinding,
    issued: &IssuedBinding,
    last_observed_time_unix: i64,
    registry: &identity_config::HubTrustRegistry,
) -> Result<(), String> {
    use x509_parser::prelude::*;

    let der = URL_SAFE_NO_PAD
        .decode(&issued.certificate_der_base64url)
        .map_err(|_| "invalid issued certificate encoding")?;
    if der.is_empty()
        || der.len() > MAX_ISSUED_CERTIFICATE_BYTES
        || URL_SAFE_NO_PAD.encode(&der) != issued.certificate_der_base64url
        || issued.node_id != approval.node_id
        || issued.request_id != pending.request_id
        || issued.csr_sha256 != pending.csr_sha256
        || issued.public_key_sha256 != pending.public_key_sha256
        || issued.begin_request_sha256 != pending.begin_request_sha256
        || !valid_digest(&issued.certificate_sha256)
        || !valid_serial_hex(&issued.serial_hex)
        || !valid_timestamp(issued.not_before_unix)
        || !valid_timestamp(issued.not_after_unix)
        || !valid_timestamp(issued.issued_at_unix)
        || issued.issued_at_unix > last_observed_time_unix
        || issued.issued_at_unix != issued.not_before_unix
        || issued.issued_at_unix >= issued.not_after_unix
        || issued.not_after_unix.saturating_sub(issued.not_before_unix)
            > MAX_CERTIFICATE_VALIDITY_SECONDS
    {
        return Err("invalid issued certificate binding metadata".into());
    }
    let (remaining, certificate) =
        parse_x509_certificate(&der).map_err(|_| "invalid persisted issued certificate")?;
    if !remaining.is_empty()
        || hex_lower(&Sha256::digest(&der)) != issued.certificate_sha256
        || hex_lower(certificate.raw_serial()) != issued.serial_hex
        || certificate.validity().not_before.timestamp() != issued.not_before_unix
        || certificate.validity().not_after.timestamp() != issued.not_after_unix
    {
        return Err("persisted issued certificate digest or metadata mismatch".into());
    }
    let expected_uri = node_uri_san(&approval.node_id);
    let san = certificate
        .subject_alternative_name()
        .map_err(|_| "invalid issued Node URI SAN")?
        .ok_or("issued Node certificate is missing its URI SAN")?;
    if !matches!(san.value.general_names.as_slice(), [GeneralName::URI(uri)] if *uri == expected_uri)
        || certificate
            .basic_constraints()
            .map_err(|_| "invalid issued Node CA constraints")?
            .is_none_or(|extension| {
                extension.value.ca || extension.value.path_len_constraint.is_some()
            })
        || certificate.extensions_map().is_err()
        || certificate.extensions().iter().any(|extension| {
            extension.parsed_extension().error().is_some()
                || (extension.critical
                    && !matches!(
                        extension.parsed_extension(),
                        ParsedExtension::BasicConstraints(_) | ParsedExtension::KeyUsage(_)
                    ))
        })
        || certificate
            .key_usage()
            .map_err(|_| "invalid issued Node key usage")?
            .is_none_or(|extension| extension.value.flags != 1)
        || !certificate
            .extended_key_usage()
            .map_err(|_| "invalid issued Node extended key usage")?
            .is_some_and(|extension| {
                extension.value.client_auth
                    && !extension.value.any
                    && !extension.value.server_auth
                    && !extension.value.code_signing
                    && !extension.value.email_protection
                    && !extension.value.time_stamping
                    && !extension.value.ocsp_signing
                    && extension.value.other.is_empty()
            })
    {
        return Err("issued Node certificate constraints are invalid".into());
    }
    let csr_der = URL_SAFE_NO_PAD
        .decode(&pending.csr_der_base64url)
        .map_err(|_| "invalid persisted Pending CSR encoding")?;
    let csr_spki = crate::enrollment_request::csr_subject_public_key_info(&csr_der)?;
    if certificate.tbs_certificate.subject_pki.raw != csr_spki {
        return Err("issued certificate public key does not match the approved CSR".into());
    }
    match record.state {
        InvitationState::Issued | InvitationState::Acknowledged => {
            let trust_entry = registry
                .nodes
                .iter()
                .find(|entry| entry.node_id == approval.node_id)
                .ok_or("Issued Node is missing its trust binding")?;
            if !trust_entry.guided_issued
                || trust_entry.certificate_sha256.as_slice() != [issued.certificate_sha256.as_str()]
            {
                return Err("Issued certificate and guided trust binding disagree".into());
            }
        }
        InvitationState::Disabled => {
            if registry.nodes.iter().any(|entry| {
                entry.node_id == approval.node_id
                    || entry
                        .certificate_sha256
                        .iter()
                        .any(|fingerprint| fingerprint == &issued.certificate_sha256)
            }) {
                return Err(
                    "Disabled Node identity remains authorized in the trust registry".into(),
                );
            }
        }
        _ => return Err("certificate material exists outside an Issued state".into()),
    }
    Ok(())
}

fn valid_serial_hex(value: &str) -> bool {
    value.len() >= 2
        && value.len() <= 40
        && value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.as_bytes().first().is_some_and(|byte| *byte != b'0')
}

pub(crate) fn node_uri_san(node_id: &str) -> String {
    format!("urn:traceweaver:node:{node_id}")
}

fn validate_approval_binding(
    record: &InvitationRecord,
    pending: &PendingEnrollmentBinding,
    approval: &ApprovalBinding,
    last_observed_time_unix: i64,
    node_ids: &mut BTreeSet<String>,
) -> Result<(), String> {
    if !valid_generated_id(&approval.node_id, "node")
        || !node_ids.insert(approval.node_id.clone())
        || approval.request_id != pending.request_id
        || approval.csr_sha256 != pending.csr_sha256
        || approval.public_key_sha256 != pending.public_key_sha256
        || approval.begin_request_sha256 != pending.begin_request_sha256
        || !valid_digest(&approval.begin_request_sha256)
        || approval.approval_deadline_unix != pending.approval_deadline_unix
        || !valid_timestamp(approval.approved_at_unix)
        || approval.approved_at_unix < pending.first_presented_at_unix
        || approval.approved_at_unix >= approval.approval_deadline_unix
        || approval.approved_at_unix > last_observed_time_unix
        || approval.approval_deadline_unix
            != pending
                .first_presented_at_unix
                .checked_add(crate::enrollment_request::PENDING_ENROLLMENT_LIFETIME_SECONDS)
                .ok_or("invalid approved enrollment deadline")?
        || !matches!(
            record.state,
            InvitationState::Approved
                | InvitationState::Issued
                | InvitationState::Acknowledged
                | InvitationState::Expired
                | InvitationState::Cancelled
                | InvitationState::Disabled
        )
    {
        return Err("invalid or duplicate approval binding".into());
    }
    Ok(())
}

/// Safe request metadata for an operator review; no raw CSR or proof is exposed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEnrollmentView {
    pub request_id: String,
    pub protocol_version: u32,
    pub requested_alias: String,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub first_presented_at_unix: i64,
    pub approval_deadline_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub node_id: String,
    pub request_id: String,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub approved_at_unix: i64,
    pub approval_deadline_unix: i64,
}

/// Safe view returned by list and show. It omits secrets, verifier hashes,
/// private keys, and raw CSR/proof material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationView {
    pub invitation_id: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub state: InvitationState,
    pub display_name: Option<String>,
    pub pending: Option<PendingEnrollmentView>,
    pub approval: Option<ApprovalView>,
    pub rejected_at_unix: Option<i64>,
}

/// Safe result returned only after Issued state is durable and published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedInvitationView {
    pub invitation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub public_key_sha256: String,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Public credential material returned only after proof of the original
/// enrollment key and verification that the canonical request is Issued.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeliveredEnrollmentResult {
    pub protocol_version: u32,
    pub hub_id: String,
    pub invitation_id: String,
    pub request_id: String,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub node_id: String,
    pub certificate_der: Vec<u8>,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Minimal owner-to-listener acknowledgement confirmation. It carries no
/// certificate, key, invitation secret, or arbitrary Node metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentAcknowledgementReceipt {
    pub protocol_version: u32,
    pub request_id: String,
    pub node_id: String,
    pub certificate_sha256: String,
    pub state: InvitationState,
}

pub(crate) struct EnrollmentAcknowledgementProof<'a> {
    pub request_id: &'a str,
    pub node_id: &'a str,
    pub certificate_sha256: &'a str,
    pub nonce: &'a [u8],
    pub proof_signature_der: &'a [u8],
}

/// One-time creation result. The code is zeroized when the result is dropped
/// and is intentionally not `Debug`.
pub struct CreatedInvitation {
    pub invitation_id: String,
    pub code: Zeroizing<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub bootstrap: HubBootstrapView,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubBootstrapView {
    pub hub_id: String,
    pub endpoint: String,
    pub expected_tls_server_name: String,
    pub ca_certificate_sha256: String,
    pub server_spki_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationStorePaths {
    /// Canonical atomic provisioning file; same path as the legacy registry.
    pub provisioning_state: PathBuf,
    /// Pre-v4 invitation sidecar, used only by explicit migration.
    pub invitation_state: PathBuf,
    pub lock_file: PathBuf,
    pub trust_registry: PathBuf,
    pub operator_control_directory: PathBuf,
    pub operator_socket: PathBuf,
}

/// Create a one-use 256-bit Base64URL code. The secret is shown only in this
/// returned creation result; persistent state receives only its SHA-256 hash.
pub fn create_invitation(
    config_path: &Path,
    display_name: Option<&str>,
    now_unix: i64,
) -> Result<CreatedInvitation, String> {
    create_invitation_inner(None, config_path, display_name, now_unix)
}

pub(crate) fn create_invitation_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    display_name: Option<&str>,
    now_unix: i64,
) -> Result<CreatedInvitation, String> {
    create_invitation_inner(Some(owner), config_path, display_name, now_unix)
}

fn create_invitation_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    display_name: Option<&str>,
    now_unix: i64,
) -> Result<CreatedInvitation, String> {
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    if display_name.is_some_and(|name| !valid_display_name(name)) {
        return Err("invalid enrollment invitation display name".into());
    }

    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let store = load_store(&bootstrap, now_unix)?;

    let active_after = active_enrollment_count(&store)?
        .checked_add(1)
        .ok_or("active invitation count overflow")?;
    if active_after > MAX_ACTIVE_INVITATIONS {
        return Err("Hub already has the maximum 16 active invitations".into());
    }
    if store.invitations.len() >= MAX_INVITATION_RECORDS {
        return Err("Hub invitation history is full; records are not evicted automatically".into());
    }
    let mut next = store.clone();
    let expiry = now_unix
        .checked_add(INVITATION_LIFETIME_SECONDS)
        .filter(|value| valid_timestamp(*value))
        .ok_or("invitation expiry timestamp is out of range")?;

    let mut secret_bytes = Zeroizing::new([0u8; SECRET_RANDOM_BYTES]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut secret_bytes[..])
        .map_err(|_| "operating-system random source unavailable")?;
    let code = Zeroizing::new(URL_SAFE_NO_PAD.encode(&secret_bytes[..]));
    if code.len() != 43 {
        return Err("cannot encode enrollment invitation code".into());
    }
    let verifier = hex_lower(&Sha256::digest(&secret_bytes[..]));
    let mut invitation_id = None;
    for _ in 0..8 {
        let mut bytes = [0u8; ID_RANDOM_BYTES];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "operating-system random source unavailable")?;
        let candidate = format!("inv-{}", hex_lower(&bytes));
        if !next
            .invitations
            .iter()
            .any(|record| record.invitation_id == candidate)
        {
            invitation_id = Some(candidate);
            break;
        }
    }
    let invitation_id = invitation_id.ok_or("cannot allocate unique invitation ID")?;
    next.last_observed_time_unix = now_unix;
    next.invitations.push(InvitationRecord {
        invitation_id: invitation_id.clone(),
        verifier_sha256: verifier,
        created_at_unix: now_unix,
        expires_at_unix: expiry,
        state: InvitationState::Created,
        display_name: display_name.map(str::to_owned),
        pending: None,
        approval: None,
        issued: None,
        rejected_at_unix: None,
        disabled: None,
    });
    ensure_aggregate_admission(&bootstrap, &next, active_after)?;
    persist_store(&bootstrap, &next)?;
    Ok(CreatedInvitation {
        invitation_id,
        code,
        created_at_unix: now_unix,
        expires_at_unix: expiry,
        bootstrap: bootstrap.view,
    })
}

pub fn list_invitations(config_path: &Path, now_unix: i64) -> Result<Vec<InvitationView>, String> {
    list_invitations_inner(None, config_path, now_unix)
}

pub(crate) fn list_invitations_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    now_unix: i64,
) -> Result<Vec<InvitationView>, String> {
    list_invitations_inner(Some(owner), config_path, now_unix)
}

fn list_invitations_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    now_unix: i64,
) -> Result<Vec<InvitationView>, String> {
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let store = load_store(&bootstrap, now_unix)?;
    Ok(store.invitations.iter().map(view).collect())
}

pub fn show_invitation(
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    show_invitation_inner(None, config_path, invitation_id, now_unix)
}

pub(crate) fn show_invitation_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    show_invitation_inner(Some(owner), config_path, invitation_id, now_unix)
}

fn show_invitation_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    if !valid_invitation_id(invitation_id) {
        return Err("invalid invitation ID".into());
    }
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let store = load_store(&bootstrap, now_unix)?;
    store
        .invitations
        .iter()
        .find(|record| record.invitation_id == invitation_id)
        .map(view)
        .ok_or("enrollment invitation not found".into())
}

/// Approve exactly the currently Pending request after an operator confirms
/// both its stable request ID and public-key SHA-256 digest. This assigns only
/// a Hub-local Node ID; it does not issue a certificate or mutate trust.
pub fn approve_enrollment(
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    approve_enrollment_inner(
        None,
        config_path,
        invitation_id,
        request_id,
        public_key_sha256,
        now_unix,
    )
}

pub(crate) fn approve_enrollment_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    approve_enrollment_inner(
        Some(owner),
        config_path,
        invitation_id,
        request_id,
        public_key_sha256,
        now_unix,
    )
}

fn approve_enrollment_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    validate_operator_confirmation(invitation_id, request_id, public_key_sha256)?;
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let mut store = load_store(&bootstrap, now_unix)?;
    let index = store
        .invitations
        .iter()
        .position(|record| record.invitation_id == invitation_id)
        .ok_or("enrollment invitation not found")?;
    let record = &store.invitations[index];
    let pending = record
        .pending
        .as_ref()
        .filter(|pending| {
            pending.request_id == request_id && pending.public_key_sha256 == public_key_sha256
        })
        .ok_or("operator confirmation does not match the Pending request")?;

    if record.state == InvitationState::Approved {
        return Ok(view(record));
    }
    if record.state != InvitationState::Pending {
        return Err("only a Pending enrollment request can be approved".into());
    }

    let registry = store
        .trust_registry
        .as_ref()
        .ok_or("unified provisioning state is missing its trust registry")?;
    let trusted_node_ids = registry
        .nodes
        .iter()
        .map(|entry| entry.node_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut node_id = None;
    for _ in 0..16 {
        let candidate = identity_config::generate_node_id()?;
        let used_in_store = store.invitations.iter().any(|existing| {
            existing
                .approval
                .as_ref()
                .is_some_and(|approval| approval.node_id == candidate)
        });
        if !used_in_store && !trusted_node_ids.contains(candidate.as_str()) {
            node_id = Some(candidate);
            break;
        }
    }
    let node_id = node_id.ok_or("cannot allocate a unique Hub Node ID")?;
    let pending = pending.clone();
    let record = &mut store.invitations[index];
    transition(record.state, InvitationState::Approved)?;
    record.state = InvitationState::Approved;
    record.approval = Some(ApprovalBinding {
        node_id,
        request_id: pending.request_id.clone(),
        csr_sha256: pending.csr_sha256.clone(),
        public_key_sha256: pending.public_key_sha256.clone(),
        begin_request_sha256: pending.begin_request_sha256.clone(),
        approved_at_unix: now_unix,
        approval_deadline_unix: pending.approval_deadline_unix,
    });
    let result = view(record);
    let active = active_enrollment_count(&store)?;
    ensure_aggregate_admission(&bootstrap, &store, active)?;
    persist_store(&bootstrap, &store)?;
    Ok(result)
}

/// Commit an exact Approved CSR as Issued, then synchronously publish its trust binding.
/// Exact retries reuse the stored certificate and retry publication without resigning.
#[cfg(test)]
pub(crate) fn issue_enrollment<F>(
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
    ca_passphrase: &str,
    publish_binding: F,
) -> Result<IssuedInvitationView, String>
where
    F: FnMut(&str, &str) -> Result<(), String>,
{
    issue_enrollment_inner(
        None,
        IssueRequestContext {
            config_path,
            invitation_id,
            request_id,
            public_key_sha256,
            now_unix,
        },
        || Ok(Zeroizing::new(ca_passphrase.to_owned())),
        publish_binding,
    )
}

pub(crate) fn issue_enrollment_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
    load_ca_passphrase: impl FnOnce() -> Result<Zeroizing<String>, String>,
) -> Result<IssuedInvitationView, String> {
    issue_enrollment_inner(
        Some(owner),
        IssueRequestContext {
            config_path,
            invitation_id,
            request_id,
            public_key_sha256,
            now_unix,
        },
        load_ca_passphrase,
        |node_id, fingerprint| publish_owner_binding(owner, node_id, fingerprint),
    )
}

/// Return the exact committed result only after proving the original CSR key.
/// The service separately consumes a fresh, listener-local one-use nonce.
pub(crate) fn fetch_issued_result_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    request_id: &str,
    nonce: &[u8],
    proof_signature_der: &[u8],
    now_unix: i64,
) -> Result<DeliveredEnrollmentResult, String> {
    if request_id.len() > 64
        || nonce.len() != crate::enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || proof_signature_der.is_empty()
        || proof_signature_der.len() > crate::enrollment_request::MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid enrollment result request".into());
    }
    let (bootstrap, _lock) = store_access(config_path, Some(owner))?;
    let store = load_store_for_request(&bootstrap, now_unix)?;
    let record = store
        .invitations
        .iter()
        .find(|record| {
            record
                .pending
                .as_ref()
                .is_some_and(|pending| pending.request_id == request_id)
        })
        .ok_or("invalid enrollment result request")?;
    let pending = record
        .pending
        .as_ref()
        .ok_or("invalid enrollment result request")?;
    crate::enrollment_request::verify_result_challenge_proof(
        &store.hub_id,
        &record.invitation_id,
        pending,
        nonce,
        proof_signature_der,
    )?;
    if record.state != InvitationState::Issued {
        return Err("invalid enrollment result request".into());
    }
    let issued = record
        .issued
        .as_ref()
        .ok_or("invalid enrollment result request")?;
    let view = issued_view(record)?;
    // A previous commit may have succeeded while publication failed or the
    // caller timed out. Reconcile the committed entry before releasing DER.
    publish_owner_binding(owner, &view.node_id, &view.certificate_sha256)?;
    let certificate_der = URL_SAFE_NO_PAD
        .decode(&issued.certificate_der_base64url)
        .map_err(|_| "invalid committed enrollment certificate")?;
    Ok(DeliveredEnrollmentResult {
        protocol_version: crate::enrollment_request::ENROLLMENT_PROTOCOL_VERSION,
        hub_id: store.hub_id,
        invitation_id: record.invitation_id.clone(),
        request_id: issued.request_id.clone(),
        csr_sha256: issued.csr_sha256.clone(),
        public_key_sha256: issued.public_key_sha256.clone(),
        node_id: issued.node_id.clone(),
        certificate_der,
        certificate_sha256: issued.certificate_sha256.clone(),
        serial_hex: issued.serial_hex.clone(),
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
    })
}

/// Verify the exact installed-result proof, then durably commit Issued →
/// Acknowledged through the running Hub's exclusive provisioning owner.
/// An exact retry with a fresh acknowledgement challenge remains successful.
pub(crate) fn acknowledge_enrollment_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    proof: EnrollmentAcknowledgementProof<'_>,
    now_unix: i64,
) -> Result<EnrollmentAcknowledgementReceipt, String> {
    let EnrollmentAcknowledgementProof {
        request_id,
        node_id,
        certificate_sha256,
        nonce,
        proof_signature_der,
    } = proof;
    if request_id.len() > 64
        || !crate::enrollment_request::valid_request_id(request_id)
        || !identity_config::valid_generated_node_id(node_id)
        || !valid_digest(certificate_sha256)
        || nonce.len() != crate::enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || proof_signature_der.is_empty()
        || proof_signature_der.len() > crate::enrollment_request::MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid enrollment acknowledgement request".into());
    }
    let (bootstrap, _lock) = store_access(config_path, Some(owner))?;
    let mut store = load_store(&bootstrap, now_unix)?;
    let index = store
        .invitations
        .iter()
        .position(|record| {
            record
                .pending
                .as_ref()
                .is_some_and(|pending| pending.request_id == request_id)
        })
        .ok_or("invalid enrollment acknowledgement request")?;
    let record = &store.invitations[index];
    let pending = record
        .pending
        .as_ref()
        .ok_or("invalid enrollment acknowledgement request")?;
    // Verify possession against the public fields supplied by the caller
    // before checking durable result eligibility or comparing those fields to
    // the committed result. TLS maps all failures to one external denial.
    crate::enrollment_request::verify_acknowledgement_challenge_proof(
        &store.hub_id,
        &record.invitation_id,
        pending,
        node_id,
        certificate_sha256,
        nonce,
        proof_signature_der,
    )?;
    if !matches!(
        record.state,
        InvitationState::Issued | InvitationState::Acknowledged
    ) {
        return Err("invalid enrollment acknowledgement request".into());
    }
    let issued = record
        .issued
        .as_ref()
        .ok_or("invalid enrollment acknowledgement request")?;
    if issued.request_id != request_id
        || issued.node_id != node_id
        || issued.certificate_sha256 != certificate_sha256
        || record
            .approval
            .as_ref()
            .is_none_or(|approval| approval.node_id != issued.node_id)
    {
        return Err("invalid enrollment acknowledgement request".into());
    }
    // Reconcile the pre-existing Issued authorization binding only. This does
    // not add or change a durable trust entry.
    publish_owner_binding(owner, &issued.node_id, &issued.certificate_sha256)?;
    let receipt = EnrollmentAcknowledgementReceipt {
        protocol_version: crate::enrollment_request::ENROLLMENT_PROTOCOL_VERSION,
        request_id: issued.request_id.clone(),
        node_id: issued.node_id.clone(),
        certificate_sha256: issued.certificate_sha256.clone(),
        state: InvitationState::Acknowledged,
    };

    if record.state == InvitationState::Issued {
        let record = &mut store.invitations[index];
        transition(record.state, InvitationState::Acknowledged)?;
        record.state = InvitationState::Acknowledged;
        persist_store(&bootstrap, &store)?;
    }
    Ok(receipt)
}

struct IssueRequestContext<'a> {
    config_path: &'a Path,
    invitation_id: &'a str,
    request_id: &'a str,
    public_key_sha256: &'a str,
    now_unix: i64,
}

fn issue_enrollment_inner<L, F>(
    owner: Option<&HubProvisioningOwner>,
    request: IssueRequestContext<'_>,
    load_ca_passphrase: L,
    mut publish_binding: F,
) -> Result<IssuedInvitationView, String>
where
    L: FnOnce() -> Result<Zeroizing<String>, String>,
    F: FnMut(&str, &str) -> Result<(), String>,
{
    let IssueRequestContext {
        config_path,
        invitation_id,
        request_id,
        public_key_sha256,
        now_unix,
    } = request;
    validate_operator_confirmation(invitation_id, request_id, public_key_sha256)?;
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let mut store = load_store(&bootstrap, now_unix)?;
    let index = store
        .invitations
        .iter()
        .position(|record| record.invitation_id == invitation_id)
        .ok_or("enrollment invitation not found")?;
    let record = &store.invitations[index];
    let pending = record
        .pending
        .as_ref()
        .filter(|pending| {
            pending.request_id == request_id && pending.public_key_sha256 == public_key_sha256
        })
        .ok_or("operator confirmation does not match the Approved request")?;
    let approval = record
        .approval
        .as_ref()
        .filter(|approval| {
            approval.request_id == request_id
                && approval.public_key_sha256 == public_key_sha256
                && approval.csr_sha256 == pending.csr_sha256
                && approval.begin_request_sha256 == pending.begin_request_sha256
        })
        .ok_or("Approved request binding is invalid")?;
    if record.state == InvitationState::Issued {
        let result = issued_view(record)?;
        publish_binding(&result.node_id, &result.certificate_sha256)?;
        return Ok(result);
    }
    if record.state != InvitationState::Approved {
        return Err("only an Approved enrollment request can be issued".into());
    }
    let csr_der = URL_SAFE_NO_PAD
        .decode(&pending.csr_der_base64url)
        .map_err(|_| "invalid Approved CSR encoding")?;
    let ca_passphrase = load_ca_passphrase()?;
    let certificate = crate::managed_pki::sign_enrollment_certificate(
        config_path,
        &csr_der,
        &approval.public_key_sha256,
        &approval.node_id,
        now_unix,
        ca_passphrase.as_str(),
    )?;
    if store.invitations.iter().any(|existing| {
        existing
            .issued
            .as_ref()
            .is_some_and(|issued| issued.serial_hex == certificate.serial_hex)
    }) {
        return Err("managed CA generated a duplicate certificate serial".into());
    }
    let registry = store
        .trust_registry
        .as_mut()
        .ok_or("unified provisioning state is missing its trust registry")?;
    if registry.nodes.iter().any(|entry| {
        entry.node_id == approval.node_id
            || entry
                .certificate_sha256
                .iter()
                .any(|fingerprint| fingerprint == &certificate.certificate_sha256)
    }) {
        return Err("Issued Node identity conflicts with existing trust state".into());
    }
    registry.nodes.push(identity_config::HubTrustEntry {
        node_id: approval.node_id.clone(),
        certificate_sha256: vec![certificate.certificate_sha256.clone()],
        guided_issued: true,
    });
    registry.validate()?;
    let issued_binding = IssuedBinding {
        node_id: approval.node_id.clone(),
        request_id: pending.request_id.clone(),
        csr_sha256: pending.csr_sha256.clone(),
        public_key_sha256: pending.public_key_sha256.clone(),
        begin_request_sha256: pending.begin_request_sha256.clone(),
        certificate_der_base64url: URL_SAFE_NO_PAD.encode(&certificate.der),
        certificate_sha256: certificate.certificate_sha256.clone(),
        serial_hex: certificate.serial_hex.clone(),
        not_before_unix: certificate.not_before_unix,
        not_after_unix: certificate.not_after_unix,
        issued_at_unix: now_unix,
    };
    let record = &mut store.invitations[index];
    transition(record.state, InvitationState::Issued)?;
    record.state = InvitationState::Issued;
    record.issued = Some(issued_binding);
    persist_store(&bootstrap, &store)?;
    let result = issued_view(&store.invitations[index])?;
    publish_binding(&result.node_id, &result.certificate_sha256)?;
    Ok(result)
}

/// Reject exactly the currently Pending request. Exact repeated rejects are
/// idempotent; rejected requests cannot be reactivated or approved.
pub fn reject_enrollment(
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    reject_enrollment_inner(
        None,
        config_path,
        invitation_id,
        request_id,
        public_key_sha256,
        now_unix,
    )
}

pub(crate) fn reject_enrollment_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    reject_enrollment_inner(
        Some(owner),
        config_path,
        invitation_id,
        request_id,
        public_key_sha256,
        now_unix,
    )
}

fn reject_enrollment_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    validate_operator_confirmation(invitation_id, request_id, public_key_sha256)?;
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let mut store = load_store(&bootstrap, now_unix)?;
    let record = store
        .invitations
        .iter_mut()
        .find(|record| record.invitation_id == invitation_id)
        .ok_or("enrollment invitation not found")?;
    let pending = record
        .pending
        .as_ref()
        .filter(|pending| {
            pending.request_id == request_id && pending.public_key_sha256 == public_key_sha256
        })
        .ok_or("operator confirmation does not match the Pending request")?;
    if record.state == InvitationState::Rejected {
        return Ok(view(record));
    }
    if record.state != InvitationState::Pending {
        return Err("only a Pending enrollment request can be rejected".into());
    }
    let rejected_at_unix = now_unix.max(pending.first_presented_at_unix);
    transition(record.state, InvitationState::Rejected)?;
    record.state = InvitationState::Rejected;
    record.rejected_at_unix = Some(rejected_at_unix);
    let result = view(record);
    persist_store(&bootstrap, &store)?;
    Ok(result)
}

fn validate_operator_confirmation(
    invitation_id: &str,
    request_id: &str,
    public_key_sha256: &str,
) -> Result<(), String> {
    if !valid_invitation_id(invitation_id)
        || !crate::enrollment_request::valid_request_id(request_id)
        || !valid_digest(public_key_sha256)
    {
        return Err("invalid enrollment operator confirmation".into());
    }
    Ok(())
}

pub fn cancel_invitation(
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    cancel_invitation_inner(None, config_path, invitation_id, now_unix)
}

pub(crate) fn cancel_invitation_owned(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    cancel_invitation_inner(Some(owner), config_path, invitation_id, now_unix)
}

fn cancel_invitation_inner(
    owner: Option<&HubProvisioningOwner>,
    config_path: &Path,
    invitation_id: &str,
    now_unix: i64,
) -> Result<InvitationView, String> {
    if !valid_invitation_id(invitation_id) {
        return Err("invalid invitation ID".into());
    }
    let (bootstrap, _lock) = store_access(config_path, owner)?;
    let mut store = load_store(&bootstrap, now_unix)?;
    let record = store
        .invitations
        .iter_mut()
        .find(|record| record.invitation_id == invitation_id)
        .ok_or("enrollment invitation not found")?;
    match record.state {
        InvitationState::Cancelled => return Ok(view(record)),
        InvitationState::Created | InvitationState::Pending | InvitationState::Approved => {
            transition(record.state, InvitationState::Cancelled)?
        }
        _ => return Err("only an active invitation can be cancelled".into()),
    }
    record.state = InvitationState::Cancelled;
    let result = view(record);
    persist_store(&bootstrap, &store)?;
    Ok(result)
}

/// Evaluate an exact Base64URL invitation code against a persisted SHA-256
/// verifier. This helper is intentionally transport-independent for later use.
pub fn verify_secret(verifier_sha256: &str, code: &str) -> bool {
    if !valid_digest(verifier_sha256) || code.len() != 43 {
        return false;
    }
    if !code
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return false;
    }
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(code) else {
        return false;
    };
    let decoded = Zeroizing::new(decoded);
    if decoded.len() != SECRET_RANDOM_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != code {
        return false;
    }
    let expected = match decode_lower_hex::<VERIFIER_BYTES>(verifier_sha256) {
        Some(value) => value,
        None => return false,
    };
    let actual = Sha256::digest(&decoded);
    bool::from(expected.ct_eq(actual.as_slice()))
}

fn merge_legacy_provisioning_state(
    hub_id: &str,
    trust_registry_path: &Path,
    registry: identity_config::HubTrustRegistry,
    legacy_store: Option<InvitationStore>,
    now_unix: i64,
) -> Result<InvitationStore, String> {
    registry.validate()?;
    let rollback = legacy_store
        .as_ref()
        .is_some_and(|store| now_unix < store.last_observed_time_unix);
    let store = match legacy_store {
        Some(mut store) => {
            if store.schema_version >= STORAGE_VERSION {
                return Err(
                    "legacy invitation sidecar has an unsupported combined-state version".into(),
                );
            }
            validate_binding(&store, hub_id, trust_registry_path)?;
            if store.trust_registry.is_some() {
                return Err("legacy invitation sidecar unexpectedly contains trust data".into());
            }
            store.schema_version = STORAGE_VERSION;
            if !rollback {
                store.last_observed_time_unix = now_unix.max(store.last_observed_time_unix);
            }
            store.trust_registry = Some(registry);
            if rollback {
                for record in &mut store.invitations {
                    if matches!(
                        record.state,
                        InvitationState::Created
                            | InvitationState::Pending
                            | InvitationState::Approved
                    ) {
                        transition(record.state, InvitationState::Expired)?;
                        record.state = InvitationState::Expired;
                    }
                }
            }
            store
        }
        None => {
            let mut store = InvitationStore::empty(hub_id, trust_registry_path, now_unix)?;
            store.trust_registry = Some(registry);
            store
        }
    };
    let trusted_ids = store
        .trust_registry
        .as_ref()
        .ok_or("unified provisioning state is missing its trust registry")?
        .nodes
        .iter()
        .map(|entry| entry.node_id.as_str())
        .collect::<BTreeSet<_>>();
    if store.invitations.iter().any(|record| {
        record
            .approval
            .as_ref()
            .is_some_and(|approval| trusted_ids.contains(approval.node_id.as_str()))
    }) {
        return Err("legacy trust and enrollment records contain a Node ID collision".into());
    }
    store.validate()?;
    store.serialized_len()?;
    Ok(store)
}

/// Explicitly migrate a validated legacy trust registry and optional
/// invitation sidecar into the canonical, single-file provisioning state.
pub fn migrate_provisioning_state(config_path: &Path, now_unix: i64) -> Result<(), String> {
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
    let _lock = InvitationFileLock::acquire(&bootstrap.paths.lock_file)?;
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
    let (_, _, rollback) = read_or_migrate_provisioning_state(&bootstrap, now_unix)?;
    if rollback {
        return Err(
            "Hub wall clock moved backward; active invitations were expired during migration"
                .into(),
        );
    }
    Ok(())
}

/// Read the sole authoritative provisioning file. A legacy trust registry is
/// upgraded only after both it and the optional legacy sidecar validate; the
/// merged replacement is then committed atomically at the canonical path.
/// Once the canonical file is v4, the sidecar is deliberately never consulted.
fn read_or_migrate_provisioning_state(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    now_unix: i64,
) -> Result<(InvitationStore, bool, bool), String> {
    let raw: serde_json::Value = identity_config::read_bounded_json(
        &bootstrap.paths.provisioning_state,
        "Hub provisioning state",
    )?;
    if raw.get("hub_id").is_some() {
        let store: InvitationStore =
            serde_json::from_value(raw).map_err(|_| "invalid Hub provisioning state")?;
        validate_binding(
            &store,
            &bootstrap.view.hub_id,
            &bootstrap.paths.provisioning_state,
        )?;
        if !matches!(
            store.schema_version,
            STORAGE_VERSION | DISABLED_STORAGE_VERSION
        ) || store.trust_registry.is_none()
        {
            return Err("Hub provisioning state is not a valid completed migration".into());
        }
        return Ok((store, false, false));
    }

    let registry: identity_config::HubTrustRegistry =
        serde_json::from_value(raw).map_err(|_| "invalid legacy Hub trust registry")?;
    registry.validate()?;
    let legacy_store = match fs::symlink_metadata(&bootstrap.paths.invitation_state) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("cannot inspect legacy enrollment invitation state".into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err("legacy enrollment invitation state must be a regular file".into());
        }
        Ok(_) => Some(identity_config::read_bounded_json::<InvitationStore>(
            &bootstrap.paths.invitation_state,
            "legacy enrollment invitation state",
        )?),
    };
    let rollback = legacy_store
        .as_ref()
        .is_some_and(|store| now_unix < store.last_observed_time_unix);
    let merged = merge_legacy_provisioning_state(
        &bootstrap.view.hub_id,
        &bootstrap.paths.provisioning_state,
        registry,
        legacy_store,
        now_unix,
    )?;
    identity_config::write_replace_atomic(&bootstrap.paths.provisioning_state, &merged)?;
    Ok((merged, true, rollback))
}

pub(crate) fn initial_provisioning_state_bytes(
    hub_id: &str,
    trust_registry_path: &Path,
    now_unix: i64,
) -> Result<Vec<u8>, String> {
    let store = InvitationStore::empty(hub_id, trust_registry_path, now_unix)?;
    let bytes = serde_json::to_vec_pretty(&store)
        .map_err(|_| "cannot serialize initial Hub provisioning state")?;
    if bytes.len() > MAX_STATE_FILE_BYTES {
        return Err("initial Hub provisioning state exceeds its size limit".into());
    }
    Ok(bytes)
}

fn load_store(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    now_unix: i64,
) -> Result<InvitationStore, String> {
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let (mut store, _migrated, migration_rollback) =
        read_or_migrate_provisioning_state(bootstrap, now_unix)?;

    let rollback = migration_rollback || now_unix < store.last_observed_time_unix;
    let mut changed = false;
    if rollback {
        for record in &mut store.invitations {
            if matches!(
                record.state,
                InvitationState::Created | InvitationState::Pending | InvitationState::Approved
            ) {
                transition(record.state, InvitationState::Expired)?;
                record.state = InvitationState::Expired;
                changed = true;
            }
        }
    } else {
        if now_unix > store.last_observed_time_unix {
            store.last_observed_time_unix = now_unix;
            changed = true;
        }
        for record in &mut store.invitations {
            let expired = match record.state {
                InvitationState::Created => now_unix >= record.expires_at_unix,
                InvitationState::Pending | InvitationState::Approved => record
                    .pending
                    .as_ref()
                    .is_some_and(|pending| now_unix >= pending.approval_deadline_unix),
                _ => false,
            };
            if expired {
                transition(record.state, InvitationState::Expired)?;
                record.state = InvitationState::Expired;
                changed = true;
            }
        }
    }
    if changed {
        persist_store(bootstrap, &store)?;
    }
    if rollback {
        return Err("Hub wall clock moved backward; active invitations expired and enrollment is unavailable until time catches up".into());
    }
    let active = active_enrollment_count(&store)?;
    ensure_aggregate_admission(bootstrap, &store, active)?;
    Ok(store)
}
pub(crate) fn load_store_for_request(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    now_unix: i64,
) -> Result<InvitationStore, String> {
    load_store(bootstrap, now_unix)
}

pub(crate) fn persist_store_for_request(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    store: &InvitationStore,
) -> Result<(), String> {
    persist_store(bootstrap, store)
}

pub(crate) fn ensure_request_admission(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    store: &InvitationStore,
    active: usize,
) -> Result<(), String> {
    ensure_aggregate_admission(bootstrap, store, active)
}

pub(crate) fn active_enrollment_count(store: &InvitationStore) -> Result<usize, String> {
    store.validate()?;
    Ok(store
        .invitations
        .iter()
        .filter(|record| {
            matches!(
                record.state,
                InvitationState::Created | InvitationState::Pending | InvitationState::Approved
            )
        })
        .count())
}

fn persist_store(
    bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    store: &InvitationStore,
) -> Result<(), String> {
    validate_binding(
        store,
        &bootstrap.view.hub_id,
        &bootstrap.paths.provisioning_state,
    )?;
    if !matches!(
        store.schema_version,
        STORAGE_VERSION | DISABLED_STORAGE_VERSION
    ) || store.trust_registry.is_none()
    {
        return Err("refusing to persist non-unified Hub provisioning state".into());
    }
    store.serialized_len()?;
    identity_config::write_replace_atomic(&bootstrap.paths.provisioning_state, store)
}

fn ensure_aggregate_admission(
    _bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    store: &InvitationStore,
    active: usize,
) -> Result<(), String> {
    let registry = store
        .trust_registry
        .as_ref()
        .ok_or("unified provisioning state is missing its trust registry")?;
    let fingerprint_count = registry
        .nodes
        .iter()
        .map(|entry| entry.certificate_sha256.len())
        .sum::<usize>();
    let trusted_node_ids = registry
        .nodes
        .iter()
        .map(|entry| entry.node_id.as_str())
        .collect::<BTreeSet<_>>();
    if store.invitations.iter().any(|record| {
        !matches!(
            record.state,
            InvitationState::Issued | InvitationState::Acknowledged
        ) && record
            .approval
            .as_ref()
            .is_some_and(|approval| trusted_node_ids.contains(approval.node_id.as_str()))
    }) {
        return Err("approved enrollment Node ID conflicts with the Hub trust registry".into());
    }
    if active > 0
        && (registry.nodes.len() >= MAX_REGISTRY_ENTRIES
            || fingerprint_count >= MAX_REGISTRY_FINGERPRINTS)
    {
        return Err("Hub trust registry has no capacity reserved for a future enrollment".into());
    }
    let provisioning_bytes = store.serialized_len()?;
    let reserved = active
        .checked_mul(FUTURE_ISSUANCE_RESERVATION_BYTES)
        .ok_or("future enrollment reservation size overflow")?;
    let total = provisioning_bytes
        .checked_add(reserved)
        .ok_or("aggregate Hub state size overflow")?;
    if total > MAX_STATE_FILE_BYTES {
        return Err(
            "aggregate Hub state cannot reserve bounded future certificate and trust data".into(),
        );
    }
    Ok(())
}

fn validate_binding(
    store: &InvitationStore,
    hub_id: &str,
    trust_path: &Path,
) -> Result<(), String> {
    store.validate()?;
    if store.hub_id != hub_id || store.trust_registry_path != trust_path {
        return Err(
            "enrollment invitation state is bound to a different Hub or trust registry".into(),
        );
    }
    Ok(())
}

fn view(record: &InvitationRecord) -> InvitationView {
    InvitationView {
        invitation_id: record.invitation_id.clone(),
        created_at_unix: record.created_at_unix,
        expires_at_unix: record.expires_at_unix,
        state: record.state,
        display_name: record.display_name.clone(),
        pending: record
            .pending
            .as_ref()
            .map(|pending| PendingEnrollmentView {
                request_id: pending.request_id.clone(),
                protocol_version: pending.protocol_version,
                requested_alias: pending.requested_alias.clone(),
                csr_sha256: pending.csr_sha256.clone(),
                public_key_sha256: pending.public_key_sha256.clone(),
                first_presented_at_unix: pending.first_presented_at_unix,
                approval_deadline_unix: pending.approval_deadline_unix,
            }),
        approval: record.approval.as_ref().map(|approval| ApprovalView {
            node_id: approval.node_id.clone(),
            request_id: approval.request_id.clone(),
            csr_sha256: approval.csr_sha256.clone(),
            public_key_sha256: approval.public_key_sha256.clone(),
            approved_at_unix: approval.approved_at_unix,
            approval_deadline_unix: approval.approval_deadline_unix,
        }),
        rejected_at_unix: record.rejected_at_unix,
    }
}

fn issued_view(record: &InvitationRecord) -> Result<IssuedInvitationView, String> {
    if record.state != InvitationState::Issued {
        return Err("enrollment invitation is not Issued".into());
    }
    let approval = record.approval.as_ref().ok_or("missing approval binding")?;
    let issued = record
        .issued
        .as_ref()
        .ok_or("missing Issued certificate binding")?;
    if approval.node_id != issued.node_id {
        return Err("Issued Node ID does not match its approval binding".into());
    }
    Ok(IssuedInvitationView {
        invitation_id: record.invitation_id.clone(),
        request_id: issued.request_id.clone(),
        node_id: issued.node_id.clone(),
        public_key_sha256: issued.public_key_sha256.clone(),
        certificate_sha256: issued.certificate_sha256.clone(),
        serial_hex: issued.serial_hex.clone(),
        not_before_unix: issued.not_before_unix,
        not_after_unix: issued.not_after_unix,
    })
}

fn valid_display_name(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_DISPLAY_NAME_BYTES
        && !value.chars().any(char::is_control)
}

fn valid_timestamp(value: i64) -> bool {
    (0..=MAX_UNIX_TIMESTAMP).contains(&value)
}

fn valid_invitation_id(value: &str) -> bool {
    value.len() == 36
        && value.starts_with("inv-")
        && value[4..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_generated_id(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(&format!("{prefix}-"))
        .is_some_and(|suffix| {
            suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn hex_lower(value: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn decode_lower_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut output = [0u8; N];
    let bytes = value.as_bytes();
    for (index, output_byte) in output.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *output_byte = (high << 4) | low;
    }
    Some(output)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

/// Validate a present optional sidecar during managed Hub inspection. Older
/// initialized Hubs without this pre-issuance sidecar remain readable.
pub(crate) fn validate_optional_store(
    path: &Path,
    hub_id: &str,
    trust_registry_path: &Path,
) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect enrollment invitation state".into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err("enrollment invitation state must be a regular file, not a symlink".into())
        }
        Ok(metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err("enrollment invitation state permissions are too broad".into());
                }
            }
            let store: InvitationStore =
                identity_config::read_bounded_json(path, "enrollment invitation state")?;
            validate_binding(&store, hub_id, trust_registry_path)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeDisablePreview {
    pub hub_id: String,
    pub node_id: String,
    pub certificate_sha256: String,
    pub store_sha256: String,
    pub bundle_root: String,
    pub history_sha256: String,
    pub confirmation_sha256: String,
}

struct NodeDisableSnapshot {
    bootstrap: crate::managed_pki::EnrollmentBootstrapInfo,
    _lock: Option<InvitationFileLock>,
    store: InvitationStore,
    preview: NodeDisablePreview,
}

/// Preview a stopped-Hub disable using an explicit managed Hub configuration.
/// The only persistent side effect can be creation of the provisioning lock
/// file; canonical provisioning, Run, delivery and bundle files remain read-only.
pub fn preview_node_disable(
    config_path: &Path,
    node_id: &str,
    bundle_root: Option<&Path>,
) -> Result<NodeDisablePreview, String> {
    Ok(read_node_disable_snapshot(config_path, node_id, bundle_root)?.preview)
}

/// Disable one guided Node while preserving its issued certificate and all
/// enrollment history. The confirmation token binds Hub ID, Node ID, exact
/// certificate fingerprint and the exact canonical provisioning bytes.
pub fn disable_node(
    config_path: &Path,
    node_id: &str,
    bundle_root: Option<&Path>,
    confirmation_sha256: &str,
) -> Result<NodeDisablePreview, String> {
    let snapshot = read_node_disable_snapshot(config_path, node_id, bundle_root)?;
    if confirmation_sha256 != snapshot.preview.confirmation_sha256 {
        return Err("disable confirmation does not match the current preview".into());
    }
    let NodeDisableSnapshot {
        bootstrap,
        _lock,
        mut store,
        preview,
    } = snapshot;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Hub clock is before Unix epoch")?
        .as_secs()
        .try_into()
        .map_err(|_| "Hub clock is outside the supported range")?;
    if !valid_timestamp(now) || now < store.last_observed_time_unix {
        return Err("Hub clock moved backward or is outside the supported range".into());
    }
    let registry = store
        .trust_registry
        .as_mut()
        .ok_or("unified provisioning state is missing its trust registry")?;
    registry.nodes.retain(|entry| {
        entry.node_id != preview.node_id
            && !entry
                .certificate_sha256
                .iter()
                .any(|fingerprint| fingerprint == &preview.certificate_sha256)
    });
    let record = store
        .invitations
        .iter_mut()
        .find(|record| {
            matches!(
                record.state,
                InvitationState::Issued | InvitationState::Acknowledged
            ) && record
                .approval
                .as_ref()
                .is_some_and(|approval| approval.node_id == preview.node_id)
        })
        .ok_or("selected guided Node invitation changed during disable")?;
    transition(record.state, InvitationState::Disabled)?;
    record.state = InvitationState::Disabled;
    record.disabled = Some(DisabledBinding {
        disabled_at_unix: now,
        reason: NodeDisableReason::OwnerRequested,
    });
    store.schema_version = DISABLED_STORAGE_VERSION;
    store.last_observed_time_unix = now;
    store.validate()?;
    persist_store(&bootstrap, &store)?;
    Ok(preview)
}

fn read_node_disable_snapshot(
    config_path: &Path,
    node_id: &str,
    bundle_root: Option<&Path>,
) -> Result<NodeDisableSnapshot, String> {
    if !identity_config::valid_generated_node_id(node_id) {
        return Err("disable requires one exact valid Node ID".into());
    }
    let (bootstrap, lock) = store_access(config_path, None)?;
    let bytes = identity_config::read_bounded_bytes(
        &bootstrap.paths.provisioning_state,
        "Hub provisioning state",
    )?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid Hub provisioning state JSON")?;
    if value.get("hub_id").is_none() {
        return Err("legacy trust state requires explicit provisioning migration first".into());
    }
    let store: InvitationStore =
        serde_json::from_slice(&bytes).map_err(|_| "invalid Hub provisioning state")?;
    validate_binding(
        &store,
        &bootstrap.view.hub_id,
        &bootstrap.paths.provisioning_state,
    )?;
    if !matches!(
        store.schema_version,
        STORAGE_VERSION | DISABLED_STORAGE_VERSION
    ) || store.trust_registry.is_none()
    {
        return Err("unsupported or incomplete Hub provisioning state".into());
    }
    store.validate()?;
    store.serialized_len()?;
    let (_record, issued) = selected_guided_node_record(&store, node_id)?;
    let fingerprint = issued.certificate_sha256.clone();
    let store_sha256 = hex_lower(&Sha256::digest(bytes.as_slice()));
    let hub_config = crate::managed_pki::inspect_hub_init(config_path)?
        .ok_or("managed Hub is not initialized")?;
    let requested_root = bundle_root
        .or(hub_config.bundle_root.as_deref())
        .ok_or("an existing --bundle-root is required to inspect selected-Node Run history")?;
    let requested_metadata = std::fs::symlink_metadata(requested_root)
        .map_err(|_| "cannot inspect configured Hub bundle root")?;
    if requested_metadata.file_type().is_symlink() || !requested_metadata.is_dir() {
        return Err("Hub bundle root must be an existing real directory".into());
    }
    let canonical_root = requested_root
        .canonicalize()
        .map_err(|_| "cannot resolve configured Hub bundle root")?;
    let history_sha256 = crate::validate_node_history_for_disable(
        &bootstrap
            .paths
            .operator_control_directory
            .join("run-control.json"),
        &canonical_root,
        &bootstrap.view.hub_id,
        node_id,
    )?;
    let root_identity = canonical_root
        .to_str()
        .ok_or("Hub bundle root path is not valid UTF-8")?
        .to_owned();
    let confirmation_sha256 = node_disable_confirmation(
        &bootstrap.view.hub_id,
        node_id,
        &fingerprint,
        &root_identity,
        &history_sha256,
        &bytes,
    );
    let preview = NodeDisablePreview {
        hub_id: bootstrap.view.hub_id.clone(),
        node_id: node_id.to_owned(),
        certificate_sha256: fingerprint,
        store_sha256,
        bundle_root: root_identity,
        history_sha256,
        confirmation_sha256,
    };
    Ok(NodeDisableSnapshot {
        bootstrap,
        _lock: lock,
        store,
        preview,
    })
}

fn selected_guided_node_record<'a>(
    store: &'a InvitationStore,
    node_id: &str,
) -> Result<(&'a InvitationRecord, &'a IssuedBinding), String> {
    let registry = store
        .trust_registry
        .as_ref()
        .ok_or("unified provisioning state is missing its trust registry")?;
    let entry = registry
        .nodes
        .iter()
        .find(|entry| entry.node_id == node_id)
        .ok_or("selected Node is not currently trusted")?;
    if !entry.guided_issued {
        return Err("manual trust entries are not supported by guided Node disable".into());
    }
    let mut matches = store.invitations.iter().filter(|record| {
        matches!(
            record.state,
            InvitationState::Issued | InvitationState::Acknowledged
        ) && record
            .approval
            .as_ref()
            .is_some_and(|approval| approval.node_id == node_id)
    });
    let record = matches
        .next()
        .ok_or("selected guided Node has no active issued enrollment history")?;
    if matches.next().is_some() {
        return Err("selected guided Node has ambiguous enrollment history".into());
    }
    let issued = record
        .issued
        .as_ref()
        .ok_or("selected guided Node is missing its issued certificate")?;
    if issued.node_id != node_id
        || !entry.guided_issued
        || entry.certificate_sha256.as_slice() != [issued.certificate_sha256.as_str()]
        || registry.nodes.iter().any(|candidate| {
            candidate.node_id != node_id
                && candidate
                    .certificate_sha256
                    .iter()
                    .any(|fingerprint| fingerprint == &issued.certificate_sha256)
        })
    {
        return Err("selected certificate does not exactly match its guided trust binding".into());
    }
    Ok((record, issued))
}

fn node_disable_confirmation(
    hub_id: &str,
    node_id: &str,
    certificate_sha256: &str,
    bundle_root: &str,
    history_sha256: &str,
    canonical_bytes: &[u8],
) -> String {
    let mut hash = Sha256::new();
    hash.update(b"TraceWeaver stopped-Hub Node disable v1\0");
    for value in [
        hub_id.as_bytes(),
        node_id.as_bytes(),
        certificate_sha256.as_bytes(),
        bundle_root.as_bytes(),
        history_sha256.as_bytes(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    hash.update((canonical_bytes.len() as u64).to_be_bytes());
    hash.update(canonical_bytes);
    hex_lower(&hash.finalize())
}

pub(crate) struct InvitationFileLock {
    file: File,
    #[cfg(windows)]
    overlapped: Box<Overlapped>,
}

impl InvitationFileLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err("enrollment lock must be a regular file, not a symlink".into());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot inspect enrollment lock".into()),
            _ => {}
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        let file = options
            .open(path)
            .map_err(|_| "cannot open enrollment lock")?;
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect enrollment lock")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("enrollment lock must be a regular file, not a symlink".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("enrollment lock permissions are too broad".into());
            }
            let result = unsafe {
                libc::flock(
                    std::os::fd::AsRawFd::as_raw_fd(&file),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            };
            if result != 0 {
                return Err("enrollment state is locked by another process".into());
            }
        }
        #[cfg(windows)]
        let overlapped = {
            use std::os::windows::io::AsRawHandle;
            let mut overlapped = Box::new(Overlapped::default());
            let locked = unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut *overlapped,
                )
            };
            if locked == 0 {
                return Err("enrollment state is locked by another process".into());
            }
            overlapped
        };
        Ok(Self {
            file,
            #[cfg(windows)]
            overlapped,
        })
    }
}

impl Drop for InvitationFileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.file), libc::LOCK_UN);
        }
        #[cfg(windows)]
        unsafe {
            use std::os::windows::io::AsRawHandle;
            let _ = UnlockFileEx(self.file.as_raw_handle(), 0, 1, 0, &mut *self.overlapped);
        }
    }
}

#[cfg(windows)]
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: *mut std::ffi::c_void,
}

#[cfg(windows)]
impl Default for Overlapped {
    fn default() -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: std::ptr::null_mut(),
        }
    }
}

#[cfg(windows)]
const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
#[cfg(windows)]
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LockFileEx(
        file: std::os::windows::io::RawHandle,
        flags: u32,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn UnlockFileEx(
        file: std::os::windows::io::RawHandle,
        reserved: u32,
        bytes_low: u32,
        bytes_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
}

pub(crate) struct HubProvisioningOwner {
    config_path: PathBuf,
    paths: InvitationStorePaths,
    hub_id: String,
    _lock: InvitationFileLock,
    live_bindings: crate::LiveNodeAuthBindings,
    operation_lock: std::sync::Mutex<()>,
    managed_delivery_writer: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub(crate) struct ManagedDeliveryWriterLease {
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for ManagedDeliveryWriterLease {
    fn drop(&mut self) {
        self.active
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl HubProvisioningOwner {
    #[cfg(test)]
    pub(crate) fn acquire(config_path: &Path, now_unix: i64) -> Result<Self, String> {
        Self::acquire_with_preflight(config_path, now_unix, |_, _| Ok(()))
    }

    /// Acquire the provisioning lock, validate dependent owner state, then
    /// observe/persist trust time. Startup uses this to keep a rejected Run
    /// store from changing trust-registry observation metadata.
    pub(crate) fn acquire_with_preflight(
        config_path: &Path,
        now_unix: i64,
        preflight: impl FnOnce(&Path, &str) -> Result<(), String>,
    ) -> Result<Self, String> {
        let config_path = config_path
            .canonicalize()
            .map_err(|_| "cannot resolve managed Hub configuration")?;
        let first = crate::managed_pki::enrollment_bootstrap_info(&config_path)?;
        let lock = InvitationFileLock::acquire(&first.paths.lock_file)?;
        let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config_path)?;
        let run_state_path = bootstrap
            .paths
            .operator_control_directory
            .join("run-control.json");
        preflight(&run_state_path, &bootstrap.view.hub_id)?;
        let store = load_store(&bootstrap, now_unix)?;
        let registry = store
            .trust_registry
            .ok_or("unified provisioning state is missing its trust registry")?;
        let live_bindings =
            std::sync::Arc::new(std::sync::RwLock::new(registry.mtls_auth_bindings()?));
        Ok(Self {
            config_path,
            paths: bootstrap.paths,
            hub_id: bootstrap.view.hub_id,
            _lock: lock,
            live_bindings,
            operation_lock: std::sync::Mutex::new(()),
            managed_delivery_writer: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    pub(crate) fn live_bindings(&self) -> crate::LiveNodeAuthBindings {
        std::sync::Arc::clone(&self.live_bindings)
    }

    pub(crate) fn lock_operation(&self) -> Result<std::sync::MutexGuard<'_, ()>, String> {
        self.operation_lock
            .lock()
            .map_err(|_| "Hub owner operation lock is poisoned".into())
    }

    pub(crate) fn claim_managed_delivery_writer(
        &self,
    ) -> Result<std::sync::Arc<ManagedDeliveryWriterLease>, String> {
        self.managed_delivery_writer
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| "managed Hub delivery state already has a writer")?;
        Ok(std::sync::Arc::new(ManagedDeliveryWriterLease {
            active: std::sync::Arc::clone(&self.managed_delivery_writer),
        }))
    }

    pub(crate) fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub(crate) fn run_state_path(&self) -> PathBuf {
        self.paths
            .operator_control_directory
            .join("run-control.json")
    }

    pub(crate) fn hub_id(&self) -> &str {
        &self.hub_id
    }

    pub(crate) fn trusts_node(&self, node_id: &str) -> Result<bool, String> {
        let bindings = self
            .live_bindings
            .read()
            .map_err(|_| "Hub trust state unavailable")?;
        Ok(bindings
            .values()
            .any(|(trusted_node, _)| trusted_node == node_id))
    }

    fn validates(
        &self,
        config_path: &Path,
        bootstrap: &crate::managed_pki::EnrollmentBootstrapInfo,
    ) -> bool {
        config_path.canonicalize().ok().as_deref() == Some(self.config_path.as_path())
            && bootstrap.paths == self.paths
            && bootstrap.view.hub_id == self.hub_id
    }
}

pub(crate) fn store_access(
    config_path: &Path,
    owner: Option<&HubProvisioningOwner>,
) -> Result<
    (
        crate::managed_pki::EnrollmentBootstrapInfo,
        Option<InvitationFileLock>,
    ),
    String,
> {
    let first = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
    if let Some(owner) = owner {
        if owner.validates(config_path, &first) {
            return Ok((first, None));
        }
        return Err("managed provisioning owner does not match this Hub".into());
    }
    let lock = InvitationFileLock::acquire(&first.paths.lock_file)?;
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
    if first.view.hub_id != bootstrap.view.hub_id || first.paths != bootstrap.paths {
        return Err("managed Hub provisioning paths changed during operation".into());
    }
    Ok((bootstrap, Some(lock)))
}

pub(crate) fn owner_bootstrap(
    owner: &HubProvisioningOwner,
    config_path: &Path,
) -> Result<crate::managed_pki::EnrollmentBootstrapInfo, String> {
    store_access(config_path, Some(owner)).map(|(bootstrap, _)| bootstrap)
}

fn publish_owner_binding(
    owner: &HubProvisioningOwner,
    node_id: &str,
    certificate_sha256: &str,
) -> Result<(), String> {
    if !valid_generated_id(node_id, "node") || !valid_digest(certificate_sha256) {
        return Err("invalid guided Node authentication binding".into());
    }
    let mut bindings = owner
        .live_bindings
        .write()
        .map_err(|_| "live Node authentication map is poisoned")?;
    match bindings.get(certificate_sha256) {
        Some(existing) if existing == &(node_id.to_owned(), true) => Ok(()),
        Some(_) => Err("guided Node authentication binding conflicts with live state".into()),
        None if bindings.len() >= crate::MAX_AUTHENTICATED_NODE_BINDINGS => {
            Err("Hub has reached the live Node authentication binding limit".into())
        }
        None => {
            bindings.insert(certificate_sha256.to_owned(), (node_id.to_owned(), true));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_state_transition_table_matches_contract() {
        use InvitationState::*;
        for (from, to) in [
            (Created, Pending),
            (Created, Expired),
            (Created, Cancelled),
            (Pending, Approved),
            (Pending, Rejected),
            (Pending, Expired),
            (Pending, Cancelled),
            (Approved, Issued),
            (Approved, Expired),
            (Approved, Cancelled),
            (Issued, Acknowledged),
            (Issued, Disabled),
            (Acknowledged, Disabled),
        ] {
            assert!(transition(from, to).is_ok(), "{from:?} -> {to:?}");
        }
        for terminal in [Rejected, Expired, Cancelled, Disabled, Acknowledged] {
            assert!(transition(terminal, Created).is_err());
        }
        assert!(transition(Issued, Created).is_err());
        assert!(transition(Approved, Created).is_err());
        assert!(transition(Created, Created).is_err());
    }

    #[test]
    fn secret_verifier_requires_canonical_256_bit_base64url_code() {
        let bytes = [0x5au8; SECRET_RANDOM_BYTES];
        let code = URL_SAFE_NO_PAD.encode(bytes);
        let verifier = hex_lower(&Sha256::digest(bytes));
        assert_eq!(code.len(), 43);
        assert!(verify_secret(&verifier, &code));
        assert!(!verify_secret(&verifier, "wrong-code"));
        assert!(!verify_secret(&verifier, &(code.clone() + "=")));
        assert!(!verify_secret(&verifier.to_ascii_uppercase(), &code));
    }

    #[test]
    fn persisted_store_rejects_unsupported_version_duplicates_bad_verifier_and_bad_time() {
        let base = || InvitationStore {
            schema_version: STORAGE_VERSION,
            hub_id: "hub-0123456789abcdef0123456789abcdef".into(),
            trust_registry_path: PathBuf::from("/private/trust-registry.json"),
            last_observed_time_unix: 100,
            trust_registry: Some(identity_config::HubTrustRegistry::new(Vec::new()).unwrap()),
            invitations: vec![InvitationRecord {
                invitation_id: "inv-0123456789abcdef0123456789abcdef".into(),
                verifier_sha256: "a".repeat(64),
                created_at_unix: 100,
                expires_at_unix: 100 + INVITATION_LIFETIME_SECONDS,
                state: InvitationState::Created,
                display_name: Some("lab-node".into()),
                pending: None,
                approval: None,
                issued: None,
                rejected_at_unix: None,
                disabled: None,
            }],
        };
        assert!(base().validate().is_ok());

        let mut store = base();
        store.schema_version = DISABLED_STORAGE_VERSION + 1;
        assert!(store.validate().unwrap_err().contains("unsupported"));

        let mut store = base();
        store.invitations.push(store.invitations[0].clone());
        assert!(store.validate().unwrap_err().contains("duplicate"));
        let mut store = base();
        let mut duplicate_verifier = store.invitations[0].clone();
        duplicate_verifier.invitation_id = "inv-fedcba9876543210fedcba9876543210".into();
        store.invitations.push(duplicate_verifier);
        assert!(store.validate().unwrap_err().contains("duplicate"));

        let mut store = base();
        store.invitations[0].verifier_sha256 = "g".repeat(64);
        assert!(store.validate().is_err());

        let mut store = base();
        store.invitations[0].expires_at_unix += 1;
        assert!(store.validate().is_err());

        let mut store = base();
        store.last_observed_time_unix = 99;
        assert!(store.validate().is_err());
    }

    #[test]
    fn metadata_and_record_count_bounds_are_enforced() {
        let mut too_many_active = empty_test_store();
        for index in 0..=MAX_ACTIVE_INVITATIONS {
            too_many_active.invitations.push(test_record(
                index,
                InvitationState::Created,
                Some("lab"),
            ));
        }
        assert!(too_many_active.validate().is_err());

        let mut too_much_metadata = empty_test_store();
        for index in 0..34 {
            too_much_metadata.invitations.push(test_record(
                index,
                InvitationState::Cancelled,
                Some(&"x".repeat(MAX_DISPLAY_NAME_BYTES)),
            ));
        }
        assert!(too_much_metadata
            .validate()
            .unwrap_err()
            .contains("metadata"));

        let mut too_many_records = empty_test_store();
        for index in 0..=MAX_INVITATION_RECORDS {
            too_many_records
                .invitations
                .push(test_record(index, InvitationState::Cancelled, None));
        }
        assert!(too_many_records.validate().is_err());
    }

    #[test]
    fn bounded_load_rejects_oversized_store_and_symlink() {
        let root = test_directory("bounded-file");
        let path = root.join("invitations.json");
        fs::write(&path, vec![b'x'; MAX_STATE_FILE_BYTES + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(validate_optional_store(
            &path,
            "hub-0123456789abcdef0123456789abcdef",
            Path::new("/private/trust-registry.json"),
        )
        .unwrap_err()
        .contains("256 KiB"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = root.join("invitation-link.json");
            symlink(&path, &link).unwrap();
            assert!(validate_optional_store(
                &link,
                "hub-0123456789abcdef0123456789abcdef",
                Path::new("/private/trust-registry.json"),
            )
            .is_err());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invitation_lock_rejects_a_concurrent_operation() {
        let root = test_directory("lock");
        let path = root.join(".enrollment.lock");
        let first = InvitationFileLock::acquire(&path).unwrap();
        assert!(InvitationFileLock::acquire(&path).is_err());
        drop(first);
        assert!(InvitationFileLock::acquire(&path).is_ok());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn creation_persists_only_sha256_and_reload_views_never_reveal_code() {
        let hub = TestHub::new("create");
        let before_registry =
            identity_config::load_trust_registry(&hub.bootstrap().paths.trust_registry).unwrap();
        let before_config = identity_config::load_hub_config(&hub.config).unwrap();
        let created = create_invitation(&hub.config, Some("lab-node"), 1_700_000_000).unwrap();

        assert_eq!(created.code.len(), 43);
        assert!(created
            .code
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_'));
        assert_ne!(created.invitation_id, created.code.as_str());
        let decoded = URL_SAFE_NO_PAD.decode(created.code.as_str()).unwrap();
        assert_eq!(decoded.len(), SECRET_RANDOM_BYTES);
        assert_eq!(
            created.expires_at_unix - created.created_at_unix,
            INVITATION_LIFETIME_SECONDS
        );
        assert_eq!(created.bootstrap.hub_id, before_config.hub_id);
        assert_eq!(created.bootstrap, hub.bootstrap().view);
        assert_eq!(created.bootstrap.expected_tls_server_name, "127.0.0.1");
        assert!(valid_digest(&created.bootstrap.ca_certificate_sha256));
        assert_eq!(
            created.bootstrap.server_spki_sha256,
            before_config.managed_server_spki_sha256.unwrap()
        );

        let paths = hub.bootstrap().paths;
        let persisted = fs::read(&paths.provisioning_state).unwrap();
        assert!(
            !persisted
                .windows(created.code.len())
                .any(|part| part == created.code.as_bytes()),
            "raw code must not be persisted"
        );
        let store: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "test state").unwrap();
        let record = &store.invitations[0];
        assert_eq!(record.verifier_sha256, hex_lower(&Sha256::digest(&decoded)));
        assert!(verify_secret(
            &record.verifier_sha256,
            created.code.as_str()
        ));

        let listed = list_invitations(&hub.config, 1_700_000_000).unwrap();
        let shown = show_invitation(&hub.config, &created.invitation_id, 1_700_000_000).unwrap();
        let safe_output = format!("{listed:?}{shown:?}");
        assert!(!safe_output.contains(created.code.as_str()));
        assert!(!String::from_utf8_lossy(&persisted).contains(created.code.as_str()));
        assert_eq!(listed.len(), 1);
        assert_eq!(shown.state, InvitationState::Created);
        assert_eq!(shown.display_name.as_deref(), Some("lab-node"));

        let after_config = identity_config::load_hub_config(&hub.config).unwrap();
        assert_eq!(after_config.hub_id, before_config.hub_id);
        assert_eq!(
            identity_config::load_trust_registry(&paths.trust_registry).unwrap(),
            before_registry
        );
        // A separate API call reloads the durable store rather than using the creation result.
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_000).unwrap(),
            shown
        );
    }

    #[test]
    fn approval_requires_exact_request_binding_is_idempotent_and_preserves_node_tombstone() {
        let hub = TestHub::new("approve");
        let (created, receipt) = create_pending_request(&hub, "approve", 1_700_000_000);
        let registry_path = hub.bootstrap().paths.trust_registry;
        let registry_before = identity_config::load_trust_registry(&registry_path).unwrap();
        assert!(approve_enrollment(
            &hub.config,
            &created.invitation_id,
            "not-a-request-id",
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap_err()
        .contains("invalid enrollment operator confirmation"));
        let wrong_request = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            "req-ffffffffffffffffffffffffffffffff",
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap_err();
        assert!(wrong_request.contains("does not match"));
        let wrong_key = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &"f".repeat(64),
            1_700_000_002,
        )
        .unwrap_err();
        assert!(wrong_key.contains("does not match"));
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_002)
                .unwrap()
                .state,
            InvitationState::Pending
        );

        let approved = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        assert_eq!(approved.state, InvitationState::Approved);
        assert_eq!(
            approved.pending.as_ref().unwrap().request_id,
            receipt.request_id
        );
        let approval = approved.approval.as_ref().unwrap();
        assert!(valid_generated_id(&approval.node_id, "node"));
        assert!(approval.node_id.starts_with("node-"));
        assert_eq!(approval.request_id, receipt.request_id);
        assert_eq!(approval.csr_sha256, receipt.csr_sha256);
        assert_eq!(approval.public_key_sha256, receipt.public_key_sha256);
        assert_eq!(
            approval.approval_deadline_unix,
            receipt.approval_deadline_unix
        );
        assert_ne!(approval.node_id, receipt.public_key_sha256);
        let persisted: InvitationStore = identity_config::read_bounded_json(
            &hub.bootstrap().paths.provisioning_state,
            "test state",
        )
        .unwrap();
        let pending = persisted.invitations[0].pending.as_ref().unwrap();
        let snapshot = persisted.invitations[0].approval.as_ref().unwrap();
        assert_eq!(snapshot.begin_request_sha256, pending.begin_request_sha256);
        let mut changed_pending = pending.clone();
        changed_pending.begin_request_sha256 = "f".repeat(64);
        let snapshot = persisted.invitations[0].approval.as_ref().unwrap();
        assert!(validate_approval_binding(
            &persisted.invitations[0],
            &changed_pending,
            snapshot,
            persisted.last_observed_time_unix,
            &mut BTreeSet::new(),
        )
        .is_err());
        assert_eq!(
            approve_enrollment(
                &hub.config,
                &created.invitation_id,
                &receipt.request_id,
                &receipt.public_key_sha256,
                1_700_000_003,
            )
            .unwrap()
            .approval
            .unwrap()
            .node_id,
            approval.node_id
        );

        let safe = format!("{approved:?}");
        assert!(!safe.contains(created.code.as_str()));
        assert!(!safe.contains("csr_der_base64url"));
        assert!(!safe.contains("proof_signature_base64url"));
        assert_eq!(
            identity_config::load_trust_registry(&registry_path).unwrap(),
            registry_before
        );

        let cancelled =
            cancel_invitation(&hub.config, &created.invitation_id, 1_700_000_004).unwrap();
        assert_eq!(cancelled.state, InvitationState::Cancelled);
        assert_eq!(
            cancelled.approval.unwrap().node_id,
            approval.node_id,
            "cancellation must retain the assigned Node ID tombstone"
        );
    }

    #[test]
    fn rejection_is_terminal_exact_and_idempotent() {
        let hub = TestHub::new("reject");
        let (created, receipt) = create_pending_request(&hub, "reject", 1_700_000_000);
        let rejected = reject_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        assert_eq!(rejected.state, InvitationState::Rejected);
        assert!(rejected.approval.is_none());
        assert!(rejected.rejected_at_unix.is_some());
        assert_eq!(
            reject_enrollment(
                &hub.config,
                &created.invitation_id,
                &receipt.request_id,
                &receipt.public_key_sha256,
                1_700_000_003,
            )
            .unwrap(),
            rejected
        );
        assert!(approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_003,
        )
        .is_err());
        assert!(reject_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &"g".repeat(64),
            1_700_000_004,
        )
        .is_err());

        let path = hub.bootstrap().paths.provisioning_state;
        let mut malformed: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();
        malformed.invitations[0].rejected_at_unix = Some(receipt.approval_deadline_unix);
        identity_config::write_replace_atomic(&path, &malformed).unwrap();
        assert!(list_invitations(&hub.config, 1_700_000_005)
            .unwrap_err()
            .contains("Rejected enrollment timestamp"));
    }

    #[test]
    fn issuance_commit_precedes_publication_and_retry_reuses_certificate() {
        let hub = TestHub::new("issuance");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let (created, receipt) = create_pending_request(&hub, "issuance", now);
        let approved = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            now + 2,
        )
        .unwrap();
        let node_id = approved.approval.unwrap().node_id;
        let error = issue_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            now + 3,
            "test-secret-passphrase",
            |_, _| Err("simulated live-publication failure".into()),
        )
        .unwrap_err();
        assert!(error.contains("publication failure"), "{error}");

        let path = hub.bootstrap().paths.provisioning_state;
        let persisted: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();
        let record = persisted
            .invitations
            .iter()
            .find(|record| record.invitation_id == created.invitation_id)
            .unwrap();
        assert_eq!(record.state, InvitationState::Issued);
        let before_retry = record.issued.as_ref().unwrap().clone();
        assert!(persisted
            .trust_registry
            .as_ref()
            .unwrap()
            .nodes
            .iter()
            .any(|entry| entry.node_id == node_id && entry.guided_issued));

        let mut published = false;
        let retried = issue_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            now + 4,
            "",
            |published_node, published_fingerprint| {
                assert_eq!(published_node, node_id);
                assert_eq!(published_fingerprint, before_retry.certificate_sha256);
                published = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(published);
        assert_eq!(retried.node_id, node_id);
        assert_eq!(retried.certificate_sha256, before_retry.certificate_sha256);
        assert_eq!(retried.serial_hex, before_retry.serial_hex);
        assert_eq!(retried.not_before_unix, before_retry.not_before_unix);
        assert_eq!(retried.not_after_unix, before_retry.not_after_unix);
        let reloaded: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();
        assert_eq!(
            reloaded.invitations[0].issued.as_ref().unwrap().serial_hex,
            before_retry.serial_hex
        );
        fs::remove_dir_all(&hub.root).unwrap();
    }

    #[test]
    fn approval_deadline_and_clock_rollback_expire_without_losing_approved_node_id() {
        let hub = TestHub::new("approved-expiry");
        let (created, receipt) = create_pending_request(&hub, "approved-expiry", 1_700_000_000);
        let approved = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        let node_id = approved.approval.unwrap().node_id;
        let expired = show_invitation(
            &hub.config,
            &created.invitation_id,
            receipt.approval_deadline_unix,
        )
        .unwrap();
        assert_eq!(expired.state, InvitationState::Expired);
        assert_eq!(expired.approval.unwrap().node_id, node_id);

        let rollback_hub = TestHub::new("approved-rollback");
        let (rollback_invitation, rollback_receipt) =
            create_pending_request(&rollback_hub, "approved-rollback", 1_700_000_000);
        let rollback_approved = approve_enrollment(
            &rollback_hub.config,
            &rollback_invitation.invitation_id,
            &rollback_receipt.request_id,
            &rollback_receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        let rollback_node_id = rollback_approved.approval.unwrap().node_id;
        assert!(list_invitations(&rollback_hub.config, 1_700_000_001)
            .unwrap_err()
            .contains("moved backward"));
        let persisted: InvitationStore = identity_config::read_bounded_json(
            &rollback_hub.bootstrap().paths.provisioning_state,
            "test state",
        )
        .unwrap();
        assert_eq!(persisted.invitations[0].state, InvitationState::Expired);
        assert_eq!(
            persisted.invitations[0].approval.as_ref().unwrap().node_id,
            rollback_node_id
        );
        assert_eq!(
            show_invitation(
                &rollback_hub.config,
                &rollback_invitation.invitation_id,
                1_700_000_002,
            )
            .unwrap()
            .state,
            InvitationState::Expired,
            "rollback-expired approval tombstones must validate after the clock catches up"
        );
    }

    #[test]
    fn malformed_persisted_approvals_and_duplicate_node_ids_are_rejected() {
        let hub = TestHub::new("approval-validation");
        let (created, receipt) = create_pending_request(&hub, "approval-validation", 1_700_000_000);
        approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        let path = hub.bootstrap().paths.provisioning_state;
        let original: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();

        let mut manual_id = original.clone();
        manual_id.invitations[0].approval.as_mut().unwrap().node_id = "node-manual-id".into();
        identity_config::write_replace_atomic(&path, &manual_id).unwrap();
        assert!(list_invitations(&hub.config, 1_700_000_003)
            .unwrap_err()
            .contains("invalid or duplicate approval binding"));

        let mut missing = original.clone();
        missing.invitations[0].approval = None;
        identity_config::write_replace_atomic(&path, &missing).unwrap();
        assert!(list_invitations(&hub.config, 1_700_000_003)
            .unwrap_err()
            .contains("missing its approval binding"));

        let mut mismatched = original.clone();
        mismatched.invitations[0]
            .approval
            .as_mut()
            .unwrap()
            .public_key_sha256 = "f".repeat(64);
        identity_config::write_replace_atomic(&path, &mismatched).unwrap();
        assert!(list_invitations(&hub.config, 1_700_000_003)
            .unwrap_err()
            .contains("approval binding"));

        identity_config::write_replace_atomic(&path, &original).unwrap();
        let (second, second_receipt) =
            create_pending_request(&hub, "approval-validation-second", 1_700_000_004);
        approve_enrollment(
            &hub.config,
            &second.invitation_id,
            &second_receipt.request_id,
            &second_receipt.public_key_sha256,
            1_700_000_006,
        )
        .unwrap();
        let mut duplicate: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();
        let node_id = duplicate.invitations[0]
            .approval
            .as_ref()
            .unwrap()
            .node_id
            .clone();
        duplicate.invitations[1].approval.as_mut().unwrap().node_id = node_id;
        identity_config::write_replace_atomic(&path, &duplicate).unwrap();
        assert!(list_invitations(&hub.config, 1_700_000_007)
            .unwrap_err()
            .contains("duplicate approval binding"));
    }

    #[test]
    fn approved_node_id_conflicts_with_existing_trust_registry_entry() {
        let hub = TestHub::new("approval-registry-collision");
        let (created, receipt) =
            create_pending_request(&hub, "approval-registry-collision", 1_700_000_000);
        let approved = approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            1_700_000_002,
        )
        .unwrap();
        let node_id = approved.approval.unwrap().node_id;
        let registry =
            identity_config::HubTrustRegistry::new(vec![identity_config::HubTrustEntry {
                node_id,
                certificate_sha256: vec!["e".repeat(64)],
                guided_issued: false,
            }])
            .unwrap();
        let path = hub.bootstrap().paths.provisioning_state;
        let mut store: InvitationStore =
            identity_config::read_bounded_json(&path, "test state").unwrap();
        store.trust_registry = Some(registry);
        identity_config::write_replace_atomic(&path, &store).unwrap();
        let error = list_invitations(&hub.config, 1_700_000_003).unwrap_err();
        assert!(
            error.contains("conflicts with the Hub trust registry"),
            "{error}"
        );
    }

    #[test]
    fn schema_one_and_two_migrate_to_unified_state_without_losing_bindings() {
        let hub = TestHub::new("migration-v2");
        let (_created, receipt) = create_pending_request(&hub, "migration-v2", 1_700_000_000);
        let paths = hub.bootstrap().paths;
        let mut store: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "test state").unwrap();
        store.schema_version = REQUEST_BINDING_STORAGE_VERSION;
        store.trust_registry = None;
        let expected = store.invitations[0].pending.as_ref().unwrap().clone();
        identity_config::write_replace_atomic(&paths.invitation_state, &store).unwrap();
        identity_config::write_replace_atomic(
            &paths.provisioning_state,
            &identity_config::HubTrustRegistry::new(Vec::new()).unwrap(),
        )
        .unwrap();
        let listed = list_invitations(&hub.config, 1_700_000_002).unwrap();
        assert_eq!(listed[0].state, InvitationState::Pending);
        assert_eq!(
            listed[0].pending.as_ref().unwrap().request_id,
            receipt.request_id
        );
        let migrated: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "test state").unwrap();
        assert_eq!(migrated.schema_version, STORAGE_VERSION);
        assert_eq!(
            migrated.invitations[0].pending.as_ref().unwrap().request_id,
            expected.request_id
        );

        let legacy_hub = TestHub::new("migration-v1");
        let legacy = create_invitation(&legacy_hub.config, None, 1_700_000_000).unwrap();
        let paths = legacy_hub.bootstrap().paths;
        let mut store: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "test state").unwrap();
        store.schema_version = LEGACY_STORAGE_VERSION;
        store.trust_registry = None;
        identity_config::write_replace_atomic(&paths.invitation_state, &store).unwrap();
        identity_config::write_replace_atomic(
            &paths.provisioning_state,
            &identity_config::HubTrustRegistry::new(Vec::new()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            show_invitation(&legacy_hub.config, &legacy.invitation_id, 1_700_000_001)
                .unwrap()
                .state,
            InvitationState::Created
        );
        let migrated: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "test state").unwrap();
        assert_eq!(migrated.schema_version, STORAGE_VERSION);
    }

    #[test]
    fn explicit_provisioning_migration_merges_both_files_before_atomic_commit() {
        let hub = TestHub::new("unified-migration");
        let created = create_invitation(&hub.config, Some("kept-name"), 1_700_000_000).unwrap();
        let paths = hub.bootstrap().paths;
        assert_eq!(paths.provisioning_state, paths.trust_registry);
        assert_ne!(paths.provisioning_state, paths.invitation_state);
        let mut sidecar: InvitationStore =
            identity_config::read_bounded_json(&paths.provisioning_state, "legacy source snapshot")
                .unwrap();
        sidecar.schema_version = APPROVAL_STORAGE_VERSION;
        sidecar.trust_registry = None;
        identity_config::write_replace_atomic(&paths.invitation_state, &sidecar).unwrap();
        let registry =
            identity_config::HubTrustRegistry::new(vec![identity_config::HubTrustEntry {
                node_id: "node-legacy-manual".into(),
                certificate_sha256: vec!["ab".repeat(32)],
                guided_issued: false,
            }])
            .unwrap();
        identity_config::write_replace_atomic(&paths.provisioning_state, &registry).unwrap();
        let trust_before = fs::read(&paths.provisioning_state).unwrap();
        let sidecar_before = fs::read(&paths.invitation_state).unwrap();

        migrate_provisioning_state(&hub.config, 1_700_000_001).unwrap();
        let merged: InvitationStore = identity_config::read_bounded_json(
            &paths.provisioning_state,
            "unified provisioning state",
        )
        .unwrap();
        assert_eq!(merged.schema_version, STORAGE_VERSION);
        assert_eq!(merged.trust_registry, Some(registry));
        assert_eq!(merged.invitations[0].invitation_id, created.invitation_id);
        assert_eq!(
            merged.invitations[0].display_name.as_deref(),
            Some("kept-name")
        );
        assert_eq!(fs::read(&paths.invitation_state).unwrap(), sidecar_before);
        assert_ne!(fs::read(&paths.provisioning_state).unwrap(), trust_before);

        fs::write(&paths.invitation_state, b"{obsolete and ignored").unwrap();
        assert_eq!(
            list_invitations(&hub.config, 1_700_000_002).unwrap()[0].state,
            InvitationState::Created
        );
        let committed = fs::read(&paths.provisioning_state).unwrap();
        migrate_provisioning_state(&hub.config, 1_700_000_003).unwrap();
        assert_eq!(fs::read(&paths.provisioning_state).unwrap(), committed);

        let corrupt = TestHub::new("unified-migration-corrupt");
        create_invitation(&corrupt.config, None, 1_700_000_000).unwrap();
        let corrupt_paths = corrupt.bootstrap().paths;
        let legacy_registry = identity_config::HubTrustRegistry::new(Vec::new()).unwrap();
        identity_config::write_replace_atomic(&corrupt_paths.provisioning_state, &legacy_registry)
            .unwrap();
        let original_trust = fs::read(&corrupt_paths.provisioning_state).unwrap();
        fs::write(&corrupt_paths.invitation_state, b"{broken").unwrap();
        assert!(migrate_provisioning_state(&corrupt.config, 1_700_000_001).is_err());
        assert_eq!(
            fs::read(&corrupt_paths.provisioning_state).unwrap(),
            original_trust
        );
    }

    #[test]
    fn expiry_is_exact_and_expired_invitations_cannot_be_cancelled_or_reactivated() {
        let hub = TestHub::new("expiry");
        let created = create_invitation(&hub.config, None, 1_700_000_000).unwrap();
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_599)
                .unwrap()
                .state,
            InvitationState::Created
        );
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_600)
                .unwrap()
                .state,
            InvitationState::Expired
        );
        assert!(cancel_invitation(&hub.config, &created.invitation_id, 1_700_000_600).is_err());
        assert!(transition(InvitationState::Expired, InvitationState::Created).is_err());
    }

    #[test]
    fn cancellation_is_terminal_and_idempotent_for_the_operator() {
        let hub = TestHub::new("cancel");
        let created = create_invitation(&hub.config, None, 1_700_000_000).unwrap();
        let cancelled =
            cancel_invitation(&hub.config, &created.invitation_id, 1_700_000_001).unwrap();
        assert_eq!(cancelled.state, InvitationState::Cancelled);
        assert_eq!(
            cancel_invitation(&hub.config, &created.invitation_id, 1_700_000_002)
                .unwrap()
                .state,
            InvitationState::Cancelled
        );
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_002)
                .unwrap()
                .state,
            InvitationState::Cancelled
        );
        assert!(transition(InvitationState::Cancelled, InvitationState::Pending).is_err());
    }

    #[test]
    fn backward_wall_clock_expires_active_records_and_fails_closed_until_caught_up() {
        let hub = TestHub::new("rollback");
        let created = create_invitation(&hub.config, None, 1_700_000_100).unwrap();
        let rollback = list_invitations(&hub.config, 1_700_000_099).unwrap_err();
        assert!(rollback.contains("moved backward"));
        let store: InvitationStore = identity_config::read_bounded_json(
            &hub.bootstrap().paths.provisioning_state,
            "test state",
        )
        .unwrap();
        assert_eq!(store.last_observed_time_unix, 1_700_000_100);
        assert_eq!(store.invitations[0].state, InvitationState::Expired);
        assert!(list_invitations(&hub.config, 1_700_000_099).is_err());
        assert_eq!(
            show_invitation(&hub.config, &created.invitation_id, 1_700_000_100)
                .unwrap()
                .state,
            InvitationState::Expired
        );
    }

    #[test]
    fn active_and_total_invitation_limits_fail_explicitly_without_eviction() {
        let hub = TestHub::new("capacity");
        for _ in 0..MAX_ACTIVE_INVITATIONS {
            create_invitation(&hub.config, None, 1_700_000_000).unwrap();
        }
        let error = create_invitation(&hub.config, None, 1_700_000_000)
            .err()
            .unwrap();
        assert!(error.contains("maximum 16"));
        assert_eq!(
            list_invitations(&hub.config, 1_700_000_000).unwrap().len(),
            16
        );
        assert!(create_invitation(
            &hub.config,
            Some(&"x".repeat(MAX_DISPLAY_NAME_BYTES + 1)),
            1_700_000_000
        )
        .is_err());
    }

    #[test]
    fn load_rejects_trust_registry_growth_that_breaks_active_reservations() {
        let hub = TestHub::new("aggregate-registry-growth");
        for _ in 0..MAX_ACTIVE_INVITATIONS {
            create_invitation(&hub.config, None, 1_700_000_000).unwrap();
        }
        let registry = identity_config::HubTrustRegistry::new(
            (0..500)
                .map(|index| identity_config::HubTrustEntry {
                    node_id: format!("node-{index:04x}-{}", "x".repeat(246)),
                    certificate_sha256: vec![format!("{index:064x}")],
                    guided_issued: false,
                })
                .collect(),
        )
        .unwrap();
        let registry_bytes = serde_json::to_vec_pretty(&registry).unwrap();
        assert!(registry_bytes.len() < MAX_STATE_FILE_BYTES);
        let path = hub.bootstrap().paths.provisioning_state;
        let mut store: InvitationStore =
            identity_config::read_bounded_json(&path, "test provisioning state").unwrap();
        store.trust_registry = Some(registry);
        identity_config::write_replace_atomic(&path, &store).unwrap();
        let error = list_invitations(&hub.config, 1_700_000_000).unwrap_err();
        assert!(error.contains("aggregate Hub state"));
    }

    #[test]
    fn unsupported_version_in_persisted_json_is_rejected() {
        let hub = TestHub::new("version");
        let path = hub.bootstrap().paths.provisioning_state;
        let mut store = InvitationStore::empty(
            &hub.bootstrap().view.hub_id,
            &hub.bootstrap().paths.trust_registry,
            1_700_000_000,
        )
        .unwrap();
        store.schema_version = DISABLED_STORAGE_VERSION + 1;
        identity_config::write_replace_atomic(&path, &store).unwrap();
        assert!(crate::managed_pki::enrollment_bootstrap_info(&hub.config)
            .err()
            .unwrap()
            .contains("unsupported"));
    }

    #[cfg(unix)]
    #[test]
    fn invitation_operations_reject_permissive_state_parent() {
        use std::os::unix::fs::PermissionsExt;
        let root = test_directory("permissive-parent");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        let config = root.join("hub.json");
        let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
        crate::managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
        let error = crate::managed_pki::enrollment_bootstrap_info(&config)
            .err()
            .unwrap();
        assert!(error.contains("owner-private"));
        let _ = fs::remove_dir_all(root);
    }

    struct TestHub {
        root: PathBuf,
        config: PathBuf,
    }

    impl TestHub {
        fn new(label: &str) -> Self {
            let root = test_directory(label);
            let config = root.join("hub.json");
            let options = crate::managed_pki::HubInitOptions::loopback(config.clone());
            crate::managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap();
            let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config).unwrap();
            let mut store: crate::enrollment_invitation::InvitationStore =
                identity_config::read_bounded_json(
                    &bootstrap.paths.provisioning_state,
                    "test provisioning state",
                )
                .unwrap();
            store.last_observed_time_unix = 1_700_000_000;
            identity_config::write_replace_atomic(&bootstrap.paths.provisioning_state, &store)
                .unwrap();
            Self { root, config }
        }

        fn bootstrap(&self) -> crate::managed_pki::EnrollmentBootstrapInfo {
            crate::managed_pki::enrollment_bootstrap_info(&self.config).unwrap()
        }
    }

    impl Drop for TestHub {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn create_pending_request(
        hub: &TestHub,
        label: &str,
        now_unix: i64,
    ) -> (
        CreatedInvitation,
        crate::enrollment_request::PendingEnrollmentReceipt,
    ) {
        let invitation = create_invitation(&hub.config, Some("test-node"), now_unix).unwrap();
        let node_invitation = crate::enrollment_request::NodeEnrollmentInvitation::new(
            invitation.bootstrap.clone(),
            invitation.invitation_id.clone(),
            invitation.code.to_string(),
        )
        .unwrap();
        let state_path = hub.root.join(format!("{label}-node-state.json"));
        let request = crate::enrollment_request::prepare_node_enrollment(
            &state_path,
            &node_invitation,
            "test-node",
        )
        .unwrap();
        let receipt =
            crate::enrollment_request::begin_enrollment(&hub.config, &request, now_unix + 1)
                .unwrap();
        (invitation, receipt)
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn issue_guided_for_disable(
        hub: &TestHub,
        label: &str,
        base: i64,
    ) -> (
        CreatedInvitation,
        crate::enrollment_request::PendingEnrollmentReceipt,
        PathBuf,
        IssuedInvitationView,
    ) {
        let (created, receipt) = create_pending_request(hub, label, base);
        let node_state = hub.root.join(format!("{label}-node-state.json"));
        crate::enrollment_request::confirm_pending_enrollment(&node_state, &receipt).unwrap();
        approve_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            base + 2,
        )
        .unwrap();
        let issued = issue_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            base + 3,
            "test-secret-passphrase",
            |_, _| Ok(()),
        )
        .unwrap();
        (created, receipt, node_state, issued)
    }

    fn expired_signed_node_certificate(
        config_path: &Path,
        csr_der: &[u8],
        node_id: &str,
    ) -> (Vec<u8>, i64, i64) {
        use pkcs8::der::Decode;
        use rcgen::{
            CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, KeyUsagePurpose, SanType, SerialNumber,
        };
        use time::OffsetDateTime;
        use zeroize::Zeroizing;

        let config = crate::managed_pki::inspect_hub_init(config_path)
            .unwrap()
            .expect("managed test Hub");
        let ca_der = ::pem::parse(fs::read(config.trusted_node_ca.unwrap().as_path()).unwrap())
            .unwrap()
            .into_contents();
        let encrypted_ca_pem =
            fs::read_to_string(config.managed_ca_private_key.unwrap().as_path()).unwrap();
        let encrypted_ca = ::pem::parse(encrypted_ca_pem).unwrap();
        let encrypted_key =
            pkcs8::EncryptedPrivateKeyInfo::from_der(encrypted_ca.contents()).unwrap();
        let unlocked = encrypted_key.decrypt(b"test-secret-passphrase").unwrap();
        let ca_key_pem = Zeroizing::new(
            unlocked
                .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::LF)
                .unwrap(),
        );
        let ca_key = KeyPair::from_pem(&ca_key_pem).unwrap();
        let ca_params = CertificateParams::from_ca_cert_der(&ca_der.as_slice().into()).unwrap();
        let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
        let csr = CertificateSigningRequestParams::from_der(&csr_der.into()).unwrap();
        let (_, ca) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
        let not_before = ca.validity().not_before.timestamp() + 1;
        let not_after = not_before + 1;
        assert!(unix_now() > not_after, "fixture leaf must be expired now");

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(
            crate::enrollment_invitation::node_uri_san(node_id)
                .try_into()
                .unwrap(),
        )];
        params.not_before = OffsetDateTime::from_unix_timestamp(not_before).unwrap();
        params.not_after = OffsetDateTime::from_unix_timestamp(not_after).unwrap();
        params.serial_number = Some(SerialNumber::from_slice(&[0x11; 20]));
        params.use_authority_key_identifier_extension = true;
        let der = params
            .signed_by(&csr.public_key, &ca_certificate, &ca_key)
            .unwrap()
            .der()
            .as_ref()
            .to_vec();
        (der, not_before, not_after)
    }

    fn replace_issued_leaf_with_expired(
        hub: &TestHub,
        invitation_id: &str,
        node_id: &str,
    ) -> (String, Vec<u8>, i64) {
        let (bootstrap, _lock) = store_access(&hub.config, None).unwrap();
        let mut store: InvitationStore = identity_config::read_bounded_json(
            &bootstrap.paths.provisioning_state,
            "test provisioning state",
        )
        .unwrap();
        let index = store
            .invitations
            .iter()
            .position(|record| record.invitation_id == invitation_id)
            .unwrap();
        let csr = URL_SAFE_NO_PAD
            .decode(
                &store.invitations[index]
                    .pending
                    .as_ref()
                    .unwrap()
                    .csr_der_base64url,
            )
            .unwrap();
        let (der, not_before, not_after) =
            expired_signed_node_certificate(&hub.config, &csr, node_id);
        let fingerprint = hex_lower(&Sha256::digest(&der));
        let (remaining, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(remaining.is_empty());
        let serial = hex_lower(certificate.raw_serial());
        let issued = store.invitations[index].issued.as_mut().unwrap();
        issued.certificate_der_base64url = URL_SAFE_NO_PAD.encode(&der);
        issued.certificate_sha256 = fingerprint.clone();
        issued.serial_hex = serial;
        issued.not_before_unix = not_before;
        issued.not_after_unix = not_after;
        issued.issued_at_unix = not_before;
        let trust_entry = store
            .trust_registry
            .as_mut()
            .unwrap()
            .nodes
            .iter_mut()
            .find(|entry| entry.node_id == node_id)
            .unwrap();
        trust_entry.certificate_sha256 = vec![fingerprint.clone()];
        persist_store(&bootstrap, &store).unwrap();
        (fingerprint, der, not_after)
    }

    fn disable_bundle_root(hub: &TestHub, label: &str) -> PathBuf {
        let path = hub.root.join(label);
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    #[test]
    fn stopped_disable_preserves_history_blocks_retries_and_allows_fresh_identity() {
        let hub = TestHub::new("disable-lifecycle");
        let base = unix_now() - 30;
        let (created, receipt, node_state, issued) =
            issue_guided_for_disable(&hub, "disable", base);

        let owner = HubProvisioningOwner::acquire(&hub.config, unix_now()).unwrap();
        let result_nonce = [0x71; crate::enrollment_request::RESULT_CHALLENGE_NONCE_BYTES];
        let result_proof =
            crate::enrollment_request::sign_result_challenge_proof(&node_state, &result_nonce)
                .unwrap();
        let delivered = fetch_issued_result_owned(
            &owner,
            &hub.config,
            &receipt.request_id,
            &result_nonce,
            &result_proof,
            unix_now(),
        )
        .unwrap();
        let config = crate::managed_pki::inspect_hub_init(&hub.config)
            .unwrap()
            .unwrap();
        let ca_der = ::pem::parse(fs::read(config.trusted_node_ca.unwrap().as_path()).unwrap())
            .unwrap()
            .into_contents();
        crate::enrollment_request::install_delivered_enrollment_result(
            &node_state,
            &ca_der,
            &delivered,
            unix_now(),
        )
        .unwrap();
        let ack_nonce = [0x72; crate::enrollment_request::RESULT_CHALLENGE_NONCE_BYTES];
        let ack_proof = crate::enrollment_request::sign_acknowledgement_challenge_proof(
            &node_state,
            &ack_nonce,
        )
        .unwrap();
        let ack = acknowledge_enrollment_owned(
            &owner,
            &hub.config,
            EnrollmentAcknowledgementProof {
                request_id: &receipt.request_id,
                node_id: &issued.node_id,
                certificate_sha256: &issued.certificate_sha256,
                nonce: &ack_nonce,
                proof_signature_der: &ack_proof,
            },
            unix_now(),
        )
        .unwrap();
        assert_eq!(ack.state, InvitationState::Acknowledged);
        drop(owner);

        let bootstrap = hub.bootstrap();
        let before = fs::read(&bootstrap.paths.provisioning_state).unwrap();
        let bundle_root = disable_bundle_root(&hub, "bundles");
        let preview =
            preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root)).unwrap();
        assert_eq!(preview.hub_id, bootstrap.view.hub_id);
        assert_eq!(preview.node_id, issued.node_id);
        assert_eq!(preview.certificate_sha256, issued.certificate_sha256);
        assert_eq!(preview.store_sha256, hex_lower(&Sha256::digest(&before)));
        assert!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap() == before,
            "refusal changed canonical provisioning bytes"
        );

        let wrong = format!("{}0", preview.confirmation_sha256);
        assert!(
            disable_node(&hub.config, &issued.node_id, Some(&bundle_root), &wrong)
                .unwrap_err()
                .contains("confirmation")
        );
        assert!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap() == before,
            "refusal changed canonical provisioning bytes"
        );

        let disabled = disable_node(
            &hub.config,
            &issued.node_id,
            Some(&bundle_root),
            &preview.confirmation_sha256,
        )
        .unwrap();
        assert_eq!(disabled.certificate_sha256, issued.certificate_sha256);
        let store: InvitationStore = identity_config::read_bounded_json(
            &bootstrap.paths.provisioning_state,
            "disabled test state",
        )
        .unwrap();
        store.validate().unwrap();
        assert_eq!(store.schema_version, DISABLED_STORAGE_VERSION);
        let record = store
            .invitations
            .iter()
            .find(|record| record.invitation_id == created.invitation_id)
            .unwrap();
        assert_eq!(record.state, InvitationState::Disabled);
        assert_eq!(
            record.disabled.as_ref().unwrap().reason,
            NodeDisableReason::OwnerRequested
        );
        assert_eq!(
            record.issued.as_ref().unwrap().certificate_der_base64url,
            URL_SAFE_NO_PAD.encode(&delivered.certificate_der)
        );
        assert!(!store
            .trust_registry
            .as_ref()
            .unwrap()
            .nodes
            .iter()
            .any(|entry| entry.node_id == issued.node_id
                || entry
                    .certificate_sha256
                    .contains(&issued.certificate_sha256)));
        assert!(crate::managed_pki::inspect_hub_init(&hub.config)
            .unwrap()
            .is_some());

        let mut old_schema = store.clone();
        old_schema.schema_version = STORAGE_VERSION;
        assert!(old_schema.validate().is_err());
        let mut aliased = store.clone();
        aliased
            .trust_registry
            .as_mut()
            .unwrap()
            .nodes
            .push(identity_config::HubTrustEntry {
                node_id: "node-11111111111111111111111111111111".into(),
                certificate_sha256: vec![issued.certificate_sha256.clone()],
                guided_issued: false,
            });
        assert!(aliased
            .validate()
            .unwrap_err()
            .contains("Disabled Node identity remains authorized"));

        let reopened = HubProvisioningOwner::acquire(&hub.config, unix_now()).unwrap();
        assert!(!reopened.trusts_node(&issued.node_id).unwrap());
        assert!(fetch_issued_result_owned(
            &reopened,
            &hub.config,
            &receipt.request_id,
            &result_nonce,
            &result_proof,
            unix_now(),
        )
        .is_err());
        assert!(acknowledge_enrollment_owned(
            &reopened,
            &hub.config,
            EnrollmentAcknowledgementProof {
                request_id: &receipt.request_id,
                node_id: &issued.node_id,
                certificate_sha256: &issued.certificate_sha256,
                nonce: &ack_nonce,
                proof_signature_der: &ack_proof,
            },
            unix_now(),
        )
        .is_err());
        assert!(!reopened.trusts_node(&issued.node_id).unwrap());
        drop(reopened);
        let mut retry_published = false;
        assert!(issue_enrollment(
            &hub.config,
            &created.invitation_id,
            &receipt.request_id,
            &receipt.public_key_sha256,
            unix_now(),
            "",
            |_, _| {
                retry_published = true;
                Ok(())
            },
        )
        .unwrap_err()
        .contains("only an Approved"));
        assert!(!retry_published);

        let fresh_base = unix_now() + 2;
        let (fresh, fresh_receipt) = create_pending_request(&hub, "fresh-enrollment", fresh_base);
        let approved = approve_enrollment(
            &hub.config,
            &fresh.invitation_id,
            &fresh_receipt.request_id,
            &fresh_receipt.public_key_sha256,
            fresh_base + 2,
        )
        .unwrap();
        let fresh_node_id = approved.approval.unwrap().node_id;
        assert_ne!(fresh_node_id, issued.node_id);
        assert_ne!(fresh_receipt.public_key_sha256, receipt.public_key_sha256);
        let final_store: InvitationStore = identity_config::read_bounded_json(
            &bootstrap.paths.provisioning_state,
            "replacement enrollment state",
        )
        .unwrap();
        assert_eq!(final_store.schema_version, DISABLED_STORAGE_VERSION);
        assert!(final_store.validate().is_ok());
    }

    #[test]
    fn expired_historical_guided_leaf_can_be_disabled() {
        let hub = TestHub::new("disable-expired");
        let base = unix_now() - 30;
        let (created, _receipt, _node_state, issued) =
            issue_guided_for_disable(&hub, "expired", base);
        let (fingerprint, der, not_after) =
            replace_issued_leaf_with_expired(&hub, &created.invitation_id, &issued.node_id);
        assert!(unix_now() > not_after);
        let bundle_root = disable_bundle_root(&hub, "expired-bundles");
        let preview =
            preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root)).unwrap();
        assert_eq!(preview.certificate_sha256, fingerprint);
        disable_node(
            &hub.config,
            &issued.node_id,
            Some(&bundle_root),
            &preview.confirmation_sha256,
        )
        .unwrap();
        let store: InvitationStore = identity_config::read_bounded_json(
            &hub.bootstrap().paths.provisioning_state,
            "expired disabled state",
        )
        .unwrap();
        let retired = store
            .invitations
            .iter()
            .find(|record| record.invitation_id == created.invitation_id)
            .unwrap();
        assert_eq!(retired.state, InvitationState::Disabled);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(&retired.issued.as_ref().unwrap().certificate_der_base64url)
                .unwrap(),
            der
        );
        store.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stopped_disable_lock_permissions_run_and_write_refusals_leave_bytes_unchanged() {
        use std::os::unix::fs::PermissionsExt;

        let hub = TestHub::new("disable-refusals");
        let base = unix_now() - 30;
        let (_created, _receipt, _node_state, issued) =
            issue_guided_for_disable(&hub, "refusal", base);
        let bundle_root = disable_bundle_root(&hub, "refusal-bundles");
        let bootstrap = hub.bootstrap();
        let before = fs::read(&bootstrap.paths.provisioning_state).unwrap();

        fs::set_permissions(&bundle_root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root)).is_err());
        fs::set_permissions(&bundle_root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap() == before,
            "refusal changed canonical provisioning bytes"
        );

        let owner = HubProvisioningOwner::acquire(&hub.config, unix_now()).unwrap();
        let locked_bytes = fs::read(&bootstrap.paths.provisioning_state).unwrap();
        assert!(
            preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root))
                .unwrap_err()
                .contains("locked")
        );
        assert!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap() == locked_bytes,
            "running-lock refusal changed canonical provisioning bytes"
        );
        drop(owner);

        let preview =
            preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root)).unwrap();
        let precommit_bytes = fs::read(&bootstrap.paths.provisioning_state).unwrap();
        let pki_directory = bootstrap.paths.provisioning_state.parent().unwrap();
        fs::set_permissions(pki_directory, fs::Permissions::from_mode(0o500)).unwrap();
        let write_result = disable_node(
            &hub.config,
            &issued.node_id,
            Some(&bundle_root),
            &preview.confirmation_sha256,
        );
        fs::set_permissions(pki_directory, fs::Permissions::from_mode(0o700)).unwrap();
        let write_error = write_result.unwrap_err();
        assert!(write_error.contains("temporary") || write_error.contains("commit"));
        assert!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap() == precommit_bytes,
            "precommit write refusal changed canonical provisioning bytes"
        );
    }

    #[test]
    fn unfinished_selected_node_run_refuses_disable_without_changing_files() {
        let hub = TestHub::new("disable-unfinished-run");
        let base = unix_now() - 30;
        let (_created, _receipt, _node_state, issued) =
            issue_guided_for_disable(&hub, "unfinished", base);
        let owner = HubProvisioningOwner::acquire(&hub.config, unix_now()).unwrap();
        let run_parent = owner.run_state_path().parent().unwrap().to_path_buf();
        fs::create_dir(&run_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&run_parent, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let run = crate::hub_run_control::create_run(
            &owner,
            issued.node_id.clone(),
            "dynamic_loading_linux_x86_64".into(),
            tw_core::AnalysisRecipe {
                target: "dynamic_loading_linux_x86_64".into(),
                requested_capabilities: vec!["unknown.feature".into()],
                string_bytes: 4096,
                memory_bytes: 1024,
                stack_frames: 16,
                timeout_seconds: 600,
            },
            unix_now(),
        )
        .unwrap();
        assert_eq!(run.status, crate::HubRunState::Created);
        drop(owner);
        let bootstrap = hub.bootstrap();
        let provisioning_before = fs::read(&bootstrap.paths.provisioning_state).unwrap();
        let run_path = bootstrap
            .paths
            .operator_control_directory
            .join("run-control.json");
        let run_before = fs::read(&run_path).unwrap();
        let bundle_root = disable_bundle_root(&hub, "unfinished-bundles");
        let error =
            preview_node_disable(&hub.config, &issued.node_id, Some(&bundle_root)).unwrap_err();
        assert!(
            error.contains("unfinished or uncheckpointed Run"),
            "{error}"
        );
        assert_eq!(
            fs::read(&bootstrap.paths.provisioning_state).unwrap(),
            provisioning_before
        );
        assert_eq!(fs::read(&run_path).unwrap(), run_before);
    }

    #[cfg(unix)]
    #[test]
    fn disable_history_rejects_unbound_delivery_and_orphan_bundle_rows() {
        use std::os::unix::fs::PermissionsExt;

        let root = test_directory("disable-history-proof");
        let bundle_root = root.join("bundles");
        fs::create_dir(&bundle_root).unwrap();
        fs::set_permissions(&bundle_root, fs::Permissions::from_mode(0o700)).unwrap();
        let delivery_root = bundle_root.join(".traceweaver-delivery-state");
        fs::create_dir(&delivery_root).unwrap();
        fs::set_permissions(&delivery_root, fs::Permissions::from_mode(0o700)).unwrap();
        let node_id = "node-11111111111111111111111111111111";
        let state_path = delivery_root.join("hub-delivery-state-v1.json");
        fs::write(
            &state_path,
            serde_json::json!({
                "format_version": 1,
                "managed_hub_id": null,
                "streams": [{
                    "node_id": node_id,
                    "run_id": "run-11111111111111111111111111111111",
                    "accepted": [],
                    "raw_bytes": 0,
                    "last_contiguous_sequence": 0,
                    "state": 0,
                    "final_sequence": null,
                    "finalized": false
                }]
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
        let operator = root.join(".hub-operator");
        fs::create_dir(&operator).unwrap();
        fs::set_permissions(&operator, fs::Permissions::from_mode(0o700)).unwrap();
        let run_path = operator.join("run-control.json");
        let error = crate::validate_node_history_for_disable(
            &run_path,
            &bundle_root,
            "hub-0123456789abcdef0123456789abcdef",
            node_id,
        )
        .unwrap_err();
        assert!(
            error.contains("matching managed Hub delivery binding"),
            "{error}"
        );

        fs::remove_file(&state_path).unwrap();
        fs::remove_dir(&delivery_root).unwrap();
        let node_root = bundle_root.join(node_id);
        fs::create_dir(&node_root).unwrap();
        fs::set_permissions(&node_root, fs::Permissions::from_mode(0o700)).unwrap();
        let orphan = node_root.join("run-22222222222222222222222222222222");
        fs::create_dir(&orphan).unwrap();
        fs::set_permissions(&orphan, fs::Permissions::from_mode(0o700)).unwrap();
        let error = crate::validate_node_history_for_disable(
            &run_path,
            &bundle_root,
            "hub-0123456789abcdef0123456789abcdef",
            node_id,
        )
        .unwrap_err();
        assert!(error.contains("orphan bundle"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }

    fn empty_test_store() -> InvitationStore {
        InvitationStore {
            schema_version: STORAGE_VERSION,
            hub_id: "hub-0123456789abcdef0123456789abcdef".into(),
            trust_registry_path: PathBuf::from("/private/trust-registry.json"),
            last_observed_time_unix: 100,
            trust_registry: Some(identity_config::HubTrustRegistry::new(Vec::new()).unwrap()),
            invitations: Vec::new(),
        }
    }

    fn test_record(
        index: usize,
        state: InvitationState,
        display_name: Option<&str>,
    ) -> InvitationRecord {
        InvitationRecord {
            invitation_id: format!("inv-{index:032x}"),
            verifier_sha256: format!("{index:064x}"),
            created_at_unix: 100,
            expires_at_unix: 100 + INVITATION_LIFETIME_SECONDS,
            state,
            display_name: display_name.map(str::to_owned),
            pending: None,
            approval: None,
            issued: None,
            rejected_at_unix: None,
            disabled: None,
        }
    }

    fn test_directory(label: &str) -> PathBuf {
        let mut random = [0u8; 8];
        rand::rngs::OsRng.try_fill_bytes(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "tw-invitation-{label}-{}-{}",
            std::process::id(),
            hex_lower(&random)
        ));
        fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }
}
