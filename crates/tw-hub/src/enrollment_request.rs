//! Versioned, bounded enrollment Begin requests and protected Node-local retry state.
//!
//! This module provides the domain and persistence boundary only. It does not
//! open a network listener or perform TLS handshakes. A caller must obtain the
//! supplied Hub certificate from the intended TLS peer and complete TLS server
//! authentication before sending an invitation secret.

use crate::enrollment_invitation::{
    self, HubBootstrapView, InvitationState, MAX_DISPLAY_NAME_BYTES,
};
use crate::identity_config;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use x509_parser::prelude::*;
use zeroize::{Zeroize, Zeroizing};

pub const ENROLLMENT_PROTOCOL_VERSION: u32 = 1;
pub const MAX_CSR_BYTES: usize = 16 * 1024;
pub const MAX_BEGIN_SIGNATURE_BYTES: usize = 80;
pub const MAX_BEGIN_REQUEST_BYTES: usize = 20 * 1024;
pub const MAX_PENDING_ENROLLMENTS: usize = 16;
pub const PENDING_ENROLLMENT_LIFETIME_SECONDS: i64 = 10 * 60;
const NODE_STATE_VERSION: u32 = 3;
const LEGACY_NODE_STATE_VERSION: u32 = 1;
const RESULT_CHALLENGE_DOMAIN: &[u8] = b"TraceWeaver/M7/EnrollmentChallenge/v1\0";
const ACKNOWLEDGEMENT_CHALLENGE_DOMAIN: &[u8] = b"TraceWeaver/M7/EnrollmentAcknowledgement/v1\0";
pub(crate) const MAX_RESULT_PROOF_BYTES: usize = 80;
pub(crate) const RESULT_CHALLENGE_NONCE_BYTES: usize = 32;
const MAX_PRIVATE_KEY_DER_BYTES: usize = 1024;
const MAX_ISSUED_CERTIFICATE_DER_BYTES: usize = 4 * 1024;
const MAX_CERTIFICATE_DER_BYTES: usize = 16 * 1024;
const REQUEST_ID_RANDOM_BYTES: usize = 16;
const BEGIN_DOMAIN: &[u8] = b"TraceWeaver/M7/BeginEnrollment/v1\0";
const REQUEST_DIGEST_DOMAIN: &[u8] = b"TraceWeaver/M7/BeginRequest/v1\0";
static NODE_ENROLLMENT_STATE_LOCK: Mutex<()> = Mutex::new(());

/// Node invitation input assembled from an operator-authenticated invitation
/// file or other protected local input. Protocol v1 is fixed for this packet;
/// there is no version negotiation in the invitation input. The secret is redacted from Debug.
pub struct NodeEnrollmentInvitation {
    pub bootstrap: HubBootstrapView,
    pub invitation_id: String,
    secret: Zeroizing<String>,
}

impl NodeEnrollmentInvitation {
    pub fn new(
        bootstrap: HubBootstrapView,
        invitation_id: String,
        secret: String,
    ) -> Result<Self, String> {
        validate_bootstrap(&bootstrap)?;
        if !valid_invitation_id(&invitation_id) || !valid_secret_syntax(&secret) {
            return Err("invalid bounded enrollment invitation input".into());
        }
        Ok(Self {
            bootstrap,
            invitation_id,
            secret: Zeroizing::new(secret),
        })
    }
}

impl fmt::Debug for NodeEnrollmentInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeEnrollmentInvitation")
            .field("bootstrap", &self.bootstrap)
            .field("invitation_id", &self.invitation_id)
            .field("secret", &"[redacted]")
            .finish()
    }
}

/// The version-1 BeginEnrollment application message. The secret is available
/// only through a redacted accessor and is never included in Debug output.
pub struct BeginEnrollmentRequest {
    pub protocol_version: u32,
    pub hub_id: String,
    pub invitation_id: String,
    pub request_id: String,
    secret: Zeroizing<String>,
    pub csr_der: Vec<u8>,
    pub requested_alias: String,
    pub proof_signature_der: Vec<u8>,
}

pub(crate) struct BeginEnrollmentTransportFields {
    pub(crate) protocol_version: u32,
    pub(crate) hub_id: String,
    pub(crate) invitation_id: String,
    pub(crate) request_id: String,
    pub(crate) secret: Zeroizing<String>,
    pub(crate) csr_der: Vec<u8>,
    pub(crate) requested_alias: String,
    pub(crate) proof_signature_der: Vec<u8>,
}

impl BeginEnrollmentRequest {
    pub fn invitation_secret(&self) -> &str {
        self.secret.as_str()
    }

    /// Rebuild the existing domain request from the bounded protobuf transport
    /// representation. This keeps transport decoding from introducing a
    /// second enrollment validation model.
    pub(crate) fn from_transport_fields(
        fields: BeginEnrollmentTransportFields,
    ) -> Result<Self, String> {
        let request = Self {
            protocol_version: fields.protocol_version,
            hub_id: fields.hub_id,
            invitation_id: fields.invitation_id,
            request_id: fields.request_id,
            secret: fields.secret,
            csr_der: fields.csr_der,
            requested_alias: fields.requested_alias,
            proof_signature_der: fields.proof_signature_der,
        };
        validate_begin_bounds(&request)?;
        Ok(request)
    }
}

impl fmt::Debug for BeginEnrollmentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeginEnrollmentRequest")
            .field("protocol_version", &self.protocol_version)
            .field("hub_id", &self.hub_id)
            .field("invitation_id", &self.invitation_id)
            .field("request_id", &self.request_id)
            .field("invitation_secret", &"[redacted]")
            .field("csr_bytes", &self.csr_der.len())
            .field("requested_alias", &self.requested_alias)
            .field("proof_signature_bytes", &self.proof_signature_der.len())
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingEnrollmentReceipt {
    pub request_id: String,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub first_presented_at_unix: i64,
    pub approval_deadline_unix: i64,
}

/// Validate exact protocol framing, PKCS#10 proof, supported key type, and
/// domain-separated Begin proof without consulting invitation state.
pub(crate) fn validate_begin_request(
    request: &BeginEnrollmentRequest,
) -> Result<ValidatedBeginRequest, String> {
    validate_begin_bounds(request)?;

    let csr = parse_supported_csr(&request.csr_der)?;
    let csr_sha256 = hex_lower(&Sha256::digest(&request.csr_der));
    let public_key_sha256 = hex_lower(&Sha256::digest(csr.subject_public_key_info_der));
    let context = canonical_begin_context(
        &request.hub_id,
        &request.invitation_id,
        &request.request_id,
        &csr_sha256,
        &request.requested_alias,
        request.protocol_version,
    )?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, csr.public_key_sec1)
        .verify(&context, &request.proof_signature_der)
        .map_err(|_| "invalid enrollment proof of possession")?;

    let request_sha256 = digest_begin_request(&context, &request.proof_signature_der)?;
    Ok(ValidatedBeginRequest {
        request_id: request.request_id.clone(),
        protocol_version: request.protocol_version,
        csr_der: request.csr_der.clone(),
        csr_sha256,
        public_key_sha256,
        requested_alias: request.requested_alias.clone(),
        proof_signature_der: request.proof_signature_der.clone(),
        request_sha256,
    })
}

fn validate_begin_bounds(request: &BeginEnrollmentRequest) -> Result<(), String> {
    if request.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || !valid_hub_id(&request.hub_id)
        || !valid_invitation_id(&request.invitation_id)
        || !valid_request_id(&request.request_id)
        || !valid_alias(&request.requested_alias)
        || !valid_secret_syntax(request.invitation_secret())
        || request.csr_der.is_empty()
        || request.csr_der.len() > MAX_CSR_BYTES
        || request.proof_signature_der.is_empty()
        || request.proof_signature_der.len() > MAX_BEGIN_SIGNATURE_BYTES
    {
        return Err("invalid bounded BeginEnrollment request".into());
    }
    let framed_len = request
        .hub_id
        .len()
        .checked_add(request.invitation_id.len())
        .and_then(|n| n.checked_add(request.request_id.len()))
        .and_then(|n| n.checked_add(request.invitation_secret().len()))
        .and_then(|n| n.checked_add(request.csr_der.len()))
        .and_then(|n| n.checked_add(request.requested_alias.len()))
        .and_then(|n| n.checked_add(request.proof_signature_der.len()))
        .ok_or("BeginEnrollment request size overflow")?;
    if framed_len > MAX_BEGIN_REQUEST_BYTES {
        return Err("BeginEnrollment request exceeds its 20 KiB limit".into());
    }
    Ok(())
}
pub(crate) struct ValidatedBeginRequest {
    pub request_id: String,
    pub protocol_version: u32,
    pub csr_der: Vec<u8>,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub requested_alias: String,
    pub proof_signature_der: Vec<u8>,
    pub request_sha256: String,
}

/// Bounded durable data needed to review and retry one Pending request. It
/// intentionally omits the invitation secret and all private-key material.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingEnrollmentBinding {
    pub request_id: String,
    pub protocol_version: u32,
    pub csr_der_base64url: String,
    pub csr_sha256: String,
    pub public_key_sha256: String,
    pub requested_alias: String,
    pub proof_signature_base64url: String,
    pub begin_request_sha256: String,
    pub first_presented_at_unix: i64,
    pub approval_deadline_unix: i64,
}

impl PendingEnrollmentBinding {
    pub(crate) fn from_validated(
        value: ValidatedBeginRequest,
        first_presented_at_unix: i64,
    ) -> Result<Self, String> {
        let approval_deadline_unix = first_presented_at_unix
            .checked_add(PENDING_ENROLLMENT_LIFETIME_SECONDS)
            .filter(|value| valid_timestamp(*value))
            .ok_or("Pending enrollment deadline is out of range")?;
        Ok(Self {
            request_id: value.request_id,
            protocol_version: value.protocol_version,
            csr_der_base64url: URL_SAFE_NO_PAD.encode(value.csr_der),
            csr_sha256: value.csr_sha256,
            public_key_sha256: value.public_key_sha256,
            requested_alias: value.requested_alias,
            proof_signature_base64url: URL_SAFE_NO_PAD.encode(value.proof_signature_der),
            begin_request_sha256: value.request_sha256,
            first_presented_at_unix,
            approval_deadline_unix,
        })
    }

    pub(crate) fn receipt(&self) -> PendingEnrollmentReceipt {
        PendingEnrollmentReceipt {
            request_id: self.request_id.clone(),
            csr_sha256: self.csr_sha256.clone(),
            public_key_sha256: self.public_key_sha256.clone(),
            first_presented_at_unix: self.first_presented_at_unix,
            approval_deadline_unix: self.approval_deadline_unix,
        }
    }

    pub(crate) fn validate(
        &self,
        hub_id: &str,
        invitation_id: &str,
        invitation_created_at_unix: i64,
    ) -> Result<(), String> {
        if !valid_request_id(&self.request_id)
            || self.protocol_version != ENROLLMENT_PROTOCOL_VERSION
            || !valid_alias(&self.requested_alias)
            || !valid_digest(&self.csr_sha256)
            || !valid_digest(&self.public_key_sha256)
            || !valid_digest(&self.begin_request_sha256)
            || !valid_timestamp(self.first_presented_at_unix)
            || self.first_presented_at_unix
                >= invitation_created_at_unix + enrollment_invitation::INVITATION_LIFETIME_SECONDS
            || !valid_timestamp(self.approval_deadline_unix)
            || self.first_presented_at_unix < invitation_created_at_unix
            || self.approval_deadline_unix
                != self
                    .first_presented_at_unix
                    .checked_add(PENDING_ENROLLMENT_LIFETIME_SECONDS)
                    .ok_or("invalid Pending enrollment deadline")?
        {
            return Err("invalid persisted Pending enrollment metadata".into());
        }
        let csr_der = decode_bounded_base64(&self.csr_der_base64url, MAX_CSR_BYTES)
            .ok_or("invalid persisted Pending CSR encoding")?;
        let signature =
            decode_bounded_base64(&self.proof_signature_base64url, MAX_BEGIN_SIGNATURE_BYTES)
                .ok_or("invalid persisted Pending proof encoding")?;
        let request = BeginEnrollmentRequest {
            protocol_version: self.protocol_version,
            hub_id: hub_id.to_owned(),
            invitation_id: invitation_id.to_owned(),
            request_id: self.request_id.clone(),
            secret: Zeroizing::new(dummy_valid_secret()),
            csr_der,
            requested_alias: self.requested_alias.clone(),
            proof_signature_der: signature,
        };
        let validated = validate_begin_request(&request)?;
        if validated.csr_sha256 != self.csr_sha256
            || validated.public_key_sha256 != self.public_key_sha256
            || validated.request_sha256 != self.begin_request_sha256
        {
            return Err("persisted Pending enrollment binding is inconsistent".into());
        }
        Ok(())
    }
}

/// Accept and durably bind a valid request to one active invitation. The
/// invitation file lock serializes invitation consumption and exact retries.
pub fn begin_enrollment(
    config_path: &Path,
    request: &BeginEnrollmentRequest,
    now_unix: i64,
) -> Result<PendingEnrollmentReceipt, String> {
    begin_enrollment_inner(None, config_path, request, now_unix)
}

pub(crate) fn begin_enrollment_owned(
    owner: &enrollment_invitation::HubProvisioningOwner,
    config_path: &Path,
    request: &BeginEnrollmentRequest,
    now_unix: i64,
) -> Result<PendingEnrollmentReceipt, String> {
    begin_enrollment_inner(Some(owner), config_path, request, now_unix)
}

fn begin_enrollment_inner(
    owner: Option<&enrollment_invitation::HubProvisioningOwner>,
    config_path: &Path,
    request: &BeginEnrollmentRequest,
    now_unix: i64,
) -> Result<PendingEnrollmentReceipt, String> {
    validate_begin_bounds(request)?;
    if !valid_timestamp(now_unix) {
        return Err("invalid current Hub time".into());
    }
    let (bootstrap, _lock) = enrollment_invitation::store_access(config_path, owner)?;
    if request.hub_id != bootstrap.view.hub_id {
        return Err("enrollment Hub identity does not match this Hub".into());
    }
    let mut store = enrollment_invitation::load_store_for_request(&bootstrap, now_unix)?;
    if request.hub_id != store.hub_id {
        return Err("enrollment Hub identity does not match this Hub".into());
    }

    let index = store
        .invitations
        .iter()
        .position(|record| record.invitation_id == request.invitation_id)
        .ok_or("invalid enrollment invitation")?;
    if !enrollment_invitation::verify_secret(
        &store.invitations[index].verifier_sha256,
        request.invitation_secret(),
    ) {
        return Err("invalid enrollment invitation".into());
    }

    let request_sha256 = digest_bounded_begin_request(request)?;
    if let Some(existing) = &store.invitations[index].pending {
        if store.invitations[index].state != InvitationState::Pending {
            return Err("enrollment invitation is already consumed".into());
        }
        if existing.begin_request_sha256 == request_sha256
            && existing.request_id == request.request_id
        {
            return Ok(existing.receipt());
        }
        return Err("enrollment invitation is already bound to a different request".into());
    }
    if store.invitations[index].state != InvitationState::Created {
        return Err("enrollment invitation is not active".into());
    }
    if store.invitations[index].expires_at_unix <= now_unix {
        return Err("enrollment invitation is expired".into());
    }
    if store
        .invitations
        .iter()
        .filter_map(|record| record.pending.as_ref())
        .any(|pending| pending.request_id == request.request_id)
    {
        return Err("enrollment request ID is already bound to another request".into());
    }

    let validated = validate_begin_request(request)?;
    let binding = PendingEnrollmentBinding::from_validated(validated, now_unix)?;
    let receipt = binding.receipt();
    store.invitations[index].state = InvitationState::Pending;
    store.invitations[index].pending = Some(binding);

    let active = enrollment_invitation::active_enrollment_count(&store)?;
    enrollment_invitation::ensure_request_admission(&bootstrap, &store, active)?;
    enrollment_invitation::persist_store_for_request(&bootstrap, &store)?;
    Ok(receipt)
}

/// Generate or reload the exact Node key, CSR, request ID, proof, and protected
/// retry state before any caller transmits a Begin request.
pub fn prepare_node_enrollment(
    state_path: &Path,
    invitation: &NodeEnrollmentInvitation,
    requested_alias: &str,
) -> Result<BeginEnrollmentRequest, String> {
    let _guard = NODE_ENROLLMENT_STATE_LOCK
        .lock()
        .map_err(|_| "Node enrollment state lock poisoned")?;
    identity_config::validate_owner_private_state_path(state_path)?;
    validate_bootstrap(&invitation.bootstrap)?;
    if !valid_invitation_id(&invitation.invitation_id)
        || !valid_secret_syntax(invitation.secret.as_str())
        || !valid_alias(requested_alias)
    {
        return Err("invalid bounded enrollment preparation input".into());
    }

    match fs::symlink_metadata(state_path) {
        Ok(_) => {
            let state = load_node_enrollment_state(state_path)?;
            if state.bootstrap != invitation.bootstrap
                || state.invitation_id != invitation.invitation_id
                || state.requested_alias != requested_alias
            {
                return Err(
                    "existing Node enrollment transaction conflicts with this invitation".into(),
                );
            }
            state.into_begin_request()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let state = NodeEnrollmentState::new(invitation, requested_alias)?;
            match identity_config::create_new_json_atomic(state_path, &state) {
                Ok(()) => state.into_begin_request(),
                Err(_) => match fs::symlink_metadata(state_path) {
                    Ok(_) => {
                        let existing = load_node_enrollment_state(state_path)?;
                        if existing.bootstrap == invitation.bootstrap
                            && existing.invitation_id == invitation.invitation_id
                            && existing.requested_alias == requested_alias
                        {
                            existing.into_begin_request()
                        } else {
                            Err("existing Node enrollment transaction conflicts with this invitation".into())
                        }
                    }
                    Err(_) => Err("cannot persist protected Node enrollment state".into()),
                },
            }
        }
        Err(_) => Err("cannot inspect protected Node enrollment state".into()),
    }
}

/// Erase the invitation secret after the caller receives confirmation that
/// the Hub durably committed this exact Pending request.
/// Call only after the later pinned-TLS transport authenticates the receipt's
/// Hub source; matching receipt fields locally does not authenticate the source.
pub fn confirm_pending_enrollment(
    state_path: &Path,
    receipt: &PendingEnrollmentReceipt,
) -> Result<(), String> {
    identity_config::validate_owner_private_state_path(state_path)?;
    let mut state = load_node_enrollment_state(state_path)?;
    let request = state.to_begin_request_for_validation()?;
    let validated = validate_begin_request(&request)?;
    if receipt.request_id != state.request_id
        || receipt.csr_sha256 != validated.csr_sha256
        || receipt.public_key_sha256 != validated.public_key_sha256
        || !valid_timestamp(receipt.first_presented_at_unix)
        || !valid_timestamp(receipt.approval_deadline_unix)
        || receipt.approval_deadline_unix
            != receipt.first_presented_at_unix + PENDING_ENROLLMENT_LIFETIME_SECONDS
    {
        return Err("Pending receipt does not match the saved Node request".into());
    }
    if state.invitation_secret.take().is_some() {
        identity_config::write_replace_atomic(state_path, &state)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeEnrollmentState {
    schema_version: u32,
    bootstrap: HubBootstrapView,
    invitation_id: String,
    invitation_secret: Option<String>,
    request_id: String,
    protocol_version: u32,
    csr_der_base64url: String,
    requested_alias: String,
    proof_signature_base64url: String,
    private_key_pkcs8_base64url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<StoredEnrollmentResult>,
    #[serde(default)]
    enrollment_complete: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnrollmentResult {
    protocol_version: u32,
    hub_id: String,
    invitation_id: String,
    request_id: String,
    csr_sha256: String,
    public_key_sha256: String,
    node_id: String,
    ca_certificate_der_base64url: String,
    certificate_der_base64url: String,
    certificate_sha256: String,
    serial_hex: String,
    not_before_unix: i64,
    not_after_unix: i64,
}

/// Exact public certificate result durably retained in the protected Node
/// enrollment transaction. The private key is deliberately not exposed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledEnrollmentResult {
    pub hub_id: String,
    pub invitation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub certificate_der: Vec<u8>,
    pub certificate_sha256: String,
    pub serial_hex: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// Exact material needed to project a locally acknowledged result into the
/// normal Node configuration. This type is returned only after validating the
/// protected transaction and contains the original generated private key.
pub(crate) struct CompletedNodeJoinMaterial {
    pub bootstrap: HubBootstrapView,
    pub invitation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub private_key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub ca_certificate_der: Vec<u8>,
    pub node_certificate_der: Vec<u8>,
    pub public_key_sha256: String,
    pub node_certificate_sha256: String,
}

/// Public identity/result context retained by the Node for acknowledgement.
/// It contains no private key or invitation secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentAcknowledgementContext {
    pub hub_id: String,
    pub invitation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub certificate_sha256: String,
    pub completed: bool,
}

/// Validated, non-secret local transaction context for the supported Node CLI.
/// It deliberately excludes the invitation secret and private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEnrollmentLocalContext {
    pub bootstrap: HubBootstrapView,
    pub invitation_id: String,
    pub request_id: String,
    pub requested_alias: String,
    /// Digest of the SubjectPublicKeyInfo in the validated persisted CSR.
    pub public_key_sha256: String,
    /// True once an authenticated Pending receipt erased the saved invitation secret.
    pub pending_confirmed: bool,
    pub result_installed: bool,
    pub acknowledged: bool,
}

impl Drop for NodeEnrollmentState {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.invitation_secret {
            secret.zeroize();
        }
        self.private_key_pkcs8_base64url.zeroize();
    }
}

impl NodeEnrollmentState {
    fn new(invitation: &NodeEnrollmentInvitation, requested_alias: &str) -> Result<Self, String> {
        let key_pair = KeyPair::generate().map_err(|_| "cannot generate Node enrollment key")?;
        let private_key = Zeroizing::new(key_pair.serialize_der());
        if private_key.len() > MAX_PRIVATE_KEY_DER_BYTES {
            return Err("generated Node enrollment key exceeds its size limit".into());
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&key_pair)
            .map_err(|_| "cannot create Node enrollment CSR")?;
        let csr_der = csr.der().as_ref().to_vec();
        if csr_der.is_empty() || csr_der.len() > MAX_CSR_BYTES {
            return Err("generated Node enrollment CSR exceeds its size limit".into());
        }

        let request_id = new_request_id()?;
        let csr_sha256 = hex_lower(&Sha256::digest(&csr_der));
        let context = canonical_begin_context(
            &invitation.bootstrap.hub_id,
            &invitation.invitation_id,
            &request_id,
            &csr_sha256,
            requested_alias,
            ENROLLMENT_PROTOCOL_VERSION,
        )?;
        let rng = SystemRandom::new();
        let signer = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            private_key.as_slice(),
            &rng,
        )
        .map_err(|_| "cannot initialize Node enrollment signer")?;
        let proof_signature_der = signer
            .sign(&rng, &context)
            .map_err(|_| "cannot sign Node enrollment request")?
            .as_ref()
            .to_vec();

        let state = Self {
            schema_version: NODE_STATE_VERSION,
            bootstrap: invitation.bootstrap.clone(),
            invitation_id: invitation.invitation_id.clone(),
            invitation_secret: Some(invitation.secret.to_string()),
            request_id,
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            csr_der_base64url: URL_SAFE_NO_PAD.encode(csr_der),
            requested_alias: requested_alias.to_owned(),
            proof_signature_base64url: URL_SAFE_NO_PAD.encode(proof_signature_der),
            private_key_pkcs8_base64url: URL_SAFE_NO_PAD.encode(private_key.as_slice()),
            result: None,
            enrollment_complete: false,
        };
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.schema_version,
            LEGACY_NODE_STATE_VERSION | 2 | NODE_STATE_VERSION
        ) || !valid_invitation_id(&self.invitation_id)
            || !valid_request_id(&self.request_id)
            || self.protocol_version != ENROLLMENT_PROTOCOL_VERSION
            || !valid_alias(&self.requested_alias)
            || self
                .invitation_secret
                .as_deref()
                .is_some_and(|secret| !valid_secret_syntax(secret))
        {
            return Err("invalid protected Node enrollment state".into());
        }
        if self.result.is_some() && self.invitation_secret.is_some() {
            return Err("protected Node result still contains the invitation secret".into());
        }
        if self.enrollment_complete && self.result.is_none() {
            return Err("completed Node enrollment is missing its installed result".into());
        }
        if self.schema_version < NODE_STATE_VERSION && self.enrollment_complete {
            return Err("legacy Node enrollment state cannot be marked complete".into());
        }
        validate_bootstrap(&self.bootstrap)?;
        let csr_der = decode_bounded_base64(&self.csr_der_base64url, MAX_CSR_BYTES)
            .ok_or("invalid protected Node CSR encoding")?;
        let signature =
            decode_bounded_base64(&self.proof_signature_base64url, MAX_BEGIN_SIGNATURE_BYTES)
                .ok_or("invalid protected Node proof encoding")?;
        let private_key = Zeroizing::new(
            decode_bounded_base64(&self.private_key_pkcs8_base64url, MAX_PRIVATE_KEY_DER_BYTES)
                .ok_or("invalid protected Node private-key encoding")?,
        );
        let key_pair =
            KeyPair::try_from(private_key.as_slice()).map_err(|_| "invalid protected Node key")?;
        if key_pair.algorithm() != &PKCS_ECDSA_P256_SHA256 {
            return Err("unsupported protected Node key algorithm".into());
        }
        let parsed_csr = parse_supported_csr(&csr_der)?;
        if parsed_csr.subject_public_key_info_der != key_pair.public_key_der().as_slice() {
            return Err("protected Node key does not match the persisted CSR".into());
        }
        let request = BeginEnrollmentRequest {
            protocol_version: self.protocol_version,
            hub_id: self.bootstrap.hub_id.clone(),
            invitation_id: self.invitation_id.clone(),
            request_id: self.request_id.clone(),
            secret: Zeroizing::new(
                self.invitation_secret
                    .clone()
                    .unwrap_or_else(dummy_valid_secret),
            ),
            csr_der,
            requested_alias: self.requested_alias.clone(),
            proof_signature_der: signature,
        };
        validate_begin_request(&request)?;
        if self.schema_version == LEGACY_NODE_STATE_VERSION && self.result.is_some() {
            return Err("legacy Node enrollment state contains unsupported result data".into());
        }
        if let Some(result) = &self.result {
            validate_stored_result(self, result, None)?;
        }
        Ok(())
    }

    fn into_begin_request(self) -> Result<BeginEnrollmentRequest, String> {
        self.validate()?;
        if self.invitation_secret.is_none() {
            return Err("invitation secret was erased after Pending confirmation".into());
        }
        self.to_begin_request_for_validation()
    }

    fn to_begin_request_for_validation(&self) -> Result<BeginEnrollmentRequest, String> {
        self.validate()?;
        let secret = self
            .invitation_secret
            .clone()
            .unwrap_or_else(dummy_valid_secret);
        Ok(BeginEnrollmentRequest {
            protocol_version: self.protocol_version,
            hub_id: self.bootstrap.hub_id.clone(),
            invitation_id: self.invitation_id.clone(),
            request_id: self.request_id.clone(),
            secret: Zeroizing::new(secret),
            csr_der: decode_bounded_base64(&self.csr_der_base64url, MAX_CSR_BYTES)
                .ok_or("invalid protected Node CSR encoding")?,
            requested_alias: self.requested_alias.clone(),
            proof_signature_der: decode_bounded_base64(
                &self.proof_signature_base64url,
                MAX_BEGIN_SIGNATURE_BYTES,
            )
            .ok_or("invalid protected Node proof encoding")?,
        })
    }
}

fn load_node_enrollment_state(path: &Path) -> Result<NodeEnrollmentState, String> {
    identity_config::validate_owner_private_state_path(path)?;
    let mut state: NodeEnrollmentState =
        identity_config::read_bounded_json(path, "protected Node enrollment state")?;
    state.validate()?;
    if state.schema_version != NODE_STATE_VERSION {
        state.schema_version = NODE_STATE_VERSION;
        identity_config::write_replace_atomic(path, &state)?;
    }
    Ok(state)
}

/// Check the invitation's explicit Hub ID, CA certificate digest, server SPKI
/// pin, and expected server name against the certificate material supplied by
/// the caller. This is not a TLS client or handshake verifier.
pub fn validate_supplied_hub_peer_identity(
    bootstrap: &HubBootstrapView,
    observed_hub_id: &str,
    ca_certificate_der: &[u8],
    server_certificate_der: &[u8],
    now_unix: i64,
) -> Result<(), String> {
    validate_bootstrap(bootstrap)?;
    if observed_hub_id != bootstrap.hub_id {
        return Err("Hub identity does not match the pinned invitation".into());
    }
    if !valid_timestamp(now_unix)
        || ca_certificate_der.is_empty()
        || ca_certificate_der.len() > MAX_CERTIFICATE_DER_BYTES
        || server_certificate_der.is_empty()
        || server_certificate_der.len() > MAX_CERTIFICATE_DER_BYTES
        || hex_lower(&Sha256::digest(ca_certificate_der)) != bootstrap.ca_certificate_sha256
    {
        return Err("Hub CA material does not match the pinned invitation".into());
    }
    let (_, ca) =
        parse_x509_certificate(ca_certificate_der).map_err(|_| "invalid Hub CA certificate")?;
    let (_, server) = parse_x509_certificate(server_certificate_der)
        .map_err(|_| "invalid Hub server certificate")?;
    if ca.verify_signature(None).is_err()
        || ca.validity().not_before.timestamp() > now_unix
        || ca.validity().not_after.timestamp() <= now_unix
        || !ca
            .basic_constraints()
            .map_err(|_| "invalid Hub CA constraints")?
            .is_some_and(|extension| extension.value.ca)
        || !ca
            .key_usage()
            .map_err(|_| "invalid Hub CA key usage")?
            .is_some_and(|extension| extension.value.key_cert_sign())
        || server.issuer() != ca.subject()
        || server.verify_signature(Some(ca.public_key())).is_err()
    {
        return Err("Hub server certificate is not signed by the pinned CA".into());
    }
    if hex_lower(&Sha256::digest(server.public_key().raw)) != bootstrap.server_spki_sha256 {
        return Err("Hub server key does not match the pinned invitation".into());
    }
    if server
        .basic_constraints()
        .map_err(|_| "invalid Hub server constraints")?
        .is_some_and(|extension| extension.value.ca)
        || !server
            .extended_key_usage()
            .map_err(|_| "invalid Hub server extended key usage")?
            .is_some_and(|extension| extension.value.server_auth && !extension.value.client_auth)
        || server.validity().not_before.timestamp() > now_unix
        || server.validity().not_after.timestamp() <= now_unix
    {
        return Err("Hub server certificate is not valid for enrollment".into());
    }
    let san = server
        .subject_alternative_name()
        .map_err(|_| "invalid Hub server SAN")?
        .ok_or("Hub server certificate has no SAN")?;
    let expected_ip = bootstrap.expected_tls_server_name.parse::<IpAddr>().ok();
    let name_matches = san
        .value
        .general_names
        .iter()
        .any(|general_name| match general_name {
            GeneralName::IPAddress(bytes) => match expected_ip {
                Some(IpAddr::V4(ip)) => *bytes == ip.octets().as_slice(),
                Some(IpAddr::V6(ip)) => *bytes == ip.octets().as_slice(),
                None => false,
            },
            GeneralName::DNSName(name) => {
                expected_ip.is_none()
                    && name.eq_ignore_ascii_case(&bootstrap.expected_tls_server_name)
            }
            _ => false,
        });
    if !name_matches {
        return Err("Hub server name does not match the pinned invitation".into());
    }
    Ok(())
}

struct ParsedCsr {
    subject_public_key_info_der: Vec<u8>,
    public_key_sec1: Vec<u8>,
}

pub(crate) fn csr_subject_public_key_info(csr_der: &[u8]) -> Result<Vec<u8>, String> {
    Ok(parse_supported_csr(csr_der)?.subject_public_key_info_der)
}

fn parse_supported_csr(csr_der: &[u8]) -> Result<ParsedCsr, String> {
    if csr_der.is_empty() || csr_der.len() > MAX_CSR_BYTES {
        return Err("CSR exceeds its 16 KiB limit".into());
    }
    let params = CertificateSigningRequestParams::from_der(&csr_der.into())
        .map_err(|_| "invalid or unsupported PKCS#10 CSR")?;
    if params.public_key.algorithm() != &PKCS_ECDSA_P256_SHA256
        || params.params.distinguished_name.iter().next().is_some()
        || !params.params.subject_alt_names.is_empty()
        || !params.params.key_usages.is_empty()
        || !params.params.extended_key_usages.is_empty()
        || params.params.is_ca != IsCa::NoCa
    {
        return Err("CSR uses an unsupported key, subject, or extension".into());
    }
    let (remaining, csr) =
        X509CertificationRequest::from_der(csr_der).map_err(|_| "invalid PKCS#10 CSR")?;
    if !remaining.is_empty() || csr.verify_signature().is_err() {
        return Err("invalid PKCS#10 CSR signature".into());
    }
    Ok(ParsedCsr {
        subject_public_key_info_der: csr.certification_request_info.subject_pki.raw.to_vec(),
        public_key_sec1: csr
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref()
            .to_vec(),
    })
}

fn canonical_begin_context(
    hub_id: &str,
    invitation_id: &str,
    request_id: &str,
    csr_sha256: &str,
    alias: &str,
    protocol_version: u32,
) -> Result<Vec<u8>, String> {
    let mut output = Vec::with_capacity(256);
    output.extend_from_slice(BEGIN_DOMAIN);
    for field in [
        hub_id.as_bytes(),
        invitation_id.as_bytes(),
        request_id.as_bytes(),
        csr_sha256.as_bytes(),
        alias.as_bytes(),
    ] {
        let size = u32::try_from(field.len()).map_err(|_| "Begin context field is too large")?;
        output.extend_from_slice(&size.to_be_bytes());
        output.extend_from_slice(field);
    }
    output.extend_from_slice(&protocol_version.to_be_bytes());
    Ok(output)
}

fn digest_begin_request(context: &[u8], signature: &[u8]) -> Result<String, String> {
    let signature_len =
        u32::try_from(signature.len()).map_err(|_| "Begin signature is too large")?;
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DIGEST_DOMAIN);
    hasher.update(context);
    hasher.update(signature_len.to_be_bytes());
    hasher.update(signature);
    Ok(hex_lower(&hasher.finalize()))
}

fn digest_bounded_begin_request(request: &BeginEnrollmentRequest) -> Result<String, String> {
    let csr_sha256 = hex_lower(&Sha256::digest(&request.csr_der));
    let context = canonical_begin_context(
        &request.hub_id,
        &request.invitation_id,
        &request.request_id,
        &csr_sha256,
        &request.requested_alias,
        request.protocol_version,
    )?;
    digest_begin_request(&context, &request.proof_signature_der)
}
pub(crate) fn canonical_result_challenge_context(
    hub_id: &str,
    invitation_id: &str,
    request_id: &str,
    csr_sha256: &str,
    protocol_version: u32,
    nonce: &[u8],
) -> Result<Vec<u8>, String> {
    if nonce.len() != RESULT_CHALLENGE_NONCE_BYTES {
        return Err("invalid result challenge nonce".into());
    }
    let mut output = Vec::with_capacity(256);
    output.extend_from_slice(RESULT_CHALLENGE_DOMAIN);
    for field in [
        hub_id.as_bytes(),
        invitation_id.as_bytes(),
        request_id.as_bytes(),
        csr_sha256.as_bytes(),
        b"result".as_slice(),
        nonce,
    ] {
        let size = u32::try_from(field.len()).map_err(|_| "result challenge field is too large")?;
        output.extend_from_slice(&size.to_be_bytes());
        output.extend_from_slice(field);
    }
    output.extend_from_slice(&protocol_version.to_be_bytes());
    Ok(output)
}

pub(crate) fn verify_result_challenge_proof(
    hub_id: &str,
    invitation_id: &str,
    pending: &PendingEnrollmentBinding,
    nonce: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if !valid_request_id(&pending.request_id)
        || nonce.len() != RESULT_CHALLENGE_NONCE_BYTES
        || signature.is_empty()
        || signature.len() > MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid result proof".into());
    }
    let csr_der = decode_bounded_base64(&pending.csr_der_base64url, MAX_CSR_BYTES)
        .ok_or("invalid Pending CSR encoding")?;
    let parsed = parse_supported_csr(&csr_der)?;
    if hex_lower(&Sha256::digest(&csr_der)) != pending.csr_sha256 {
        return Err("Pending CSR digest does not match its binding".into());
    }
    let context = canonical_result_challenge_context(
        hub_id,
        invitation_id,
        &pending.request_id,
        &pending.csr_sha256,
        pending.protocol_version,
        nonce,
    )?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, parsed.public_key_sec1)
        .verify(&context, signature)
        .map_err(|_| "invalid result proof".into())
}

pub(crate) fn sign_result_challenge_proof(
    state_path: &Path,
    nonce: &[u8],
) -> Result<Vec<u8>, String> {
    let state = load_node_enrollment_state(state_path)?;
    if state.invitation_secret.is_some() || nonce.len() != RESULT_CHALLENGE_NONCE_BYTES {
        return Err("Node transaction is not ready for result delivery".into());
    }
    let csr_der = decode_bounded_base64(&state.csr_der_base64url, MAX_CSR_BYTES)
        .ok_or("invalid protected Node CSR encoding")?;
    let csr_sha256 = hex_lower(&Sha256::digest(&csr_der));
    let context = canonical_result_challenge_context(
        &state.bootstrap.hub_id,
        &state.invitation_id,
        &state.request_id,
        &csr_sha256,
        state.protocol_version,
        nonce,
    )?;
    let private_key = Zeroizing::new(
        decode_bounded_base64(
            &state.private_key_pkcs8_base64url,
            MAX_PRIVATE_KEY_DER_BYTES,
        )
        .ok_or("invalid protected Node private-key encoding")?,
    );
    let rng = SystemRandom::new();
    let signer = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        private_key.as_slice(),
        &rng,
    )
    .map_err(|_| "invalid protected Node signing key")?;
    signer
        .sign(&rng, &context)
        .map(|signature| signature.as_ref().to_vec())
        .map_err(|_| "cannot sign enrollment result challenge".into())
}

fn validate_stored_result(
    state: &NodeEnrollmentState,
    result: &StoredEnrollmentResult,
    now_unix: Option<i64>,
) -> Result<(), String> {
    if result.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || result.hub_id != state.bootstrap.hub_id
        || result.invitation_id != state.invitation_id
        || result.request_id != state.request_id
        || !identity_config::valid_generated_node_id(&result.node_id)
        || !valid_digest(&result.csr_sha256)
        || !valid_digest(&result.public_key_sha256)
        || !valid_digest(&result.certificate_sha256)
        || !valid_timestamp(result.not_before_unix)
        || !valid_timestamp(result.not_after_unix)
        || result.not_before_unix >= result.not_after_unix
        || result.not_after_unix.saturating_sub(result.not_before_unix) > 90 * 24 * 60 * 60
        || !valid_timestamp(now_unix.unwrap_or(0))
    {
        return Err("invalid stored enrollment result metadata".into());
    }
    let ca_der = decode_bounded_base64(
        &result.ca_certificate_der_base64url,
        MAX_CERTIFICATE_DER_BYTES,
    )
    .ok_or("invalid stored Hub CA encoding")?;
    if hex_lower(&Sha256::digest(&ca_der)) != state.bootstrap.ca_certificate_sha256 {
        return Err("stored Hub CA does not match the invitation pin".into());
    }
    let (ca_remaining, ca) =
        parse_x509_certificate(&ca_der).map_err(|_| "invalid stored Hub CA certificate")?;
    if !ca_remaining.is_empty()
        || ca.verify_signature(None).is_err()
        || !ca
            .basic_constraints()
            .map_err(|_| "invalid stored Hub CA constraints")?
            .is_some_and(|extension| extension.value.ca)
        || !ca
            .key_usage()
            .map_err(|_| "invalid stored Hub CA key usage")?
            .is_some_and(|extension| extension.value.key_cert_sign())
    {
        return Err("stored Hub CA is invalid".into());
    }
    let csr_der = decode_bounded_base64(&state.csr_der_base64url, MAX_CSR_BYTES)
        .ok_or("invalid protected Node CSR encoding")?;
    let parsed_csr = parse_supported_csr(&csr_der)?;
    if result.csr_sha256 != hex_lower(&Sha256::digest(&csr_der))
        || result.public_key_sha256
            != hex_lower(&Sha256::digest(&parsed_csr.subject_public_key_info_der))
    {
        return Err("stored enrollment result does not match the protected CSR".into());
    }
    let certificate_der = decode_bounded_base64(
        &result.certificate_der_base64url,
        MAX_ISSUED_CERTIFICATE_DER_BYTES,
    )
    .ok_or("invalid stored Node certificate encoding")?;
    let (certificate_remaining, certificate) =
        parse_x509_certificate(&certificate_der).map_err(|_| "invalid stored Node certificate")?;
    let leaf_nb = certificate.validity().not_before.timestamp();
    let leaf_na = certificate.validity().not_after.timestamp();
    if !certificate_remaining.is_empty()
        || hex_lower(&Sha256::digest(&certificate_der)) != result.certificate_sha256
        || hex_lower(certificate.raw_serial()) != result.serial_hex
        || leaf_nb != result.not_before_unix
        || leaf_na != result.not_after_unix
        || certificate.issuer() != ca.subject()
        || certificate.verify_signature(Some(ca.public_key())).is_err()
        || certificate.tbs_certificate.subject_pki.raw != parsed_csr.subject_public_key_info_der
        || leaf_nb < ca.validity().not_before.timestamp()
        || leaf_na > ca.validity().not_after.timestamp()
        || certificate.extensions_map().is_err()
        || certificate.extensions().iter().any(|extension| {
            extension.parsed_extension().error().is_some()
                || (extension.critical
                    && !matches!(
                        extension.parsed_extension(),
                        ParsedExtension::BasicConstraints(_) | ParsedExtension::KeyUsage(_)
                    ))
        })
        || !certificate
            .basic_constraints()
            .map_err(|_| "invalid stored Node CA constraints")?
            .is_some_and(|extension| {
                !extension.value.ca && extension.value.path_len_constraint.is_none()
            })
        || certificate
            .key_usage()
            .map_err(|_| "invalid stored Node key usage")?
            .is_none_or(|extension| extension.value.flags != 1)
        || !certificate
            .extended_key_usage()
            .map_err(|_| "invalid stored Node extended key usage")?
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
        || !certificate
            .subject_alternative_name()
            .map_err(|_| "invalid stored Node URI SAN")?
            .is_some_and(|extension| {
                matches!(
                    extension.value.general_names.as_slice(),
                    [GeneralName::URI(uri)] if *uri == enrollment_invitation::node_uri_san(&result.node_id)
                )
            })
    {
        return Err("stored Node certificate failed constrained validation".into());
    }
    if let Some(now) = now_unix {
        if !valid_timestamp(now)
            || now < leaf_nb
            || now >= leaf_na
            || now < ca.validity().not_before.timestamp()
            || now >= ca.validity().not_after.timestamp()
        {
            return Err("issued Node certificate is not currently valid".into());
        }
    }
    Ok(())
}

fn result_view(result: &StoredEnrollmentResult) -> Result<InstalledEnrollmentResult, String> {
    Ok(InstalledEnrollmentResult {
        hub_id: result.hub_id.clone(),
        invitation_id: result.invitation_id.clone(),
        request_id: result.request_id.clone(),
        node_id: result.node_id.clone(),
        certificate_der: decode_bounded_base64(
            &result.certificate_der_base64url,
            MAX_ISSUED_CERTIFICATE_DER_BYTES,
        )
        .ok_or("invalid stored Node certificate encoding")?,
        certificate_sha256: result.certificate_sha256.clone(),
        serial_hex: result.serial_hex.clone(),
        not_before_unix: result.not_before_unix,
        not_after_unix: result.not_after_unix,
    })
}

pub fn installed_enrollment_result(
    state_path: &Path,
) -> Result<Option<InstalledEnrollmentResult>, String> {
    let state = load_node_enrollment_state(state_path)?;
    state.result.as_ref().map(result_view).transpose()
}

/// Read only the validated public transaction context required by fetch/ack
/// commands. No invitation secret or private key is returned.
pub fn node_enrollment_local_context(
    state_path: &Path,
) -> Result<NodeEnrollmentLocalContext, String> {
    let state = load_node_enrollment_state(state_path)?;
    let request = state.to_begin_request_for_validation()?;
    let validated = validate_begin_request(&request)?;
    Ok(NodeEnrollmentLocalContext {
        bootstrap: state.bootstrap.clone(),
        invitation_id: state.invitation_id.clone(),
        request_id: state.request_id.clone(),
        requested_alias: state.requested_alias.clone(),
        public_key_sha256: validated.public_key_sha256,
        pending_confirmed: state.invitation_secret.is_none(),
        result_installed: state.result.is_some(),
        acknowledged: state.enrollment_complete,
    })
}

/// Return the original identity material only after the protected transaction
/// is locally completed and its exact issued result has passed validation.
pub(crate) fn completed_node_join_material(
    state_path: &Path,
) -> Result<CompletedNodeJoinMaterial, String> {
    let state = load_node_enrollment_state(state_path)?;
    if !state.enrollment_complete || state.invitation_secret.is_some() {
        return Err("Node enrollment acknowledgement is not complete".into());
    }
    let result = state
        .result
        .as_ref()
        .ok_or("completed Node enrollment is missing its installed result")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "local clock is invalid")?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "local clock is invalid")?;
    validate_stored_result(&state, result, Some(now))?;
    Ok(CompletedNodeJoinMaterial {
        bootstrap: state.bootstrap.clone(),
        invitation_id: state.invitation_id.clone(),
        request_id: state.request_id.clone(),
        node_id: result.node_id.clone(),
        private_key_pkcs8_der: Zeroizing::new(
            decode_bounded_base64(
                &state.private_key_pkcs8_base64url,
                MAX_PRIVATE_KEY_DER_BYTES,
            )
            .ok_or("invalid protected Node private-key encoding")?,
        ),
        ca_certificate_der: decode_bounded_base64(
            &result.ca_certificate_der_base64url,
            MAX_CERTIFICATE_DER_BYTES,
        )
        .ok_or("invalid stored Hub CA encoding")?,
        node_certificate_der: decode_bounded_base64(
            &result.certificate_der_base64url,
            MAX_ISSUED_CERTIFICATE_DER_BYTES,
        )
        .ok_or("invalid stored Node certificate encoding")?,
        public_key_sha256: result.public_key_sha256.clone(),
        node_certificate_sha256: result.certificate_sha256.clone(),
    })
}

pub(crate) fn remove_completed_node_join_state(
    state_path: &Path,
    expected: &CompletedNodeJoinMaterial,
) -> Result<(), String> {
    let _guard = NODE_ENROLLMENT_STATE_LOCK
        .lock()
        .map_err(|_| "Node enrollment state lock poisoned")?;
    let state = load_node_enrollment_state(state_path)?;
    if !state.enrollment_complete || state.invitation_secret.is_some() || state.result.is_none() {
        return Err("cannot remove an incomplete Node enrollment transaction".into());
    }
    let result = state.result.as_ref().expect("checked result presence");
    let private_key = decode_bounded_base64(
        &state.private_key_pkcs8_base64url,
        MAX_PRIVATE_KEY_DER_BYTES,
    )
    .ok_or("invalid protected Node private-key encoding")?;
    let ca_der = decode_bounded_base64(
        &result.ca_certificate_der_base64url,
        MAX_CERTIFICATE_DER_BYTES,
    )
    .ok_or("invalid stored Hub CA encoding")?;
    let certificate_der = decode_bounded_base64(
        &result.certificate_der_base64url,
        MAX_ISSUED_CERTIFICATE_DER_BYTES,
    )
    .ok_or("invalid stored Node certificate encoding")?;
    if state.bootstrap != expected.bootstrap
        || state.invitation_id != expected.invitation_id
        || state.request_id != expected.request_id
        || result.node_id != expected.node_id
        || result.public_key_sha256 != expected.public_key_sha256
        || result.certificate_sha256 != expected.node_certificate_sha256
        || private_key.as_slice() != expected.private_key_pkcs8_der.as_slice()
        || ca_der != expected.ca_certificate_der
        || certificate_der != expected.node_certificate_der
    {
        return Err("completed Node transaction changed after configuration projection".into());
    }
    identity_config::validate_owner_private_state_path(state_path)?;
    std::fs::remove_file(state_path)
        .map_err(|_| "cannot remove completed Node enrollment transaction".to_owned())
}

pub fn enrollment_acknowledgement_context(
    state_path: &Path,
    expected_bootstrap: &HubBootstrapView,
) -> Result<EnrollmentAcknowledgementContext, String> {
    let state = load_node_enrollment_state(state_path)?;
    if &state.bootstrap != expected_bootstrap {
        return Err("Node transaction does not match the pinned Hub invitation".into());
    }
    if state.invitation_secret.is_some() {
        return Err("confirm the Pending receipt before acknowledgement".into());
    }
    let result = state
        .result
        .as_ref()
        .ok_or("Node has not installed its issued enrollment result")?;
    Ok(EnrollmentAcknowledgementContext {
        hub_id: state.bootstrap.hub_id.clone(),
        invitation_id: state.invitation_id.clone(),
        request_id: state.request_id.clone(),
        node_id: result.node_id.clone(),
        certificate_sha256: result.certificate_sha256.clone(),
        completed: state.enrollment_complete,
    })
}

pub(crate) fn mark_enrollment_acknowledged(
    state_path: &Path,
    request_id: &str,
    node_id: &str,
    certificate_sha256: &str,
) -> Result<InstalledEnrollmentResult, String> {
    let mut state = load_node_enrollment_state(state_path)?;
    let result = state
        .result
        .as_ref()
        .ok_or("Node has not installed its issued enrollment result")?;
    if request_id != state.request_id
        || node_id != result.node_id
        || certificate_sha256 != result.certificate_sha256
    {
        return Err("Hub acknowledgement conflicts with the installed enrollment result".into());
    }
    if !state.enrollment_complete {
        state.enrollment_complete = true;
        identity_config::write_replace_atomic(state_path, &state)?;
    }
    result_view(
        state
            .result
            .as_ref()
            .ok_or("Node result was not installed")?,
    )
}

pub(crate) fn install_delivered_enrollment_result(
    state_path: &Path,
    ca_certificate_der: &[u8],
    delivered: &enrollment_invitation::DeliveredEnrollmentResult,
    now_unix: i64,
) -> Result<InstalledEnrollmentResult, String> {
    let mut state = load_node_enrollment_state(state_path)?;
    if state.invitation_secret.is_some() {
        return Err("confirm the Pending receipt before fetching the result".into());
    }
    let candidate = StoredEnrollmentResult {
        protocol_version: delivered.protocol_version,
        hub_id: delivered.hub_id.clone(),
        invitation_id: delivered.invitation_id.clone(),
        request_id: delivered.request_id.clone(),
        csr_sha256: delivered.csr_sha256.clone(),
        public_key_sha256: delivered.public_key_sha256.clone(),
        node_id: delivered.node_id.clone(),
        ca_certificate_der_base64url: URL_SAFE_NO_PAD.encode(ca_certificate_der),
        certificate_der_base64url: URL_SAFE_NO_PAD.encode(&delivered.certificate_der),
        certificate_sha256: delivered.certificate_sha256.clone(),
        serial_hex: delivered.serial_hex.clone(),
        not_before_unix: delivered.not_before_unix,
        not_after_unix: delivered.not_after_unix,
    };
    if let Some(existing) = &state.result {
        if existing != &candidate {
            return Err("existing Node enrollment result conflicts with the Hub result".into());
        }
        return result_view(existing);
    }
    validate_stored_result(&state, &candidate, Some(now_unix))?;
    state.result = Some(candidate);
    identity_config::write_replace_atomic(state_path, &state)?;
    result_view(
        state
            .result
            .as_ref()
            .ok_or("Node result was not installed")?,
    )
}
fn validate_bootstrap(value: &HubBootstrapView) -> Result<(), String> {
    let endpoint_authority = value
        .endpoint
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or_default();
    if !valid_hub_id(&value.hub_id)
        || !valid_text(&value.endpoint, 4096)
        || !value.endpoint.starts_with("https://")
        || endpoint_authority.is_empty()
        || endpoint_authority.starts_with(':')
        || endpoint_authority.contains('@')
        || tonic::transport::Endpoint::from_shared(value.endpoint.clone()).is_err()
        || !valid_text(&value.expected_tls_server_name, 253)
        || value
            .expected_tls_server_name
            .bytes()
            .any(|byte| byte.is_ascii_whitespace())
        || !valid_digest(&value.ca_certificate_sha256)
        || !valid_digest(&value.server_spki_sha256)
    {
        return Err("invalid bounded Hub enrollment pins".into());
    }
    Ok(())
}

fn valid_alias(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_DISPLAY_NAME_BYTES
        && !value.chars().any(char::is_control)
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn valid_hub_id(value: &str) -> bool {
    valid_generated_id(value, "hub")
}

pub(crate) fn valid_invitation_id(value: &str) -> bool {
    valid_generated_id(value, "inv")
}

pub(crate) fn valid_request_id(value: &str) -> bool {
    valid_generated_id(value, "req")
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

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_timestamp(value: i64) -> bool {
    (0..=253_402_300_799).contains(&value)
}

fn valid_secret_syntax(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        && URL_SAFE_NO_PAD
            .decode(value)
            .ok()
            .filter(|decoded| decoded.len() == 32 && URL_SAFE_NO_PAD.encode(decoded) == value)
            .is_some()
}

fn decode_bounded_base64(value: &str, maximum: usize) -> Option<Vec<u8>> {
    if value.len() > maximum.saturating_mul(4).div_ceil(3) + 4 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    if decoded.is_empty() || decoded.len() > maximum || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return None;
    }
    Some(decoded)
}

pub(crate) struct AcknowledgementChallengeFields<'a> {
    pub(crate) hub_id: &'a str,
    pub(crate) invitation_id: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) csr_sha256: &'a str,
    pub(crate) node_id: &'a str,
    pub(crate) certificate_sha256: &'a str,
    pub(crate) protocol_version: u32,
    pub(crate) nonce: &'a [u8],
}

pub(crate) fn canonical_acknowledgement_challenge_context(
    fields: AcknowledgementChallengeFields<'_>,
) -> Result<Vec<u8>, String> {
    let AcknowledgementChallengeFields {
        hub_id,
        invitation_id,
        request_id,
        csr_sha256,
        node_id,
        certificate_sha256,
        protocol_version,
        nonce,
    } = fields;
    if nonce.len() != RESULT_CHALLENGE_NONCE_BYTES
        || !valid_hub_id(hub_id)
        || !valid_invitation_id(invitation_id)
        || !valid_request_id(request_id)
        || !valid_digest(csr_sha256)
        || !identity_config::valid_generated_node_id(node_id)
        || !valid_digest(certificate_sha256)
        || protocol_version != ENROLLMENT_PROTOCOL_VERSION
    {
        return Err("invalid enrollment acknowledgement context".into());
    }
    let mut output = Vec::with_capacity(512);
    output.extend_from_slice(ACKNOWLEDGEMENT_CHALLENGE_DOMAIN);
    for field in [
        hub_id.as_bytes(),
        invitation_id.as_bytes(),
        request_id.as_bytes(),
        csr_sha256.as_bytes(),
        node_id.as_bytes(),
        certificate_sha256.as_bytes(),
        b"acknowledge".as_slice(),
        nonce,
    ] {
        let size =
            u32::try_from(field.len()).map_err(|_| "acknowledgement context field is too large")?;
        output.extend_from_slice(&size.to_be_bytes());
        output.extend_from_slice(field);
    }
    output.extend_from_slice(&protocol_version.to_be_bytes());
    Ok(output)
}

pub(crate) fn verify_acknowledgement_challenge_proof(
    hub_id: &str,
    invitation_id: &str,
    pending: &PendingEnrollmentBinding,
    node_id: &str,
    certificate_sha256: &str,
    nonce: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if !valid_request_id(&pending.request_id)
        || nonce.len() != RESULT_CHALLENGE_NONCE_BYTES
        || signature.is_empty()
        || signature.len() > MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid enrollment acknowledgement proof".into());
    }
    let csr_der = decode_bounded_base64(&pending.csr_der_base64url, MAX_CSR_BYTES)
        .ok_or("invalid Pending CSR encoding")?;
    let parsed = parse_supported_csr(&csr_der)?;
    if hex_lower(&Sha256::digest(&csr_der)) != pending.csr_sha256 {
        return Err("Pending CSR digest does not match its binding".into());
    }
    let context = canonical_acknowledgement_challenge_context(AcknowledgementChallengeFields {
        hub_id,
        invitation_id,
        request_id: &pending.request_id,
        csr_sha256: &pending.csr_sha256,
        node_id,
        certificate_sha256,
        protocol_version: pending.protocol_version,
        nonce,
    })?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, parsed.public_key_sec1)
        .verify(&context, signature)
        .map_err(|_| "invalid enrollment acknowledgement proof".into())
}

pub(crate) fn sign_acknowledgement_challenge_proof(
    state_path: &Path,
    nonce: &[u8],
) -> Result<Vec<u8>, String> {
    let state = load_node_enrollment_state(state_path)?;
    if state.invitation_secret.is_some() || state.enrollment_complete {
        return Err("Node transaction is not ready for acknowledgement".into());
    }
    let result = state
        .result
        .as_ref()
        .ok_or("Node has not installed its issued enrollment result")?;
    let csr_der = decode_bounded_base64(&state.csr_der_base64url, MAX_CSR_BYTES)
        .ok_or("invalid protected Node CSR encoding")?;
    if hex_lower(&Sha256::digest(&csr_der)) != result.csr_sha256 {
        return Err("installed result does not match the protected CSR".into());
    }
    let context = canonical_acknowledgement_challenge_context(AcknowledgementChallengeFields {
        hub_id: &state.bootstrap.hub_id,
        invitation_id: &state.invitation_id,
        request_id: &state.request_id,
        csr_sha256: &result.csr_sha256,
        node_id: &result.node_id,
        certificate_sha256: &result.certificate_sha256,
        protocol_version: state.protocol_version,
        nonce,
    })?;
    let private_key = Zeroizing::new(
        decode_bounded_base64(
            &state.private_key_pkcs8_base64url,
            MAX_PRIVATE_KEY_DER_BYTES,
        )
        .ok_or("invalid protected Node private-key encoding")?,
    );
    let rng = SystemRandom::new();
    let signer = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        private_key.as_slice(),
        &rng,
    )
    .map_err(|_| "invalid protected Node signing key")?;
    signer
        .sign(&rng, &context)
        .map(|signature| signature.as_ref().to_vec())
        .map_err(|_| "cannot sign enrollment acknowledgement".into())
}

fn new_request_id() -> Result<String, String> {
    let mut random = [0u8; REQUEST_ID_RANDOM_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| "operating-system random source unavailable")?;
    Ok(format!("req-{}", hex_lower(&random)))
}

fn hex_lower(value: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn dummy_valid_secret() -> String {
    URL_SAFE_NO_PAD.encode([0u8; 32])
}
pub(crate) fn result_delivery_context(
    state_path: &Path,
    expected_bootstrap: &HubBootstrapView,
) -> Result<(String, Option<InstalledEnrollmentResult>), String> {
    let state = load_node_enrollment_state(state_path)?;
    if &state.bootstrap != expected_bootstrap {
        return Err("Node transaction does not match the pinned Hub invitation".into());
    }
    if state.invitation_secret.is_some() {
        return Err("confirm the Pending receipt before fetching the result".into());
    }
    Ok((
        state.request_id.clone(),
        state.result.as_ref().map(result_view).transpose()?,
    ))
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::enrollment_invitation::{self, InvitationState};
    use crate::identity_config;
    use std::path::PathBuf;

    const NOW: i64 = 1_700_000_000;

    struct TestHub {
        root: PathBuf,
        config: PathBuf,
    }

    impl TestHub {
        fn new(label: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let mut random = [0u8; 8];
            rand::rngs::OsRng.try_fill_bytes(&mut random).unwrap();
            let root = std::env::temp_dir().join(format!(
                "tw-request-{label}-{}-{}",
                std::process::id(),
                hex_lower(&random)
            ));
            fs::create_dir_all(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let config = root.join("hub.json");
            crate::managed_pki::initialize_hub(
                &crate::managed_pki::HubInitOptions::loopback(config.clone()),
                "test-secret-passphrase",
            )
            .unwrap();
            let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config).unwrap();
            let mut store: enrollment_invitation::InvitationStore =
                identity_config::read_bounded_json(
                    &bootstrap.paths.provisioning_state,
                    "test provisioning state",
                )
                .unwrap();
            store.last_observed_time_unix = NOW;
            identity_config::write_replace_atomic(&bootstrap.paths.provisioning_state, &store)
                .unwrap();
            Self { root, config }
        }

        fn invitation(&self, now: i64) -> enrollment_invitation::CreatedInvitation {
            enrollment_invitation::create_invitation(&self.config, Some("test-node"), now).unwrap()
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

    fn prepare(
        hub: &TestHub,
        invitation: &enrollment_invitation::CreatedInvitation,
        label: &str,
    ) -> (PathBuf, NodeEnrollmentInvitation, BeginEnrollmentRequest) {
        let state_path = hub.root.join(format!("{label}.node-state.json"));
        let node_invitation = NodeEnrollmentInvitation::new(
            invitation.bootstrap.clone(),
            invitation.invitation_id.clone(),
            invitation.code.to_string(),
        )
        .unwrap();
        let request = prepare_node_enrollment(&state_path, &node_invitation, "node-a").unwrap();
        (state_path, node_invitation, request)
    }

    fn copy_request(request: &BeginEnrollmentRequest) -> BeginEnrollmentRequest {
        BeginEnrollmentRequest {
            protocol_version: request.protocol_version,
            hub_id: request.hub_id.clone(),
            invitation_id: request.invitation_id.clone(),
            request_id: request.request_id.clone(),
            secret: Zeroizing::new(request.invitation_secret().to_owned()),
            csr_der: request.csr_der.clone(),
            requested_alias: request.requested_alias.clone(),
            proof_signature_der: request.proof_signature_der.clone(),
        }
    }

    #[test]
    fn owner_rejects_valid_key_acknowledgements_from_every_preissued_state() {
        let hub = TestHub::new("preissued-ack-states");
        let cases = [
            ("created", InvitationState::Created),
            ("pending", InvitationState::Pending),
            ("approved", InvitationState::Approved),
            ("rejected", InvitationState::Rejected),
            ("expired", InvitationState::Expired),
            ("cancelled", InvitationState::Cancelled),
        ];
        for (index, (label, target_state)) in cases.into_iter().enumerate() {
            let now_base = NOW + index as i64 * (PENDING_ENROLLMENT_LIFETIME_SECONDS + 10);
            let invitation = hub.invitation(now_base);
            let (state_path, _, request) = prepare(&hub, &invitation, label);
            let (pending, now) = if target_state == InvitationState::Created {
                (None, now_base)
            } else {
                let receipt = begin_enrollment(&hub.config, &request, now_base + 1).unwrap();
                confirm_pending_enrollment(&state_path, &receipt).unwrap();
                let now = match target_state {
                    InvitationState::Pending => now_base + 1,
                    InvitationState::Approved => {
                        enrollment_invitation::approve_enrollment(
                            &hub.config,
                            &invitation.invitation_id,
                            &receipt.request_id,
                            &receipt.public_key_sha256,
                            now_base + 2,
                        )
                        .unwrap();
                        now_base + 2
                    }
                    InvitationState::Rejected => {
                        enrollment_invitation::reject_enrollment(
                            &hub.config,
                            &invitation.invitation_id,
                            &receipt.request_id,
                            &receipt.public_key_sha256,
                            now_base + 2,
                        )
                        .unwrap();
                        now_base + 2
                    }
                    InvitationState::Expired => {
                        enrollment_invitation::show_invitation(
                            &hub.config,
                            &invitation.invitation_id,
                            receipt.approval_deadline_unix,
                        )
                        .unwrap();
                        receipt.approval_deadline_unix
                    }
                    InvitationState::Cancelled => {
                        enrollment_invitation::cancel_invitation(
                            &hub.config,
                            &invitation.invitation_id,
                            now_base + 2,
                        )
                        .unwrap();
                        now_base + 2
                    }
                    _ => unreachable!(),
                };
                let stored: enrollment_invitation::InvitationStore =
                    identity_config::read_bounded_json(
                        &hub.bootstrap().paths.provisioning_state,
                        "test provisioning state",
                    )
                    .unwrap();
                (stored.invitations[0].pending.clone(), now)
            };
            let node_id = format!("node-{}", "b".repeat(32));
            let certificate_sha256 = "c".repeat(64);
            let nonce = [0x5au8; RESULT_CHALLENGE_NONCE_BYTES];
            let proof = if let Some(pending) = pending {
                let context =
                    canonical_acknowledgement_challenge_context(AcknowledgementChallengeFields {
                        hub_id: &hub.bootstrap().view.hub_id,
                        invitation_id: &invitation.invitation_id,
                        request_id: &pending.request_id,
                        csr_sha256: &pending.csr_sha256,
                        node_id: &node_id,
                        certificate_sha256: &certificate_sha256,
                        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                        nonce: &nonce,
                    })
                    .unwrap();
                let state = load_node_enrollment_state(&state_path).unwrap();
                let private_key = Zeroizing::new(
                    decode_bounded_base64(
                        &state.private_key_pkcs8_base64url,
                        MAX_PRIVATE_KEY_DER_BYTES,
                    )
                    .unwrap(),
                );
                let rng = SystemRandom::new();
                EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_ASN1_SIGNING,
                    private_key.as_slice(),
                    &rng,
                )
                .unwrap()
                .sign(&rng, &context)
                .unwrap()
                .as_ref()
                .to_vec()
            } else {
                vec![0x30, 0x00]
            };
            let owner =
                enrollment_invitation::HubProvisioningOwner::acquire(&hub.config, now).unwrap();
            if target_state == InvitationState::Pending {
                let error = enrollment_invitation::acknowledge_enrollment_owned(
                    &owner,
                    &hub.config,
                    enrollment_invitation::EnrollmentAcknowledgementProof {
                        request_id: &request.request_id,
                        node_id: &node_id,
                        certificate_sha256: &certificate_sha256,
                        nonce: &nonce,
                        proof_signature_der: &[0x30, 0x00],
                    },
                    now,
                )
                .unwrap_err();
                assert_eq!(error, "invalid enrollment acknowledgement proof");
            }
            assert!(
                enrollment_invitation::acknowledge_enrollment_owned(
                    &owner,
                    &hub.config,
                    enrollment_invitation::EnrollmentAcknowledgementProof {
                        request_id: &request.request_id,
                        node_id: &node_id,
                        certificate_sha256: &certificate_sha256,
                        nonce: &nonce,
                        proof_signature_der: &proof,
                    },
                    now,
                )
                .is_err(),
                "{target_state:?} must not acknowledge"
            );
            let stored: enrollment_invitation::InvitationStore =
                identity_config::read_bounded_json(
                    &hub.bootstrap().paths.provisioning_state,
                    "test provisioning state",
                )
                .unwrap();
            let stored_record = stored
                .invitations
                .iter()
                .find(|record| record.invitation_id == invitation.invitation_id)
                .expect("test invitation remains in the store");
            assert_eq!(stored_record.state, target_state);
            assert!(stored_record.issued.is_none());
            drop(owner);
        }
    }

    #[test]
    fn pending_binding_is_restart_safe_exact_retry_only_and_never_mutates_trust() {
        let hub = TestHub::new("exact-retry");
        let invitation = hub.invitation(NOW);
        let (state_path, node_invitation, request) = prepare(&hub, &invitation, "node");
        let registry_path = hub.bootstrap().paths.trust_registry;
        let registry_before = identity_config::load_trust_registry(&registry_path).unwrap();

        let loaded = prepare_node_enrollment(&state_path, &node_invitation, "node-a").unwrap();
        assert_eq!(loaded.request_id, request.request_id);
        assert_eq!(loaded.csr_der, request.csr_der);
        assert_eq!(loaded.proof_signature_der, request.proof_signature_der);
        assert_eq!(loaded.invitation_secret(), request.invitation_secret());
        let debug_request = format!("{loaded:?}");
        assert!(!debug_request.contains(invitation.code.as_str()));
        let private_key = load_node_enrollment_state(&state_path)
            .unwrap()
            .private_key_pkcs8_base64url
            .clone();
        assert!(!debug_request.contains(&private_key));

        let receipt = begin_enrollment(&hub.config, &request, NOW + 1).unwrap();
        assert_eq!(receipt.first_presented_at_unix, NOW + 1);
        assert_eq!(
            receipt.approval_deadline_unix,
            NOW + 1 + PENDING_ENROLLMENT_LIFETIME_SECONDS
        );
        assert_eq!(
            begin_enrollment(&hub.config, &loaded, NOW + 2).unwrap(),
            receipt
        );

        let mut conflict = copy_request(&loaded);
        conflict.requested_alias = "different-alias".into();
        assert!(begin_enrollment(&hub.config, &conflict, NOW + 2)
            .unwrap_err()
            .contains("different request"));

        let mut same_id_conflict = copy_request(&loaded);
        let last = same_id_conflict.csr_der.len() - 1;
        same_id_conflict.csr_der[last] ^= 1;
        assert!(begin_enrollment(&hub.config, &same_id_conflict, NOW + 2)
            .unwrap_err()
            .contains("different request"));
        let second_path = hub.root.join("second-node-state.json");
        let different_key =
            prepare_node_enrollment(&second_path, &node_invitation, "node-a").unwrap();
        assert_ne!(different_key.csr_der, loaded.csr_der);
        assert!(begin_enrollment(&hub.config, &different_key, NOW + 2)
            .unwrap_err()
            .contains("different request"));
        let state: enrollment_invitation::InvitationStore = identity_config::read_bounded_json(
            &hub.bootstrap().paths.provisioning_state,
            "test invitation state",
        )
        .unwrap();
        assert_eq!(state.invitations[0].state, InvitationState::Pending);
        let persisted_hub = fs::read(&hub.bootstrap().paths.provisioning_state).unwrap();
        assert!(!persisted_hub
            .windows(invitation.code.len())
            .any(|part| part == invitation.code.as_bytes()));
        assert!(!persisted_hub
            .windows(private_key.len())
            .any(|part| part == private_key.as_bytes()));
        assert_eq!(
            identity_config::load_trust_registry(&registry_path).unwrap(),
            registry_before
        );

        confirm_pending_enrollment(&state_path, &receipt).unwrap();
        confirm_pending_enrollment(&state_path, &receipt).unwrap();
        let node_state = load_node_enrollment_state(&state_path).unwrap();
        assert!(node_state.invitation_secret.is_none());
        assert!(prepare_node_enrollment(&state_path, &node_invitation, "node-a").is_err());
    }

    #[test]
    fn delivered_v2_state_must_not_retain_invitation_secret() {
        let hub = TestHub::new("result-secret");
        let invitation = hub.invitation(NOW);
        let (state_path, _, _) = prepare(&hub, &invitation, "node");
        let mut state = load_node_enrollment_state(&state_path).unwrap();
        state.result = Some(StoredEnrollmentResult {
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            hub_id: state.bootstrap.hub_id.clone(),
            invitation_id: state.invitation_id.clone(),
            request_id: state.request_id.clone(),
            csr_sha256: String::new(),
            public_key_sha256: String::new(),
            node_id: String::new(),
            ca_certificate_der_base64url: String::new(),
            certificate_der_base64url: String::new(),
            certificate_sha256: String::new(),
            serial_hex: String::new(),
            not_before_unix: 0,
            not_after_unix: 0,
        });
        identity_config::write_replace_atomic(&state_path, &state).unwrap();
        let error = load_node_enrollment_state(&state_path).err().unwrap();
        assert!(error.contains("still contains the invitation secret"));
    }

    #[test]
    fn wrong_token_invalid_csr_and_bad_proof_do_not_consume_invitation() {
        let hub = TestHub::new("negative");
        let invitation = hub.invitation(NOW);
        let (_state_path, _node_invitation, mut request) = prepare(&hub, &invitation, "node");

        request.proof_signature_der[0] ^= 1;
        assert!(begin_enrollment(&hub.config, &request, NOW + 1)
            .unwrap_err()
            .contains("proof"));
        request.proof_signature_der[0] ^= 1;

        request.secret = Zeroizing::new(dummy_valid_secret());
        request.csr_der = vec![0x30; 128];
        assert!(begin_enrollment(&hub.config, &request, NOW + 1)
            .unwrap_err()
            .contains("invalid enrollment invitation"));

        request.secret = Zeroizing::new(invitation.code.to_string());
        assert!(begin_enrollment(&hub.config, &request, NOW + 1).is_err());
        let state: enrollment_invitation::InvitationStore = identity_config::read_bounded_json(
            &hub.bootstrap().paths.provisioning_state,
            "test invitation state",
        )
        .unwrap();
        assert_eq!(state.invitations[0].state, InvitationState::Created);
        assert!(state.invitations[0].pending.is_none());
    }

    #[test]
    fn pending_deadline_is_independent_of_invitation_expiry_and_exact_at_boundary() {
        let hub = TestHub::new("pending-expiry");
        let invitation = hub.invitation(NOW);
        let (_state_path, _node_invitation, request) = prepare(&hub, &invitation, "node");
        let receipt = begin_enrollment(
            &hub.config,
            &request,
            NOW + enrollment_invitation::INVITATION_LIFETIME_SECONDS - 1,
        )
        .unwrap();

        assert_eq!(
            enrollment_invitation::show_invitation(
                &hub.config,
                &invitation.invitation_id,
                NOW + enrollment_invitation::INVITATION_LIFETIME_SECONDS,
            )
            .unwrap()
            .state,
            InvitationState::Pending
        );
        assert_eq!(
            enrollment_invitation::show_invitation(
                &hub.config,
                &invitation.invitation_id,
                receipt.approval_deadline_unix,
            )
            .unwrap()
            .state,
            InvitationState::Expired
        );
        assert!(begin_enrollment(&hub.config, &request, receipt.approval_deadline_unix).is_err());
    }

    #[test]
    fn validated_legacy_v1_sidecar_migrates_to_canonical_state_on_next_load() {
        let hub = TestHub::new("legacy-v1");
        let invitation = hub.invitation(NOW);
        let bootstrap = hub.bootstrap();
        let mut store: enrollment_invitation::InvitationStore = identity_config::read_bounded_json(
            &bootstrap.paths.provisioning_state,
            "test provisioning state",
        )
        .unwrap();
        store.schema_version = 1;
        store.trust_registry = None;
        identity_config::write_replace_atomic(&bootstrap.paths.invitation_state, &store).unwrap();
        identity_config::write_replace_atomic(
            &bootstrap.paths.provisioning_state,
            &identity_config::HubTrustRegistry::new(Vec::new()).unwrap(),
        )
        .unwrap();

        assert_eq!(
            enrollment_invitation::show_invitation(&hub.config, &invitation.invitation_id, NOW,)
                .unwrap()
                .state,
            InvitationState::Created
        );
        let upgraded: enrollment_invitation::InvitationStore = identity_config::read_bounded_json(
            &bootstrap.paths.provisioning_state,
            "test provisioning state",
        )
        .unwrap();
        assert_eq!(
            upgraded.schema_version,
            enrollment_invitation::STORAGE_VERSION
        );
    }

    #[test]
    fn supplied_peer_identity_validates_pins_chain_and_server_name() {
        let hub = TestHub::new("peer-pin");
        let invitation = hub.invitation(NOW);
        let hub_config = identity_config::load_hub_config(&hub.config).unwrap();
        let ca_pem =
            fs::read_to_string(hub_config.trusted_node_ca.as_ref().unwrap().as_path()).unwrap();
        let server_pem =
            fs::read_to_string(hub_config.server_certificate.as_ref().unwrap().as_path()).unwrap();
        let ca_der = ::pem::parse(ca_pem).unwrap().contents().to_vec();
        let server_der = ::pem::parse(server_pem).unwrap().contents().to_vec();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        validate_supplied_hub_peer_identity(
            &invitation.bootstrap,
            &invitation.bootstrap.hub_id,
            &ca_der,
            &server_der,
            now,
        )
        .unwrap();

        let mut wrong = invitation.bootstrap.clone();
        wrong.server_spki_sha256 = "0".repeat(64);
        assert!(validate_supplied_hub_peer_identity(
            &wrong,
            &invitation.bootstrap.hub_id,
            &ca_der,
            &server_der,
            now,
        )
        .unwrap_err()
        .contains("server key"));

        let mut wrong_name = invitation.bootstrap.clone();
        wrong_name.expected_tls_server_name = "127.0.0.2".into();
        assert!(validate_supplied_hub_peer_identity(
            &wrong_name,
            &invitation.bootstrap.hub_id,
            &ca_der,
            &server_der,
            now,
        )
        .unwrap_err()
        .contains("server name"));

        let mut wrong_hub = invitation.bootstrap.clone();
        wrong_hub.hub_id = "hub-ffffffffffffffffffffffffffffffff".into();
        assert!(validate_supplied_hub_peer_identity(
            &wrong_hub,
            &invitation.bootstrap.hub_id,
            &[],
            &[],
            now,
        )
        .unwrap_err()
        .contains("Hub identity"));
    }

    #[test]
    fn request_bounds_reject_oversize_and_wrong_versions_before_csr_parsing() {
        let mut request = BeginEnrollmentRequest {
            protocol_version: ENROLLMENT_PROTOCOL_VERSION + 1,
            hub_id: "hub-0123456789abcdef0123456789abcdef".into(),
            invitation_id: "inv-0123456789abcdef0123456789abcdef".into(),
            request_id: "req-0123456789abcdef0123456789abcdef".into(),
            secret: Zeroizing::new(dummy_valid_secret()),
            csr_der: vec![0x30; MAX_CSR_BYTES + 1],
            requested_alias: "node".into(),
            proof_signature_der: vec![0x30; 8],
        };
        assert!(validate_begin_bounds(&request).is_err());
        request.protocol_version = ENROLLMENT_PROTOCOL_VERSION;
        request.csr_der.truncate(MAX_CSR_BYTES);
        assert!(validate_begin_bounds(&request).is_ok());
    }
    #[test]
    fn wrong_hub_missing_cancelled_and_expired_invites_are_refused() {
        let hub = TestHub::new("invite-refusals");
        let wrong_invitation = hub.invitation(NOW);
        let cancelled = hub.invitation(NOW);
        let expired = hub.invitation(NOW);
        let (_path, _node, wrong_request) = prepare(&hub, &wrong_invitation, "wrong-hub");
        let mut wrong_hub = copy_request(&wrong_request);
        wrong_hub.hub_id = "hub-ffffffffffffffffffffffffffffffff".into();
        assert!(begin_enrollment(&hub.config, &wrong_hub, NOW + 1)
            .unwrap_err()
            .contains("Hub identity"));

        let mut missing = copy_request(&wrong_request);
        missing.invitation_id = "inv-ffffffffffffffffffffffffffffffff".into();
        assert!(begin_enrollment(&hub.config, &missing, NOW + 1)
            .unwrap_err()
            .contains("invalid enrollment invitation"));

        let (_path, _node, cancelled_request) = prepare(&hub, &cancelled, "cancelled");
        enrollment_invitation::cancel_invitation(&hub.config, &cancelled.invitation_id, NOW + 1)
            .unwrap();
        assert!(begin_enrollment(&hub.config, &cancelled_request, NOW + 2)
            .unwrap_err()
            .contains("not active"));

        let (_path, _node, expired_request) = prepare(&hub, &expired, "expired");
        assert!(begin_enrollment(
            &hub.config,
            &expired_request,
            NOW + enrollment_invitation::INVITATION_LIFETIME_SECONDS,
        )
        .is_err());
    }

    #[test]
    fn malformed_symlink_and_permissive_node_state_paths_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let hub = TestHub::new("node-state-paths");
        let invitation = hub.invitation(NOW);
        let state_input = || {
            NodeEnrollmentInvitation::new(
                invitation.bootstrap.clone(),
                invitation.invitation_id.clone(),
                invitation.code.to_string(),
            )
            .unwrap()
        };

        let malformed = hub.root.join("malformed-state.json");
        fs::write(&malformed, "{\"schema_version\":1}").unwrap();
        fs::set_permissions(&malformed, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(prepare_node_enrollment(&malformed, &state_input(), "node-a").is_err());
        assert_eq!(
            fs::read_to_string(&malformed).unwrap(),
            "{\"schema_version\":1}"
        );

        let target = hub.root.join("state-target.json");
        fs::write(&target, "{}").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = hub.root.join("state-link.json");
        symlink(&target, &link).unwrap();
        assert!(prepare_node_enrollment(&link, &state_input(), "node-a").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "{}");

        let permissive = hub.root.join("permissive-state.json");
        fs::write(&permissive, "{}").unwrap();
        fs::set_permissions(&permissive, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            prepare_node_enrollment(&permissive, &state_input(), "node-a")
                .unwrap_err()
                .contains("owner-private")
        );
        assert_eq!(fs::read_to_string(&permissive).unwrap(), "{}");
    }

    #[test]
    fn corrupt_pending_binding_is_rejected_and_clock_rollback_expires_pending() {
        let corrupt_hub = TestHub::new("corrupt-pending");
        let invitation = corrupt_hub.invitation(NOW);
        let (_path, _node, request) = prepare(&corrupt_hub, &invitation, "corrupt");
        begin_enrollment(&corrupt_hub.config, &request, NOW + 1).unwrap();
        let state_path = corrupt_hub.bootstrap().paths.provisioning_state;
        let mut store: enrollment_invitation::InvitationStore =
            identity_config::read_bounded_json(&state_path, "test invitation state").unwrap();
        store.invitations[0].pending.as_mut().unwrap().csr_sha256 = "0".repeat(64);
        identity_config::write_replace_atomic(&state_path, &store).unwrap();
        assert!(begin_enrollment(&corrupt_hub.config, &request, NOW + 2)
            .unwrap_err()
            .contains("inconsistent"));

        let rollback_hub = TestHub::new("pending-rollback");
        let rollback_invitation = rollback_hub.invitation(NOW);
        let (_path, _node, rollback_request) =
            prepare(&rollback_hub, &rollback_invitation, "rollback");
        begin_enrollment(&rollback_hub.config, &rollback_request, NOW + 10).unwrap();
        assert!(
            enrollment_invitation::list_invitations(&rollback_hub.config, NOW + 9)
                .unwrap_err()
                .contains("moved backward")
        );
        let rolled_back: enrollment_invitation::InvitationStore =
            identity_config::read_bounded_json(
                &rollback_hub.bootstrap().paths.provisioning_state,
                "test invitation state",
            )
            .unwrap();
        assert_eq!(rolled_back.invitations[0].state, InvitationState::Expired);
    }
}
