//! Owner-only local control path for the managed Hub enrollment state.
//!
//! This is a deliberately closed protocol. It is reachable only through a
//! protected Unix-domain socket and never accepts arbitrary method names or
//! filesystem operations.

use crate::enrollment_invitation::{
    self, CreatedInvitation, HubBootstrapView, HubProvisioningOwner, InvitationView,
    IssuedInvitationView,
};
use crate::enrollment_request::{
    self, BeginEnrollmentRequest, BeginEnrollmentTransportFields, PendingEnrollmentReceipt,
    MAX_BEGIN_SIGNATURE_BYTES, MAX_CSR_BYTES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const CONTROL_VERSION: u16 = 1;
const MAX_REQUEST_FRAME: usize = 64 * 1024;
const MAX_RESPONSE_FRAME: usize = 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(8);
const ISSUE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

struct SecretString(Zeroizing<String>);

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}
#[derive(Clone)]
pub enum OperatorRequest {
    RunCreate {
        node_id: String,
        target_id: String,
        recipe: tw_core::AnalysisRecipe,
    },
    RunCreateProduct {
        request: crate::hub_run_control::CaptureRequest,
    },
    RunShow {
        run_id: String,
    },
    RunAssign {
        run_id: String,
    },
    RunExecute {
        run_id: String,
    },
    RunList,
    RunListPage {
        page_size: Option<u32>,
        cursor: Option<String>,
    },
    RunCapacity,
    RunCancel {
        run_id: String,
    },
    RunFinalize {
        run_id: String,
    },
    Create {
        display_name: Option<String>,
    },
    List,
    Show {
        invitation_id: String,
    },
    Cancel {
        invitation_id: String,
    },
    Approve {
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
    },
    Reject {
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
    },
    Issue {
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
        ca_passphrase_file: PathBuf,
    },
}

pub enum OperatorResponse {
    Runs(Vec<crate::hub_run_control::HubRunReview>),
    RunListPage(Box<HubRunListPage>),
    RunCapacity(Box<crate::hub_run_control::capacity::RunCapacityReport>),
    Run(Box<crate::hub_run_control::RunRecord>),
    RunReview(Box<crate::hub_run_control::HubRunReview>),
    Finalized(ManagedFinalizationReceipt),
    Created(OwnedCreatedInvitation),
    List(Vec<InvitationView>),
    Invitation(InvitationView),
    Issued(IssuedInvitationView),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedFinalizationReceipt {
    pub node_id: String,
    pub run_id: String,
    pub bundle_directory: String,
    pub content_identity: tw_core::BundleContentIdentity,
    pub completed: bool,
}

pub struct OwnedCreatedInvitation {
    pub invitation_id: String,
    pub code: Zeroizing<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub bootstrap: HubBootstrapView,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
enum ControlRequest {
    RunCreate {
        version: u16,
        node_id: String,
        target_id: String,
        recipe: tw_core::AnalysisRecipe,
    },
    RunCreateProduct {
        version: u16,
        request: crate::hub_run_control::CaptureRequest,
    },
    RunShow {
        version: u16,
        run_id: String,
    },
    RunAssign {
        version: u16,
        run_id: String,
    },
    RunExecute {
        version: u16,
        run_id: String,
    },
    RunList {
        version: u16,
    },
    RunListPage {
        version: u16,
        #[serde(default)]
        page_size: Option<u32>,
        #[serde(default)]
        cursor: Option<String>,
    },
    RunCapacity {
        version: u16,
    },
    RunCancel {
        version: u16,
        run_id: String,
    },
    RunFinalize {
        version: u16,
        run_id: String,
    },
    Create {
        version: u16,
        display_name: Option<String>,
    },
    List {
        version: u16,
    },
    Show {
        version: u16,
        invitation_id: String,
    },
    Cancel {
        version: u16,
        invitation_id: String,
    },
    Approve {
        version: u16,
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
    },
    Reject {
        version: u16,
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
    },
    Issue {
        version: u16,
        invitation_id: String,
        request_id: String,
        public_key_sha256: String,
        ca_passphrase_file: PathBuf,
    },
    Begin {
        version: u16,
        protocol_version: u32,
        hub_id: String,
        invitation_id: String,
        request_id: String,
        secret: SecretString,
        csr_der_base64url: String,
        requested_alias: String,
        proof_signature_base64url: String,
    },
    FetchResult {
        version: u16,
        request_id: String,
        nonce_base64url: String,
        proof_signature_base64url: String,
    },
    Acknowledge {
        version: u16,
        request_id: String,
        node_id: String,
        certificate_sha256: String,
        nonce_base64url: String,
        proof_signature_base64url: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", deny_unknown_fields)]
enum ControlReply {
    RunListPage {
        page: Box<HubRunListPage>,
    },
    RunCapacity {
        report: Box<crate::hub_run_control::capacity::RunCapacityReport>,
    },
    Runs {
        runs: Vec<crate::hub_run_control::HubRunReview>,
    },
    Run {
        run: Box<crate::hub_run_control::RunRecord>,
    },
    RunReview {
        review: Box<crate::hub_run_control::HubRunReview>,
    },
    Finalized {
        receipt: ManagedFinalizationReceipt,
    },
    Created {
        invitation_id: String,
        code: SecretString,
        created_at_unix: i64,
        expires_at_unix: i64,
        bootstrap: HubBootstrapView,
    },
    List {
        invitations: Vec<InvitationView>,
    },
    Invitation {
        invitation: InvitationView,
    },
    Issued {
        invitation: IssuedInvitationView,
    },
    Pending {
        receipt: PendingEnrollmentReceipt,
    },
    Delivered {
        delivered: enrollment_invitation::DeliveredEnrollmentResult,
    },
    Acknowledged {
        acknowledgement: enrollment_invitation::EnrollmentAcknowledgementReceipt,
    },
    Error {
        message: String,
    },
}

/// One owner-only review page from a normalized, validated Run ledger snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubRunListPage {
    pub schema_version: u16,
    pub hub_id: String,
    pub snapshot_sha256: String,
    pub page_size: u32,
    pub runs: Vec<crate::hub_run_control::HubRunReview>,
    pub next_cursor: Option<String>,
}

pub const MAX_RUN_LIST_PAGE_SIZE: u32 = 32;
pub const MAX_RUN_LIST_CURSOR_BYTES: usize = 512;
const DEFAULT_RUN_LIST_PAGE_SIZE: u32 = 16;
const RUN_LIST_PAGE_VERSION: u16 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunListCursor {
    version: u16,
    hub_id: String,
    snapshot_sha256: String,
    page_size: u32,
    next_index: u32,
}

fn encode_run_list_cursor(cursor: &RunListCursor) -> Result<String, String> {
    let bytes = serde_json::to_vec(cursor).map_err(|_| "cannot encode Run list cursor")?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    if encoded.len() > MAX_RUN_LIST_CURSOR_BYTES {
        return Err("Run list cursor exceeds its bound".into());
    }
    Ok(encoded)
}

fn prepare_run_list_page(
    page_size: Option<u32>,
    cursor: Option<&str>,
) -> Result<(u32, Option<RunListCursor>), String> {
    if page_size.is_some_and(|size| size == 0 || size > MAX_RUN_LIST_PAGE_SIZE) {
        return Err("Run list page size must be 1..32".into());
    }
    let cursor = cursor
        .map(|encoded| -> Result<RunListCursor, String> {
            if encoded.is_empty() || encoded.len() > MAX_RUN_LIST_CURSOR_BYTES {
                return Err("invalid bounded Run list cursor".into());
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| "invalid Run list cursor")?;
            if bytes.len() > MAX_RUN_LIST_CURSOR_BYTES {
                return Err("invalid bounded Run list cursor".into());
            }
            let cursor: RunListCursor =
                serde_json::from_slice(&bytes).map_err(|_| "invalid Run list cursor")?;
            if cursor.version != RUN_LIST_PAGE_VERSION
                || cursor.hub_id.is_empty()
                || cursor.snapshot_sha256.len() != 64
                || !cursor
                    .snapshot_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || cursor.page_size == 0
                || cursor.page_size > MAX_RUN_LIST_PAGE_SIZE
                || encode_run_list_cursor(&cursor)? != encoded
            {
                return Err("invalid Run list cursor".into());
            }
            Ok(cursor)
        })
        .transpose()?;
    let effective_size = page_size
        .or_else(|| cursor.as_ref().map(|cursor| cursor.page_size))
        .unwrap_or(DEFAULT_RUN_LIST_PAGE_SIZE);
    Ok((effective_size, cursor))
}

fn run_list_page_from_store(
    store: &crate::hub_run_control::RunStore,
    page_size: u32,
    cursor: Option<RunListCursor>,
) -> Result<ControlReply, String> {
    let mut snapshot = b"TraceWeaver owner RunListPage snapshot v1\0".to_vec();
    snapshot.extend(serde_json::to_vec(store).map_err(|_| "cannot encode Run list snapshot")?);
    let snapshot_sha256 = tw_core::sha256_hex(&snapshot);
    let start = match cursor {
        Some(cursor) => {
            if cursor.hub_id != store.hub_id || cursor.snapshot_sha256 != snapshot_sha256 {
                return Err("Run list snapshot no longer matches its cursor".into());
            }
            if cursor.page_size != page_size {
                return Err("Run list page size does not match its cursor".into());
            }
            let start = usize::try_from(cursor.next_index)
                .map_err(|_| "invalid Run list cursor position")?;
            if start == 0 || start >= store.runs.len() {
                return Err("invalid Run list cursor position".into());
            }
            start
        }
        None => 0,
    };
    let next_cursor = |index: usize| -> Result<Option<String>, String> {
        if index == store.runs.len() {
            return Ok(None);
        }
        encode_run_list_cursor(&RunListCursor {
            version: RUN_LIST_PAGE_VERSION,
            hub_id: store.hub_id.clone(),
            snapshot_sha256: snapshot_sha256.clone(),
            page_size,
            next_index: u32::try_from(index).map_err(|_| "invalid Run list cursor position")?,
        })
        .map(Some)
    };
    let mut reply = ControlReply::RunListPage {
        page: Box::new(HubRunListPage {
            schema_version: RUN_LIST_PAGE_VERSION,
            hub_id: store.hub_id.clone(),
            snapshot_sha256: snapshot_sha256.clone(),
            page_size,
            runs: Vec::new(),
            next_cursor: None,
        }),
    };
    for (offset, record) in store.runs[start..]
        .iter()
        .take(page_size as usize)
        .enumerate()
    {
        let next = start
            .checked_add(offset)
            .and_then(|index| index.checked_add(1))
            .ok_or("invalid Run list cursor position")?;
        if let ControlReply::RunListPage { page } = &mut reply {
            page.runs
                .push(crate::hub_run_control::HubRunReview::from_record(
                    record,
                    crate::hub_run_control::PublicationReview::not_inspected(),
                ));
            page.next_cursor = next_cursor(next)?;
        }
        // Include the actual tuple, variant wrapper, escaped rows and cursor.
        let bytes = serde_json::to_vec(&(CONTROL_VERSION, &reply))
            .map_err(|_| "cannot encode Run list page")?;
        if bytes.len() > MAX_RESPONSE_FRAME {
            if let ControlReply::RunListPage { page } = &mut reply {
                page.runs.pop();
                if page.runs.is_empty() {
                    return Err("Run review exceeds owner page response limit".into());
                }
                page.next_cursor = next_cursor(next - 1)?;
            }
            break;
        }
    }
    Ok(reply)
}

pub async fn call_operator(
    config_path: &Path,
    request: OperatorRequest,
) -> Result<OperatorResponse, String> {
    let (wire, expected) = match request {
        OperatorRequest::RunCreate {
            node_id,
            target_id,
            recipe,
        } => (
            ControlRequest::RunCreate {
                version: CONTROL_VERSION,
                node_id,
                target_id,
                recipe,
            },
            4,
        ),
        OperatorRequest::RunCreateProduct { request } => (
            ControlRequest::RunCreateProduct {
                version: CONTROL_VERSION,
                request,
            },
            9,
        ),
        OperatorRequest::RunShow { run_id } => (
            ControlRequest::RunShow {
                version: CONTROL_VERSION,
                run_id,
            },
            10,
        ),
        OperatorRequest::RunAssign { run_id } => (
            ControlRequest::RunAssign {
                version: CONTROL_VERSION,
                run_id,
            },
            7,
        ),
        OperatorRequest::RunExecute { run_id } => (
            ControlRequest::RunExecute {
                version: CONTROL_VERSION,
                run_id,
            },
            11,
        ),
        OperatorRequest::RunListPage { page_size, cursor } => (
            ControlRequest::RunListPage {
                version: CONTROL_VERSION,
                page_size,
                cursor,
            },
            12,
        ),
        OperatorRequest::RunCapacity => (
            ControlRequest::RunCapacity {
                version: CONTROL_VERSION,
            },
            13,
        ),
        OperatorRequest::RunList => (
            ControlRequest::RunList {
                version: CONTROL_VERSION,
            },
            5,
        ),
        OperatorRequest::RunCancel { run_id } => (
            ControlRequest::RunCancel {
                version: CONTROL_VERSION,
                run_id,
            },
            6,
        ),
        OperatorRequest::RunFinalize { run_id } => (
            ControlRequest::RunFinalize {
                version: CONTROL_VERSION,
                run_id,
            },
            8,
        ),
        OperatorRequest::Create { display_name } => (
            ControlRequest::Create {
                version: CONTROL_VERSION,
                display_name,
            },
            0,
        ),
        OperatorRequest::List => (
            ControlRequest::List {
                version: CONTROL_VERSION,
            },
            1,
        ),
        OperatorRequest::Show { invitation_id } => (
            ControlRequest::Show {
                version: CONTROL_VERSION,
                invitation_id,
            },
            2,
        ),
        OperatorRequest::Cancel { invitation_id } => (
            ControlRequest::Cancel {
                version: CONTROL_VERSION,
                invitation_id,
            },
            2,
        ),
        OperatorRequest::Approve {
            invitation_id,
            request_id,
            public_key_sha256,
        } => (
            ControlRequest::Approve {
                version: CONTROL_VERSION,
                invitation_id,
                request_id,
                public_key_sha256,
            },
            2,
        ),
        OperatorRequest::Reject {
            invitation_id,
            request_id,
            public_key_sha256,
        } => (
            ControlRequest::Reject {
                version: CONTROL_VERSION,
                invitation_id,
                request_id,
                public_key_sha256,
            },
            2,
        ),
        OperatorRequest::Issue {
            invitation_id,
            request_id,
            public_key_sha256,
            ca_passphrase_file,
        } => (
            ControlRequest::Issue {
                version: CONTROL_VERSION,
                invitation_id,
                request_id,
                public_key_sha256,
                ca_passphrase_file,
            },
            3,
        ),
    };
    let reply = call(config_path, wire).await?;
    match (expected, reply) {
        (
            0,
            ControlReply::Created {
                invitation_id,
                code,
                created_at_unix,
                expires_at_unix,
                bootstrap,
            },
        ) => Ok(OperatorResponse::Created(OwnedCreatedInvitation {
            invitation_id,
            code: code.0,
            created_at_unix,
            expires_at_unix,
            bootstrap,
        })),
        (1, ControlReply::List { invitations }) => Ok(OperatorResponse::List(invitations)),
        (2, ControlReply::Invitation { invitation }) => {
            Ok(OperatorResponse::Invitation(invitation))
        }
        (3, ControlReply::Issued { invitation }) => Ok(OperatorResponse::Issued(invitation)),
        (4 | 6 | 7, ControlReply::Run { run }) => Ok(OperatorResponse::Run(run)),
        (6 | 7 | 11, ControlReply::RunReview { review }) => Ok(OperatorResponse::RunReview(review)),
        (5, ControlReply::Runs { runs }) => Ok(OperatorResponse::Runs(runs)),
        (12, ControlReply::RunListPage { page }) => Ok(OperatorResponse::RunListPage(page)),
        (13, ControlReply::RunCapacity { report }) => Ok(OperatorResponse::RunCapacity(report)),
        (8, ControlReply::Finalized { receipt }) => Ok(OperatorResponse::Finalized(receipt)),
        (9 | 10, ControlReply::RunReview { review }) => Ok(OperatorResponse::RunReview(review)),
        (_, ControlReply::Error { message }) => Err(message),
        _ => Err("owner control response does not match its operation".into()),
    }
}

pub(crate) async fn call_begin(
    config_path: &Path,
    request: BeginEnrollmentRequest,
) -> Result<PendingEnrollmentReceipt, String> {
    let secret = SecretString(Zeroizing::new(request.invitation_secret().to_owned()));
    let wire = ControlRequest::Begin {
        version: CONTROL_VERSION,
        protocol_version: request.protocol_version,
        hub_id: request.hub_id,
        invitation_id: request.invitation_id,
        request_id: request.request_id,
        secret,
        csr_der_base64url: URL_SAFE_NO_PAD.encode(request.csr_der),
        requested_alias: request.requested_alias,
        proof_signature_base64url: URL_SAFE_NO_PAD.encode(request.proof_signature_der),
    };
    match call(config_path, wire).await? {
        ControlReply::Pending { receipt } => Ok(receipt),
        ControlReply::Error { message } => Err(message),
        _ => Err("owner control response does not match Begin".into()),
    }
}

pub(crate) async fn call_fetch_result(
    config_path: &Path,
    request_id: String,
    nonce: &[u8],
    proof_signature_der: &[u8],
) -> Result<enrollment_invitation::DeliveredEnrollmentResult, String> {
    if nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || proof_signature_der.is_empty()
        || proof_signature_der.len() > enrollment_request::MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid bounded result proof".into());
    }
    let wire = ControlRequest::FetchResult {
        version: CONTROL_VERSION,
        request_id,
        nonce_base64url: URL_SAFE_NO_PAD.encode(nonce),
        proof_signature_base64url: URL_SAFE_NO_PAD.encode(proof_signature_der),
    };
    match call(config_path, wire).await? {
        ControlReply::Delivered { delivered } => Ok(delivered),
        ControlReply::Error { message } => Err(message),
        _ => Err("owner control response does not match FetchResult".into()),
    }
}

pub(crate) async fn call_acknowledge(
    config_path: &Path,
    request_id: String,
    node_id: String,
    certificate_sha256: String,
    nonce: &[u8],
    proof_signature_der: &[u8],
) -> Result<enrollment_invitation::EnrollmentAcknowledgementReceipt, String> {
    if request_id.len() > 64
        || node_id.len() > 256
        || certificate_sha256.len() != 64
        || nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || proof_signature_der.is_empty()
        || proof_signature_der.len() > enrollment_request::MAX_RESULT_PROOF_BYTES
    {
        return Err("invalid bounded acknowledgement proof".into());
    }
    let wire = ControlRequest::Acknowledge {
        version: CONTROL_VERSION,
        request_id,
        node_id,
        certificate_sha256,
        nonce_base64url: URL_SAFE_NO_PAD.encode(nonce),
        proof_signature_base64url: URL_SAFE_NO_PAD.encode(proof_signature_der),
    };
    match call(config_path, wire).await? {
        ControlReply::Acknowledged { acknowledgement } => Ok(acknowledgement),
        ControlReply::Error { message } => Err(message),
        _ => Err("owner control response does not match Acknowledge".into()),
    }
}

async fn call(config_path: &Path, request: ControlRequest) -> Result<ControlReply, String> {
    #[cfg(unix)]
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let bootstrap = crate::managed_pki::enrollment_bootstrap_info(config_path)?;
        let mut stream = tokio::time::timeout(
            IO_TIMEOUT,
            UnixStream::connect(&bootstrap.paths.operator_socket),
        )
        .await
        .map_err(|_| "Hub owner control request timed out")?
        .map_err(|_| "Hub owner is unavailable; no direct-file fallback is permitted")?;
        let response_timeout = if matches!(&request, ControlRequest::Issue { .. }) {
            ISSUE_RESPONSE_TIMEOUT
        } else {
            IO_TIMEOUT
        };
        let payload = Zeroizing::new(
            serde_json::to_vec(&request).map_err(|_| "cannot encode owner request")?,
        );
        if payload.is_empty() || payload.len() > MAX_REQUEST_FRAME {
            return Err("owner request exceeds the bounded 64 KiB request frame".into());
        }
        let write = async {
            stream.write_u32(payload.len() as u32).await?;
            stream.write_all(&payload).await?;
            stream.flush().await
        };
        tokio::time::timeout(IO_TIMEOUT, write)
            .await
            .map_err(|_| "Hub owner request timed out")?
            .map_err(|_| "cannot send request to Hub owner")?;
        let read = async {
            let len = stream.read_u32().await? as usize;
            if len == 0 || len > MAX_RESPONSE_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response frame",
                ));
            }
            let mut payload = Zeroizing::new(vec![0u8; len]);
            stream.read_exact(&mut payload[..]).await?;
            Ok(payload)
        };
        let payload = tokio::time::timeout(response_timeout, read)
            .await
            .map_err(|_| "Hub owner response timed out")?
            .map_err(|_| "invalid response from Hub owner")?;
        let (version, reply): (u16, ControlReply) = serde_json::from_slice(&payload[..])
            .map_err(|_| "malformed response from Hub owner")?;
        if version != CONTROL_VERSION {
            return Err("Hub owner control protocol version mismatch".into());
        }
        Ok(reply)
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, request);
        Err("managed enrollment owner control is unavailable on this platform".into())
    }
}

#[allow(dead_code)]
pub(crate) async fn serve_owner(owner: std::sync::Arc<HubProvisioningOwner>) -> Result<(), String> {
    serve_owner_with_service(owner, None).await
}

pub(crate) async fn serve_owner_with_service(
    owner: std::sync::Arc<HubProvisioningOwner>,
    service: Option<crate::HubService>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use tokio::sync::Semaphore;

        let bootstrap = enrollment_invitation::owner_bootstrap(&owner, owner.config_path())?;
        let socket_path = &bootstrap.paths.operator_socket;
        let directory = &bootstrap.paths.operator_control_directory;
        ensure_private_directory(directory)?;
        let (listener, _cleanup) = bind_protected_socket(socket_path, "Hub owner").await?;
        let permits = std::sync::Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|_| "Hub owner socket stopped")?;
            let permit = match permits.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    drop(stream);
                    continue;
                }
            };
            let owner = owner.clone();
            let service = service.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_connection(stream, owner, service).await;
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (owner, service);
        Err("managed enrollment owner control is unavailable on this platform".into())
    }
}

#[cfg(unix)]
async fn handle_connection(
    mut stream: tokio::net::UnixStream,
    owner: std::sync::Arc<HubProvisioningOwner>,
    service: Option<crate::HubService>,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let credentials = stream
        .peer_cred()
        .map_err(|_| "cannot verify Hub owner peer")?;
    if !peer_uid_is_authorized(credentials.uid()) {
        return Err("unauthorized Hub owner peer".into());
    }
    let read = async {
        let len = stream.read_u32().await? as usize;
        if len == 0 || len > MAX_REQUEST_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid request frame",
            ));
        }
        let mut payload = Zeroizing::new(vec![0u8; len]);
        stream.read_exact(&mut payload[..]).await?;
        Ok(payload)
    };
    let payload = tokio::time::timeout(IO_TIMEOUT, read)
        .await
        .map_err(|_| "owner request timed out")?
        .map_err(|_| "invalid owner request frame")?;
    let request: ControlRequest =
        serde_json::from_slice(&payload[..]).map_err(|_| "malformed owner request")?;
    let config_path = owner.config_path().to_path_buf();
    let reply = tokio::task::spawn_blocking(move || {
        dispatch_with_service(&owner, &config_path, request, service.as_ref())
    })
    .await
    .map_err(|_| "owner operation failed")?;
    let reply = match reply {
        Ok(reply) => reply,
        Err(message) => ControlReply::Error { message },
    };
    let payload = Zeroizing::new(
        serde_json::to_vec(&(CONTROL_VERSION, reply))
            .map_err(|_| "cannot encode owner response")?,
    );
    if payload.is_empty() || payload.len() > MAX_RESPONSE_FRAME {
        return Err("owner response exceeds its frame limit".into());
    }
    let write = async {
        stream.write_u32(payload.len() as u32).await?;
        stream.write_all(&payload).await?;
        stream.flush().await
    };
    tokio::time::timeout(IO_TIMEOUT, write)
        .await
        .map_err(|_| "owner response timed out")?
        .map_err(|_| "cannot send owner response")?;
    Ok(())
}

#[cfg(unix)]
fn peer_uid_is_authorized(peer_uid: u32) -> bool {
    peer_uid == unsafe { libc::geteuid() }
}

fn dispatch_with_service(
    owner: &HubProvisioningOwner,
    config_path: &Path,
    request: ControlRequest,
    service: Option<&crate::HubService>,
) -> Result<ControlReply, String> {
    if let ControlRequest::RunFinalize { version, run_id } = &request {
        if *version != CONTROL_VERSION {
            return Err("unsupported owner control protocol version or operation".into());
        }
        let run = crate::hub_run_control::load(owner)?
            .runs
            .into_iter()
            .find(|run| run.run_id == *run_id)
            .ok_or("managed Run is unknown to the owner")?;
        let service =
            service.ok_or("managed Run finalization requires the running canonical Hub service")?;
        let result = service
            .finalize_managed_run(&run.node_id, run_id)
            .map_err(|error| error.to_string())?;
        return Ok(ControlReply::Finalized {
            receipt: ManagedFinalizationReceipt {
                node_id: result.node_id,
                run_id: result.run_id,
                bundle_directory: result.bundle_directory.to_string_lossy().into_owned(),
                content_identity: result.content_identity,
                completed: result.completed,
            },
        });
    }
    let _operation = owner.lock_operation()?;
    let now = current_unix_time()?;
    let reply = match request {
        ControlRequest::RunCreate {
            version,
            node_id,
            target_id,
            recipe,
        } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::create_run(owner, node_id, target_id, recipe, now)?;
            ControlReply::Run { run: Box::new(run) }
        }
        ControlRequest::RunCreateProduct { version, request } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::create_product_run(owner, request, now)?;
            ControlReply::RunReview {
                review: Box::new(crate::hub_run_control::HubRunReview::from_record(
                    &run,
                    crate::hub_run_control::PublicationReview::no_receipt(),
                )),
            }
        }
        ControlRequest::RunShow { version, run_id } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::load(owner)?
                .runs
                .into_iter()
                .find(|run| run.run_id == run_id)
                .ok_or("Hub Run does not exist")?;
            let publication = match service {
                Some(service) => service
                    .inspect_managed_publication(&run)
                    .map_err(|_| "managed publication receipt is unavailable")?,
                None => crate::hub_run_control::PublicationReview::service_unavailable(),
            };
            ControlReply::RunReview {
                review: Box::new(crate::hub_run_control::HubRunReview::from_record(
                    &run,
                    publication,
                )),
            }
        }
        ControlRequest::RunAssign { version, run_id } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::assign(owner, &run_id)?;
            if run.capture_request.is_some() {
                ControlReply::RunReview {
                    review: Box::new(crate::hub_run_control::HubRunReview::from_record(
                        &run,
                        crate::hub_run_control::PublicationReview::not_inspected(),
                    )),
                }
            } else {
                ControlReply::Run { run: Box::new(run) }
            }
        }
        ControlRequest::RunExecute { version, run_id } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::authorize_product_execution(owner, &run_id, now)?;
            ControlReply::RunReview {
                review: Box::new(crate::hub_run_control::HubRunReview::from_record(
                    &run,
                    crate::hub_run_control::PublicationReview::not_inspected(),
                )),
            }
        }
        ControlRequest::RunListPage {
            version,
            page_size,
            cursor,
        } if version == CONTROL_VERSION => {
            let (page_size, cursor) = prepare_run_list_page(page_size, cursor.as_deref())?;
            let store = crate::hub_run_control::read_list_page_store(
                &owner.run_state_path(),
                owner.hub_id(),
            )?;
            run_list_page_from_store(&store, page_size, cursor)?
        }
        ControlRequest::RunCapacity { version } if version == CONTROL_VERSION => {
            let (store, provenance) = crate::hub_run_control::read_capacity_store(
                &owner.run_state_path(),
                owner.hub_id(),
            )?;
            let observations = service
                .map(|service| service.registry.observe_run_capacity_models(&store))
                .transpose()?;
            let report = crate::hub_run_control::capacity::project_capacity(
                &store,
                provenance,
                observations.as_deref(),
            )
            .map_err(|_| "cannot calculate Hub Run capacity projection")?;
            ControlReply::RunCapacity {
                report: Box::new(report),
            }
        }
        ControlRequest::RunList { version } if version == CONTROL_VERSION => {
            let runs = crate::hub_run_control::list(owner)?
                .iter()
                .map(|run| {
                    crate::hub_run_control::HubRunReview::from_record(
                        run,
                        crate::hub_run_control::PublicationReview::not_inspected(),
                    )
                })
                .collect();
            ControlReply::Runs { runs }
        }
        ControlRequest::RunCancel { version, run_id } if version == CONTROL_VERSION => {
            let run = crate::hub_run_control::cancel(owner, &run_id)?;
            if run.capture_request.is_some() {
                ControlReply::RunReview {
                    review: Box::new(crate::hub_run_control::HubRunReview::from_record(
                        &run,
                        crate::hub_run_control::PublicationReview::not_inspected(),
                    )),
                }
            } else {
                ControlReply::Run { run: Box::new(run) }
            }
        }
        ControlRequest::RunFinalize { .. } => {
            unreachable!("managed Run finalization is dispatched before the owner lock")
        }
        ControlRequest::Create {
            version,
            display_name,
        } if version == CONTROL_VERSION => {
            let created = enrollment_invitation::create_invitation_owned(
                owner,
                config_path,
                display_name.as_deref(),
                now,
            )?;
            reply_created(created)
        }
        ControlRequest::List { version } if version == CONTROL_VERSION => ControlReply::List {
            invitations: enrollment_invitation::list_invitations_owned(owner, config_path, now)?,
        },
        ControlRequest::Show {
            version,
            invitation_id,
        } if version == CONTROL_VERSION => ControlReply::Invitation {
            invitation: enrollment_invitation::show_invitation_owned(
                owner,
                config_path,
                &invitation_id,
                now,
            )?,
        },
        ControlRequest::Cancel {
            version,
            invitation_id,
        } if version == CONTROL_VERSION => ControlReply::Invitation {
            invitation: enrollment_invitation::cancel_invitation_owned(
                owner,
                config_path,
                &invitation_id,
                now,
            )?,
        },
        ControlRequest::Approve {
            version,
            invitation_id,
            request_id,
            public_key_sha256,
        } if version == CONTROL_VERSION => ControlReply::Invitation {
            invitation: enrollment_invitation::approve_enrollment_owned(
                owner,
                config_path,
                &invitation_id,
                &request_id,
                &public_key_sha256,
                now,
            )?,
        },
        ControlRequest::Reject {
            version,
            invitation_id,
            request_id,
            public_key_sha256,
        } if version == CONTROL_VERSION => ControlReply::Invitation {
            invitation: enrollment_invitation::reject_enrollment_owned(
                owner,
                config_path,
                &invitation_id,
                &request_id,
                &public_key_sha256,
                now,
            )?,
        },
        ControlRequest::Issue {
            version,
            invitation_id,
            request_id,
            public_key_sha256,
            ca_passphrase_file,
        } if version == CONTROL_VERSION => ControlReply::Issued {
            invitation: enrollment_invitation::issue_enrollment_owned(
                owner,
                config_path,
                &invitation_id,
                &request_id,
                &public_key_sha256,
                now,
                || read_ca_passphrase_file(&ca_passphrase_file),
            )?,
        },
        ControlRequest::FetchResult {
            version,
            request_id,
            nonce_base64url,
            proof_signature_base64url,
        } if version == CONTROL_VERSION => {
            if request_id.len() > 64
                || nonce_base64url.len() > 64
                || proof_signature_base64url.len() > MAX_BEGIN_SIGNATURE_BYTES.saturating_mul(2)
            {
                return Err("owner result request exceeds its field limit".into());
            }
            let nonce = URL_SAFE_NO_PAD
                .decode(&nonce_base64url)
                .map_err(|_| "invalid owner result nonce encoding")?;
            let proof_signature_der = URL_SAFE_NO_PAD
                .decode(&proof_signature_base64url)
                .map_err(|_| "invalid owner result proof encoding")?;
            if URL_SAFE_NO_PAD.encode(&nonce) != nonce_base64url
                || URL_SAFE_NO_PAD.encode(&proof_signature_der) != proof_signature_base64url
            {
                return Err("invalid owner result proof encoding".into());
            }
            ControlReply::Delivered {
                delivered: enrollment_invitation::fetch_issued_result_owned(
                    owner,
                    config_path,
                    &request_id,
                    &nonce,
                    &proof_signature_der,
                    now,
                )?,
            }
        }
        ControlRequest::Acknowledge {
            version,
            request_id,
            node_id,
            certificate_sha256,
            nonce_base64url,
            proof_signature_base64url,
        } if version == CONTROL_VERSION => {
            if request_id.len() > 64
                || node_id.len() > 256
                || certificate_sha256.len() != 64
                || nonce_base64url.len() > 64
                || proof_signature_base64url.len()
                    > enrollment_request::MAX_RESULT_PROOF_BYTES.saturating_mul(2)
            {
                return Err("owner acknowledgement exceeds its field limit".into());
            }
            let nonce = URL_SAFE_NO_PAD
                .decode(&nonce_base64url)
                .map_err(|_| "invalid owner acknowledgement nonce encoding")?;
            let proof_signature_der = URL_SAFE_NO_PAD
                .decode(&proof_signature_base64url)
                .map_err(|_| "invalid owner acknowledgement proof encoding")?;
            if URL_SAFE_NO_PAD.encode(&nonce) != nonce_base64url
                || URL_SAFE_NO_PAD.encode(&proof_signature_der) != proof_signature_base64url
            {
                return Err("invalid owner acknowledgement proof encoding".into());
            }
            ControlReply::Acknowledged {
                acknowledgement: enrollment_invitation::acknowledge_enrollment_owned(
                    owner,
                    config_path,
                    enrollment_invitation::EnrollmentAcknowledgementProof {
                        request_id: &request_id,
                        node_id: &node_id,
                        certificate_sha256: &certificate_sha256,
                        nonce: &nonce,
                        proof_signature_der: &proof_signature_der,
                    },
                    now,
                )?,
            }
        }
        ControlRequest::Begin {
            version,
            protocol_version,
            hub_id,
            invitation_id,
            request_id,
            secret,
            csr_der_base64url,
            requested_alias,
            proof_signature_base64url,
        } if version == CONTROL_VERSION => {
            if csr_der_base64url.len() > MAX_CSR_BYTES.saturating_mul(2)
                || proof_signature_base64url.len() > MAX_BEGIN_SIGNATURE_BYTES.saturating_mul(2)
            {
                return Err("owner Begin request exceeds its field limit".into());
            }
            let csr_der = URL_SAFE_NO_PAD
                .decode(csr_der_base64url)
                .map_err(|_| "invalid owner Begin CSR encoding")?;
            let proof_signature_der = URL_SAFE_NO_PAD
                .decode(proof_signature_base64url)
                .map_err(|_| "invalid owner Begin proof encoding")?;
            let request =
                BeginEnrollmentRequest::from_transport_fields(BeginEnrollmentTransportFields {
                    protocol_version,
                    hub_id,
                    invitation_id,
                    request_id,
                    secret: secret.0,
                    csr_der,
                    requested_alias,
                    proof_signature_der,
                })?;
            ControlReply::Pending {
                receipt: enrollment_request::begin_enrollment_owned(
                    owner,
                    config_path,
                    &request,
                    now,
                )?,
            }
        }
        _ => return Err("unsupported owner control protocol version or operation".into()),
    };
    Ok(reply)
}

fn reply_created(created: CreatedInvitation) -> ControlReply {
    ControlReply::Created {
        invitation_id: created.invitation_id,
        code: SecretString(created.code),
        created_at_unix: created.created_at_unix,
        expires_at_unix: created.expires_at_unix,
        bootstrap: created.bootstrap,
    }
}

fn current_unix_time() -> Result<i64, String> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock is before the Unix epoch".to_owned())?
            .as_secs(),
    )
    .map_err(|_| "system time is out of range".to_owned())
}

fn read_ca_passphrase_file(path: &Path) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "cannot inspect CA passphrase file")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 4096 {
        return Err("CA passphrase file must be a bounded regular file, not a symlink".into());
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("CA passphrase file permissions are too broad".into());
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "cannot read CA passphrase file")?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path).map_err(|_| "cannot read CA passphrase file")?;
    if !file
        .metadata()
        .map_err(|_| "cannot inspect CA passphrase file")?
        .is_file()
    {
        return Err("CA passphrase file must be a regular file".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read CA passphrase file")?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err("CA passphrase file is empty or too large".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "CA passphrase file is not UTF-8")?;
    Ok(Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

#[cfg(unix)]
pub(crate) fn ensure_private_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err("Hub owner directory must be a real directory".into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|_| "cannot create Hub owner directory")?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "cannot protect Hub owner directory")?;
        }
        Err(_) => return Err("cannot inspect Hub owner directory".into()),
        _ => {}
    }
    validate_private_directory(path)
}

#[cfg(unix)]
pub(crate) fn validate_private_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "cannot inspect Hub owner directory")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err("Hub owner directory ownership or permissions are unsafe".into());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) async fn remove_stale_socket(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use tokio::net::UnixStream;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("cannot inspect existing Hub owner socket".into()),
    };
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("existing Hub owner path is not a socket owned by this user".into());
    }
    match tokio::time::timeout(Duration::from_millis(250), UnixStream::connect(path)).await {
        Ok(Ok(_stream)) => return Err("Hub owner socket is already active".into()),
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {}
        Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
        _ => return Err("cannot safely verify existing Hub owner socket".into()),
    }
    let current = std::fs::symlink_metadata(path)
        .map_err(|_| "Hub owner socket changed during stale check")?;
    if current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
        || !current.file_type().is_socket()
    {
        return Err("Hub owner socket changed during stale check".into());
    }
    std::fs::remove_file(path).map_err(|_| "cannot remove stale Hub owner socket".to_owned())
}

/// Bind a private Unix socket only after the stale-path and post-bind inode
/// checks used by the owner control socket. Analyst control uses this helper
/// with a separate pathname and protocol namespace.
#[cfg(unix)]
pub(crate) async fn bind_protected_socket(
    path: &Path,
    label: &str,
) -> Result<(tokio::net::UnixListener, SocketCleanup), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    if path.as_os_str().len() > 100 {
        return Err(format!("{label} socket path exceeds the Unix-domain limit"));
    }
    remove_stale_socket(path).await?;
    let listener =
        tokio::net::UnixListener::bind(path).map_err(|_| format!("cannot bind {label} socket"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| format!("cannot protect {label} socket"))?;
    let socket_meta =
        std::fs::symlink_metadata(path).map_err(|_| format!("cannot inspect {label} socket"))?;
    if !socket_meta.file_type().is_socket()
        || socket_meta.uid() != unsafe { libc::geteuid() }
        || socket_meta.permissions().mode() & 0o077 != 0
    {
        return Err(format!(
            "{label} socket ownership or permissions are unsafe"
        ));
    }
    let cleanup = SocketCleanup {
        path: path.to_path_buf(),
        dev: socket_meta.dev(),
        ino: socket_meta.ino(),
    };
    Ok((listener, cleanup))
}

#[cfg(unix)]
pub(crate) struct SocketCleanup {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.dev
                && metadata.ino() == self.ino
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
#[path = "enrollment_control_tests.rs"]
mod tests;
