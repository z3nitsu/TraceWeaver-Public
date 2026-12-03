//! Bounded, server-authenticated TLS transport for the existing Begin
//! enrollment domain operation. This service is intentionally separate from
//! the normal mTLS NodeRegistry and exposes no trust or issuance operations.

use crate::enrollment_invitation::HubBootstrapView;
use crate::enrollment_protocol as wire;
use crate::enrollment_request::{
    self, BeginEnrollmentRequest, BeginEnrollmentTransportFields, PendingEnrollmentReceipt,
    ENROLLMENT_PROTOCOL_VERSION, MAX_BEGIN_REQUEST_BYTES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::{Buf, BufMut};
use hyper_util::rt::TokioIo;
use prost::Message;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, BufReader, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use tokio_stream::{wrappers::TcpListenerStream, Stream};
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::{Endpoint, Identity, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tower_service::Service;
use zeroize::Zeroizing;

const MAX_TRANSPORT_MESSAGE_BYTES: usize = 24 * 1024;
const MAX_WIRE_FIELDS: usize = 32;
const MAX_TLS_PEM_BYTES: usize = 64 * 1024;
const MAX_INFLIGHT_BEGIN: usize = 4;
const MAX_ENROLLMENT_CONNECTIONS: usize = 64;
const MAX_DROPPED_CONNECTIONS_PER_POLL: usize = 8;
const CONNECTION_LIFETIME: Duration = Duration::from_secs(30);
const BEGIN_RPC_PATH: &str = "/traceweaver.enrollment.v1.EnrollmentTransport/BeginEnrollment";
const GREETING_RPC_PATH: &str = "/traceweaver.enrollment.v1.EnrollmentTransport/Greeting";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SOURCE_ENTRIES: usize = 256;
const MAX_INVALID_INVITATION_ATTEMPTS: u8 = 5;
const MAX_SOURCE_ATTEMPTS_PER_MINUTE: usize = 20;
const MAX_HUB_ATTEMPTS_PER_MINUTE: usize = 100;
const RESULT_CHALLENGE_RPC_PATH: &str =
    "/traceweaver.enrollment.v1.EnrollmentTransport/IssueEnrollmentResultChallenge";
const FETCH_RESULT_RPC_PATH: &str =
    "/traceweaver.enrollment.v1.EnrollmentTransport/FetchEnrollmentResult";
const ACK_CHALLENGE_RPC_PATH: &str =
    "/traceweaver.enrollment.v1.EnrollmentTransport/IssueEnrollmentAcknowledgementChallenge";
const ACKNOWLEDGE_RPC_PATH: &str =
    "/traceweaver.enrollment.v1.EnrollmentTransport/AcknowledgeEnrollment";
const RESULT_CHALLENGE_TTL: Duration = Duration::from_secs(30);

/// Maximum decoded gRPC message size for the pre-enrollment service.
pub const MAX_ENROLLMENT_MESSAGE_BYTES: usize = MAX_TRANSPORT_MESSAGE_BYTES;

/// A byte message whose backing allocation is cleared when it leaves scope.
/// This limits secret lifetime in our codec buffers; it is not a claim that
/// TLS, kernel, allocator, or compiler copies are securely erased.
struct WireBytes(Zeroizing<Vec<u8>>);

impl WireBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

struct RawCodec;
struct RawEncoder;
struct RawDecoder;

impl Codec for RawCodec {
    type Encode = WireBytes;
    type Decode = WireBytes;
    type Encoder = RawEncoder;
    type Decoder = RawDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawDecoder
    }
}

impl Encoder for RawEncoder {
    type Item = WireBytes;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        if item.0.len() > MAX_TRANSPORT_MESSAGE_BYTES {
            return Err(Status::resource_exhausted(
                "enrollment message is too large",
            ));
        }
        dst.put_slice(item.as_slice());
        Ok(())
    }
}

impl Decoder for RawDecoder {
    type Item = WireBytes;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let len = src.remaining();
        if len > MAX_TRANSPORT_MESSAGE_BYTES {
            return Err(Status::resource_exhausted(
                "enrollment message is too large",
            ));
        }
        let mut bytes = vec![0; len];
        src.copy_to_slice(&mut bytes);
        Ok(Some(WireBytes::new(bytes)))
    }
}

#[derive(Clone)]
struct ServerState {
    config_path: PathBuf,
    hub_id: String,
    begin_permits: Arc<Semaphore>,
    attempts: Arc<Mutex<AttemptLimits>>,
    challenges: Arc<Mutex<EnrollmentChallengeStore>>,
}

const MAX_ENROLLMENT_CHALLENGES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ChallengePurpose {
    Result,
    Acknowledgement,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ChallengeKey {
    purpose: ChallengePurpose,
    request_id: String,
    nonce: [u8; 32],
}

#[derive(Default)]
struct EnrollmentChallengeStore(BTreeMap<ChallengeKey, std::time::Instant>);

impl EnrollmentChallengeStore {
    fn issue(&mut self, purpose: ChallengePurpose, request_id: &str) -> Result<[u8; 32], ()> {
        let now = std::time::Instant::now();
        self.0.retain(|_, expires| *expires > now);
        if self.0.len() >= MAX_ENROLLMENT_CHALLENGES {
            return Err(());
        }
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| ())?;
        self.0.insert(
            ChallengeKey {
                purpose,
                request_id: request_id.to_owned(),
                nonce,
            },
            now + RESULT_CHALLENGE_TTL,
        );
        Ok(nonce)
    }

    fn consume(&mut self, purpose: ChallengePurpose, request_id: &str, nonce: &[u8]) -> bool {
        let now = std::time::Instant::now();
        self.0.retain(|_, expires| *expires > now);
        let Ok(nonce) = <[u8; 32]>::try_from(nonce) else {
            return false;
        };
        self.0
            .remove(&ChallengeKey {
                purpose,
                request_id: request_id.to_owned(),
                nonce,
            })
            .is_some()
    }
}

#[derive(Default)]
struct AttemptLimits {
    hub_window: VecDeque<std::time::Instant>,
    source_windows: BTreeMap<IpAddr, VecDeque<std::time::Instant>>,
    invalid_invitation: BTreeMap<String, VecDeque<std::time::Instant>>,
}

impl AttemptLimits {
    fn admit_source_attempt(&mut self, source: IpAddr) -> bool {
        let now = std::time::Instant::now();
        prune_attempts(&mut self.hub_window, now);
        self.source_windows.retain(|_, attempts| {
            prune_attempts(attempts, now);
            !attempts.is_empty()
        });
        if self.hub_window.len() >= MAX_HUB_ATTEMPTS_PER_MINUTE {
            return false;
        }
        if !self.source_windows.contains_key(&source)
            && self.source_windows.len() >= MAX_SOURCE_ENTRIES
        {
            return false;
        }
        let source_attempts = self.source_windows.entry(source).or_default();
        if source_attempts.len() >= MAX_SOURCE_ATTEMPTS_PER_MINUTE {
            return false;
        }
        self.hub_window.push_back(now);
        source_attempts.push_back(now);
        true
    }

    fn invitation_allowed(&mut self, invitation_id: &str) -> bool {
        let now = std::time::Instant::now();
        self.invalid_invitation.retain(|_, attempts| {
            prune_attempts(attempts, now);
            !attempts.is_empty()
        });
        match self.invalid_invitation.get(invitation_id) {
            Some(attempts) => attempts.len() < usize::from(MAX_INVALID_INVITATION_ATTEMPTS),
            None => self.invalid_invitation.len() < 512,
        }
    }

    fn record_failed_invitation(&mut self, invitation_id: String) {
        let now = std::time::Instant::now();
        self.invalid_invitation.retain(|_, attempts| {
            prune_attempts(attempts, now);
            !attempts.is_empty()
        });
        if self.invalid_invitation.len() < 512
            || self.invalid_invitation.contains_key(&invitation_id)
        {
            let attempts = self.invalid_invitation.entry(invitation_id).or_default();
            prune_attempts(attempts, now);
            attempts.push_back(now);
        }
    }
}

fn prune_attempts(attempts: &mut VecDeque<std::time::Instant>, now: std::time::Instant) {
    while attempts
        .front()
        .is_some_and(|attempt| now.duration_since(*attempt) >= Duration::from_secs(60))
    {
        attempts.pop_front();
    }
}

struct LimitedTcpStream {
    stream: TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl tonic::transport::server::Connected for LimitedTcpStream {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        tonic::transport::server::TcpConnectInfo {
            local_addr: self.stream.local_addr().ok(),
            remote_addr: self.stream.peer_addr().ok(),
        }
    }
}

impl LimitedTcpStream {
    fn timed_out(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline.as_mut().poll(cx).is_ready()
    }
}

impl tokio::io::AsyncRead for LimitedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out(cx) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl tokio::io::AsyncWrite for LimitedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "enrollment connection expired",
            )));
        }
        Pin::new(&mut this.stream).poll_write(cx, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "enrollment connection expired",
            )));
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "enrollment connection expired",
            )));
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

struct BoundedTcpIncoming {
    listener: TcpListenerStream,
    connections: Arc<Semaphore>,
}

impl BoundedTcpIncoming {
    fn new(listener: TcpListener) -> Self {
        Self {
            listener: TcpListenerStream::new(listener),
            connections: Arc::new(Semaphore::new(MAX_ENROLLMENT_CONNECTIONS)),
        }
    }
}

impl Stream for BoundedTcpIncoming {
    type Item = Result<LimitedTcpStream, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let mut rejected = 0;
        loop {
            match Pin::new(&mut this.listener).poll_next(cx) {
                Poll::Ready(Some(Ok(stream))) => match this.connections.clone().try_acquire_owned()
                {
                    Ok(permit) => {
                        return Poll::Ready(Some(Ok(LimitedTcpStream {
                            stream,
                            _permit: permit,
                            deadline: Box::pin(tokio::time::sleep(CONNECTION_LIFETIME)),
                        })));
                    }
                    Err(_) => {
                        drop(stream);
                        rejected += 1;
                        if rejected >= MAX_DROPPED_CONNECTIONS_PER_POLL {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                },
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Ensure all Hub TLS entrypoints use the supported ring provider. Reject a
/// process-level provider with different crypto algorithms rather than silently
/// inheriting security behavior from an incompatible host configuration.
pub(crate) fn ensure_rustls_provider() -> Result<(), &'static str> {
    let expected = rustls::crypto::ring::default_provider();
    if let Some(installed) = rustls::crypto::CryptoProvider::get_default() {
        return if provider_matches(installed, &expected) {
            Ok(())
        } else {
            Err("an incompatible Rustls crypto provider is already configured")
        };
    }
    match expected.install_default() {
        Ok(()) => Ok(()),
        Err(installed)
            if provider_matches(&installed, &rustls::crypto::ring::default_provider()) =>
        {
            Ok(())
        }
        Err(_) => Err("an incompatible Rustls crypto provider is already configured"),
    }
}

fn provider_matches(
    actual: &rustls::crypto::CryptoProvider,
    expected: &rustls::crypto::CryptoProvider,
) -> bool {
    actual.cipher_suites == expected.cipher_suites
        && actual.kx_groups.len() == expected.kx_groups.len()
        && actual
            .kx_groups
            .iter()
            .zip(&expected.kx_groups)
            .all(|(actual, expected)| std::ptr::eq(*actual, *expected))
        && std::ptr::eq(actual.secure_random, expected.secure_random)
        && std::ptr::eq(actual.key_provider, expected.key_provider)
        && {
            let actual = actual.signature_verification_algorithms;
            let expected = expected.signature_verification_algorithms;
            actual.all.len() == expected.all.len()
                && actual
                    .all
                    .iter()
                    .zip(expected.all)
                    .all(|(actual, expected)| std::ptr::eq(*actual, *expected))
                && actual.mapping.len() == expected.mapping.len()
                && actual.mapping.iter().zip(expected.mapping).all(
                    |(
                        (actual_scheme, actual_algorithms),
                        (expected_scheme, expected_algorithms),
                    )| {
                        actual_scheme == expected_scheme
                            && actual_algorithms.len() == expected_algorithms.len()
                            && actual_algorithms
                                .iter()
                                .zip(*expected_algorithms)
                                .all(|(actual, expected)| std::ptr::eq(*actual, *expected))
                    },
                )
        }
}

/// Run the separately configured, server-authenticated enrollment listener.
/// The caller owns listener selection/binding; this function independently
/// reloads and validates the managed Hub identity and TLS material.
pub async fn serve_enrollment_transport(
    listener: TcpListener,
    config_path: PathBuf,
) -> Result<(), String> {
    ensure_rustls_provider()?;
    let hub_config = crate::managed_pki::inspect_hub_init(&config_path)?
        .ok_or("managed Hub is not initialized")?;
    hub_config.validate()?;
    let enrollment_address = hub_config
        .enrollment_listen_address
        .as_deref()
        .ok_or("managed Hub enrollment listener is not explicitly configured")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid managed Hub enrollment listener")?;
    let node_address = hub_config
        .listen_address
        .as_deref()
        .ok_or("managed Hub Node listener is not configured")?
        .parse::<SocketAddr>()
        .map_err(|_| "invalid managed Hub Node listener")?;
    if listener
        .local_addr()
        .map_err(|_| "cannot inspect enrollment listener")?
        != enrollment_address
        || node_address.port() == enrollment_address.port()
    {
        return Err("enrollment listener does not match isolated managed Hub configuration".into());
    }
    let bootstrap = crate::managed_pki::enrollment_bootstrap_info(&config_path)?;
    if bootstrap.view.hub_id != hub_config.hub_id
        || bootstrap.view.endpoint != format!("https://{enrollment_address}")
    {
        return Err("managed Hub enrollment identity does not match its listener".into());
    }
    let hub_id = hub_config.hub_id.clone();
    let certificate = read_managed_tls_file(
        hub_config
            .server_certificate
            .as_ref()
            .ok_or("managed Hub server certificate is missing")?
            .as_path(),
    )?;
    let private_key = read_managed_tls_file(
        hub_config
            .server_private_key
            .as_ref()
            .ok_or("managed Hub server key is missing")?
            .as_path(),
    )?;
    let state = ServerState {
        config_path,
        hub_id,
        begin_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_BEGIN)),
        challenges: Arc::new(Mutex::new(EnrollmentChallengeStore::default())),
        attempts: Arc::new(Mutex::new(AttemptLimits::default())),
    };
    let tls = ServerTlsConfig::new().identity(Identity::from_pem(certificate, private_key));
    tonic::transport::Server::builder()
        .tls_config(tls)
        .map_err(|_| "cannot configure enrollment TLS".to_owned())?
        .concurrency_limit_per_connection(8)
        .max_concurrent_streams(8)
        .timeout(REQUEST_TIMEOUT)
        .add_service(EnrollmentHttpService { state })
        .serve_with_incoming(BoundedTcpIncoming::new(listener))
        .await
        .map_err(|_| "enrollment transport stopped".to_owned())
}

fn read_managed_tls_file(path: &Path) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "cannot inspect managed TLS file")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_TLS_PEM_BYTES as u64
    {
        return Err("managed TLS file is invalid or exceeds its size limit".into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot read managed TLS file")?;
    let opened_metadata = file
        .metadata()
        .map_err(|_| "cannot inspect managed TLS file")?;
    if !opened_metadata.is_file()
        || opened_metadata.len() == 0
        || opened_metadata.len() > MAX_TLS_PEM_BYTES as u64
    {
        return Err("managed TLS file is invalid or exceeds its size limit".into());
    }
    let mut bytes = Vec::with_capacity(opened_metadata.len() as usize);
    file.take((MAX_TLS_PEM_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read managed TLS file")?;
    if bytes.is_empty() || bytes.len() > MAX_TLS_PEM_BYTES {
        return Err("managed TLS file exceeds its size limit".into());
    }
    Ok(bytes)
}

#[derive(Clone)]
struct EnrollmentHttpService {
    state: ServerState,
}

impl tonic::server::NamedService for EnrollmentHttpService {
    const NAME: &'static str = "traceweaver.enrollment.v1.EnrollmentTransport";
}

impl Service<http::Request<tonic::body::BoxBody>> for EnrollmentHttpService {
    type Response = http::Response<tonic::body::BoxBody>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::BoxBody>) -> Self::Future {
        let path = request.uri().path().to_owned();
        let state = self.state.clone();
        let mut grpc = tonic::server::Grpc::new(RawCodec)
            .max_decoding_message_size(MAX_TRANSPORT_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_TRANSPORT_MESSAGE_BYTES);
        match path.as_str() {
            GREETING_RPC_PATH => Box::pin(async move {
                Ok(grpc
                    .unary(
                        GreetingHandler {
                            hub_id: state.hub_id,
                            attempts: state.attempts,
                        },
                        request,
                    )
                    .await)
            }),
            BEGIN_RPC_PATH => {
                Box::pin(async move { Ok(grpc.unary(BeginHandler { state }, request).await) })
            }
            RESULT_CHALLENGE_RPC_PATH => {
                Box::pin(
                    async move { Ok(grpc.unary(ResultChallengeHandler { state }, request).await) },
                )
            }
            FETCH_RESULT_RPC_PATH => {
                Box::pin(async move { Ok(grpc.unary(FetchResultHandler { state }, request).await) })
            }
            ACK_CHALLENGE_RPC_PATH => Box::pin(async move {
                Ok(grpc
                    .unary(AcknowledgementChallengeHandler { state }, request)
                    .await)
            }),
            ACKNOWLEDGE_RPC_PATH => {
                Box::pin(async move { Ok(grpc.unary(AcknowledgeHandler { state }, request).await) })
            }
            _ => Box::pin(async move {
                Ok(Status::unimplemented("unsupported enrollment RPC").into_http())
            }),
        }
    }
}

struct GreetingHandler {
    hub_id: String,
    attempts: Arc<Mutex<AttemptLimits>>,
}

impl Service<Request<WireBytes>> for GreetingHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let hub_id = self.hub_id.clone();
        let attempts = self.attempts.clone();
        let source = request
            .remote_addr()
            .map(|address| address.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        Box::pin(async move {
            attempts
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .admit_source_attempt(source)
                .then_some(())
                .ok_or_else(|| Status::resource_exhausted("enrollment request limit reached"))?;
            strict_scan(request.get_ref().as_slice(), &[(1, 0)], &[])?;
            let greeting = wire::GreetingRequest::decode(request.get_ref().as_slice())
                .map_err(|_| Status::invalid_argument("malformed enrollment greeting"))?;
            if greeting.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            Ok(Response::new(WireBytes::new(
                wire::GreetingResponse {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    hub_id,
                }
                .encode_to_vec(),
            )))
        })
    }
}

struct ResultChallengeHandler {
    state: ServerState,
}

impl Service<Request<WireBytes>> for ResultChallengeHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move {
            if !admit_source_attempt(&state, &request) {
                return Err(Status::resource_exhausted(
                    "enrollment request limit reached",
                ));
            }
            strict_scan(request.get_ref().as_slice(), &[(1, 0), (2, 2), (3, 0)], &[])?;
            let message =
                wire::IssueEnrollmentResultChallengeRequest::decode(request.get_ref().as_slice())
                    .map_err(|_| Status::invalid_argument("malformed result challenge"))?;
            if message.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            if message.purpose != wire::EnrollmentChallengePurpose::Result as i32
                || !enrollment_request::valid_request_id(&message.request_id)
            {
                return Err(Status::invalid_argument("invalid result challenge"));
            }
            let nonce = state
                .challenges
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .issue(ChallengePurpose::Result, &message.request_id)
                .map_err(|_| Status::resource_exhausted("enrollment request limit reached"))?;
            Ok(Response::new(WireBytes::new(
                wire::EnrollmentResultChallengeResponse {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: message.request_id,
                    purpose: wire::EnrollmentChallengePurpose::Result as i32,
                    nonce_base64url: URL_SAFE_NO_PAD.encode(nonce),
                    expires_in_seconds: RESULT_CHALLENGE_TTL.as_secs() as u32,
                }
                .encode_to_vec(),
            )))
        })
    }
}

struct FetchResultHandler {
    state: ServerState,
}

impl Service<Request<WireBytes>> for FetchResultHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move {
            if !admit_source_attempt(&state, &request) {
                return Err(Status::resource_exhausted(
                    "enrollment request limit reached",
                ));
            }
            strict_scan(
                request.get_ref().as_slice(),
                &[(1, 0), (2, 2), (3, 0), (4, 2), (5, 2)],
                &[],
            )?;
            let message = wire::FetchEnrollmentResultRequest::decode(request.get_ref().as_slice())
                .map_err(|_| Status::invalid_argument("malformed result request"))?;
            if message.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            if message.purpose != wire::EnrollmentChallengePurpose::Result as i32
                || !enrollment_request::valid_request_id(&message.request_id)
                || message.proof_signature_der.is_empty()
                || message.proof_signature_der.len() > enrollment_request::MAX_RESULT_PROOF_BYTES
                || message.nonce_base64url.len() > 64
            {
                return Err(Status::permission_denied("enrollment result unavailable"));
            }
            let nonce = URL_SAFE_NO_PAD
                .decode(&message.nonce_base64url)
                .map_err(|_| Status::permission_denied("enrollment result unavailable"))?;
            if nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
                || URL_SAFE_NO_PAD.encode(&nonce) != message.nonce_base64url
            {
                return Err(Status::permission_denied("enrollment result unavailable"));
            }
            let valid_nonce = state
                .challenges
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .consume(ChallengePurpose::Result, &message.request_id, &nonce);
            if !valid_nonce {
                return Err(Status::permission_denied("enrollment result unavailable"));
            }
            let request_id = message.request_id;
            let result = tokio::time::timeout(
                REQUEST_TIMEOUT,
                crate::enrollment_control::call_fetch_result(
                    &state.config_path,
                    request_id.clone(),
                    &nonce,
                    &message.proof_signature_der,
                ),
            )
            .await;
            let result = match result {
                Ok(Ok(result))
                    if result.protocol_version == ENROLLMENT_PROTOCOL_VERSION
                        && result.hub_id == state.hub_id
                        && result.request_id == request_id
                        && !result.certificate_der.is_empty()
                        && result.certificate_der.len() <= 4 * 1024 =>
                {
                    result
                }
                _ => return Err(Status::permission_denied("enrollment result unavailable")),
            };
            Ok(Response::new(WireBytes::new(encode_delivered_result(
                &result,
            ))))
        })
    }
}

struct AcknowledgementChallengeHandler {
    state: ServerState,
}

impl Service<Request<WireBytes>> for AcknowledgementChallengeHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move {
            if !admit_source_attempt(&state, &request) {
                return Err(Status::resource_exhausted(
                    "enrollment request limit reached",
                ));
            }
            strict_scan(request.get_ref().as_slice(), &[(1, 0), (2, 2), (3, 0)], &[])?;
            let message = wire::IssueEnrollmentAcknowledgementChallengeRequest::decode(
                request.get_ref().as_slice(),
            )
            .map_err(|_| Status::invalid_argument("malformed acknowledgement challenge"))?;
            if message.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            if message.purpose != wire::EnrollmentChallengePurpose::Acknowledgement as i32
                || !enrollment_request::valid_request_id(&message.request_id)
            {
                return Err(Status::invalid_argument(
                    "invalid acknowledgement challenge",
                ));
            }
            let nonce = state
                .challenges
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .issue(ChallengePurpose::Acknowledgement, &message.request_id)
                .map_err(|_| Status::resource_exhausted("enrollment request limit reached"))?;
            Ok(Response::new(WireBytes::new(
                wire::EnrollmentAcknowledgementChallengeResponse {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: message.request_id,
                    purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
                    nonce_base64url: URL_SAFE_NO_PAD.encode(nonce),
                    expires_in_seconds: RESULT_CHALLENGE_TTL.as_secs() as u32,
                }
                .encode_to_vec(),
            )))
        })
    }
}

struct AcknowledgeHandler {
    state: ServerState,
}

impl Service<Request<WireBytes>> for AcknowledgeHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move {
            if !admit_source_attempt(&state, &request) {
                return Err(Status::resource_exhausted(
                    "enrollment request limit reached",
                ));
            }
            strict_scan(
                request.get_ref().as_slice(),
                &[(1, 0), (2, 2), (3, 2), (4, 2), (5, 0), (6, 2), (7, 2)],
                &[],
            )?;
            let message = wire::AcknowledgeEnrollmentRequest::decode(request.get_ref().as_slice())
                .map_err(|_| Status::invalid_argument("malformed acknowledgement"))?;
            if message.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            if message.purpose != wire::EnrollmentChallengePurpose::Acknowledgement as i32
                || !enrollment_request::valid_request_id(&message.request_id)
                || message.node_id.len() > 256
                || message.certificate_sha256.len() != 64
                || message.proof_signature_der.is_empty()
                || message.proof_signature_der.len() > enrollment_request::MAX_RESULT_PROOF_BYTES
                || message.nonce_base64url.len() > 64
            {
                return Err(Status::permission_denied(
                    "enrollment acknowledgement unavailable",
                ));
            }
            let nonce = URL_SAFE_NO_PAD
                .decode(&message.nonce_base64url)
                .map_err(|_| Status::permission_denied("enrollment acknowledgement unavailable"))?;
            if nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
                || URL_SAFE_NO_PAD.encode(&nonce) != message.nonce_base64url
            {
                return Err(Status::permission_denied(
                    "enrollment acknowledgement unavailable",
                ));
            }
            let valid_nonce = state
                .challenges
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .consume(
                    ChallengePurpose::Acknowledgement,
                    &message.request_id,
                    &nonce,
                );
            if !valid_nonce {
                return Err(Status::permission_denied(
                    "enrollment acknowledgement unavailable",
                ));
            }
            let request_id = message.request_id;
            let node_id = message.node_id;
            let certificate_sha256 = message.certificate_sha256;
            let acknowledgement = tokio::time::timeout(
                REQUEST_TIMEOUT,
                crate::enrollment_control::call_acknowledge(
                    &state.config_path,
                    request_id.clone(),
                    node_id.clone(),
                    certificate_sha256.clone(),
                    &nonce,
                    &message.proof_signature_der,
                ),
            )
            .await;
            let acknowledgement = match acknowledgement {
                Ok(Ok(acknowledgement))
                    if acknowledgement.protocol_version == ENROLLMENT_PROTOCOL_VERSION
                        && acknowledgement.request_id == request_id
                        && acknowledgement.node_id == node_id
                        && acknowledgement.certificate_sha256 == certificate_sha256
                        && acknowledgement.state
                            == crate::enrollment_invitation::InvitationState::Acknowledged =>
                {
                    acknowledgement
                }
                _ => {
                    return Err(Status::permission_denied(
                        "enrollment acknowledgement unavailable",
                    ))
                }
            };
            Ok(Response::new(WireBytes::new(
                wire::EnrollmentAcknowledgementResponse {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: acknowledgement.request_id,
                    node_id: acknowledgement.node_id,
                    certificate_sha256: acknowledgement.certificate_sha256,
                    state: "acknowledged".into(),
                }
                .encode_to_vec(),
            )))
        })
    }
}

fn admit_source_attempt(state: &ServerState, request: &Request<WireBytes>) -> bool {
    let source = request
        .remote_addr()
        .map(|address| address.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    state
        .attempts
        .lock()
        .map(|mut attempts| attempts.admit_source_attempt(source))
        .unwrap_or(false)
}
struct BeginHandler {
    state: ServerState,
}

impl Service<Request<WireBytes>> for BeginHandler {
    type Response = Response<WireBytes>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<WireBytes>) -> Self::Future {
        let state = self.state.clone();
        Box::pin(async move {
            let source = request
                .remote_addr()
                .map(|address| address.ip())
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            state
                .attempts
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .admit_source_attempt(source)
                .then_some(())
                .ok_or_else(|| Status::resource_exhausted("enrollment request limit reached"))?;
            strict_scan(
                request.get_ref().as_slice(),
                &[
                    (1, 0),
                    (2, 2),
                    (3, 2),
                    (4, 2),
                    (5, 2),
                    (6, 2),
                    (7, 2),
                    (8, 2),
                ],
                &[7],
            )?;
            let mut message = wire::BeginEnrollmentWire::decode(request.get_ref().as_slice())
                .map_err(|_| Status::invalid_argument("malformed enrollment request"))?;
            let secret = Zeroizing::new(std::mem::take(&mut message.invitation_secret));
            if message.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
                return Err(Status::failed_precondition(
                    "unsupported enrollment protocol version",
                ));
            }
            if message.hub_id != state.hub_id {
                return Err(Status::permission_denied("enrollment request denied"));
            }
            if !state
                .attempts
                .lock()
                .map_err(|_| Status::unavailable("enrollment service unavailable"))?
                .invitation_allowed(&message.invitation_id)
            {
                return Err(Status::permission_denied("enrollment request denied"));
            }
            let failed_invitation_id = message.invitation_id.clone();
            let request =
                BeginEnrollmentRequest::from_transport_fields(BeginEnrollmentTransportFields {
                    protocol_version: message.protocol_version,
                    hub_id: message.hub_id,
                    invitation_id: message.invitation_id,
                    request_id: message.request_id,
                    secret,
                    csr_der: message.csr_der,
                    requested_alias: message.requested_alias,
                    proof_signature_der: message.proof_signature_der,
                })
                .map_err(|_| {
                    if enrollment_request::valid_invitation_id(&failed_invitation_id) {
                        if let Ok(mut attempts) = state.attempts.lock() {
                            attempts.record_failed_invitation(failed_invitation_id.clone());
                        }
                    }
                    Status::permission_denied("enrollment request denied")
                })?;
            let permit = state
                .begin_permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| Status::resource_exhausted("enrollment request limit reached"))?;
            let config_path = state.config_path.clone();
            let invitation_id = request.invitation_id.clone();
            let _permit = permit;
            let result = tokio::time::timeout(
                REQUEST_TIMEOUT,
                crate::enrollment_control::call_begin(&config_path, request),
            )
            .await;
            let receipt = match result {
                Ok(Ok(receipt)) => receipt,
                _ => {
                    if let Ok(mut attempts) = state.attempts.lock() {
                        attempts.record_failed_invitation(invitation_id);
                    }
                    return Err(Status::permission_denied("enrollment request denied"));
                }
            };
            Ok(Response::new(WireBytes::new(encode_receipt(&receipt))))
        })
    }
}

fn current_unix_time() -> Result<i64, ()> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs();
    i64::try_from(seconds).map_err(|_| ())
}

fn encode_delivered_result(
    result: &crate::enrollment_invitation::DeliveredEnrollmentResult,
) -> Vec<u8> {
    wire::EnrollmentResultResponse {
        protocol_version: result.protocol_version,
        hub_id: result.hub_id.clone(),
        invitation_id: result.invitation_id.clone(),
        request_id: result.request_id.clone(),
        csr_sha256: result.csr_sha256.clone(),
        public_key_sha256: result.public_key_sha256.clone(),
        node_id: result.node_id.clone(),
        certificate_der: result.certificate_der.clone(),
        certificate_sha256: result.certificate_sha256.clone(),
        serial_hex: result.serial_hex.clone(),
        not_before_unix: result.not_before_unix,
        not_after_unix: result.not_after_unix,
        state: "issued".to_owned(),
    }
    .encode_to_vec()
}
fn encode_receipt(receipt: &PendingEnrollmentReceipt) -> Vec<u8> {
    wire::PendingEnrollmentResponse {
        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
        request_id: receipt.request_id.clone(),
        csr_sha256: receipt.csr_sha256.clone(),
        public_key_sha256: receipt.public_key_sha256.clone(),
        first_presented_at_unix: receipt.first_presented_at_unix,
        approval_deadline_unix: receipt.approval_deadline_unix,
    }
    .encode_to_vec()
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}
#[derive(Clone, Copy, Debug)]
struct DecodeError {
    code: tonic::Code,
    message: &'static str,
}

impl DecodeError {
    const fn invalid_argument(message: &'static str) -> Self {
        Self {
            code: tonic::Code::InvalidArgument,
            message,
        }
    }

    const fn resource_exhausted(message: &'static str) -> Self {
        Self {
            code: tonic::Code::ResourceExhausted,
            message,
        }
    }

    const fn data_loss(message: &'static str) -> Self {
        Self {
            code: tonic::Code::DataLoss,
            message,
        }
    }

    const fn failed_precondition(message: &'static str) -> Self {
        Self {
            code: tonic::Code::FailedPrecondition,
            message,
        }
    }
}

impl From<DecodeError> for Status {
    fn from(error: DecodeError) -> Self {
        Status::new(error.code, error.message)
    }
}

fn decode_receipt(bytes: &[u8]) -> Result<PendingEnrollmentReceipt, DecodeError> {
    strict_scan(
        bytes,
        &[(1, 0), (2, 2), (3, 2), (4, 2), (5, 0), (6, 0)],
        &[],
    )?;
    let receipt = wire::PendingEnrollmentResponse::decode(bytes)
        .map_err(|_| DecodeError::data_loss("malformed enrollment receipt"))?;
    if receipt.protocol_version != ENROLLMENT_PROTOCOL_VERSION {
        return Err(DecodeError::failed_precondition(
            "unsupported enrollment protocol version",
        ));
    }
    if receipt.request_id.is_empty()
        || receipt.request_id.len() > 128
        || !valid_sha256(&receipt.csr_sha256)
        || !valid_sha256(&receipt.public_key_sha256)
        || receipt.first_presented_at_unix <= 0
        || receipt.approval_deadline_unix <= receipt.first_presented_at_unix
        || receipt.approval_deadline_unix - receipt.first_presented_at_unix
            != enrollment_request::PENDING_ENROLLMENT_LIFETIME_SECONDS
    {
        return Err(DecodeError::data_loss("invalid enrollment receipt"));
    }
    Ok(PendingEnrollmentReceipt {
        request_id: receipt.request_id,
        csr_sha256: receipt.csr_sha256,
        public_key_sha256: receipt.public_key_sha256,
        first_presented_at_unix: receipt.first_presented_at_unix,
        approval_deadline_unix: receipt.approval_deadline_unix,
    })
}

fn strict_scan(bytes: &[u8], fields: &[(u32, u8)], optional: &[u32]) -> Result<(), DecodeError> {
    if bytes.is_empty() || bytes.len() > MAX_TRANSPORT_MESSAGE_BYTES {
        return Err(DecodeError::resource_exhausted(
            "invalid enrollment message size",
        ));
    }
    let mut offset = 0usize;
    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    while offset < bytes.len() {
        count += 1;
        if count > MAX_WIRE_FIELDS {
            return Err(DecodeError::invalid_argument(
                "too many enrollment wire fields",
            ));
        }
        let key = read_varint(bytes, &mut offset)?;
        let field_number = u32::try_from(key >> 3)
            .ok()
            .filter(|number| *number > 0 && *number <= 536_870_911)
            .ok_or_else(|| DecodeError::invalid_argument("malformed enrollment wire field"))?;
        let wire_type = (key & 7) as u8;
        let Some((_, expected_wire)) = fields.iter().find(|(number, _)| *number == field_number)
        else {
            return Err(DecodeError::invalid_argument(
                "unsupported enrollment wire field",
            ));
        };
        if wire_type != *expected_wire || !seen.insert(field_number) {
            return Err(DecodeError::invalid_argument(
                "duplicate or malformed enrollment wire field",
            ));
        }
        match wire_type {
            0 => {
                read_varint(bytes, &mut offset)?;
            }
            1 => advance_bounded(bytes, &mut offset, 8)?,
            2 => {
                let len = usize::try_from(read_varint(bytes, &mut offset)?)
                    .map_err(|_| DecodeError::invalid_argument("malformed enrollment length"))?;
                advance_bounded(bytes, &mut offset, len)?;
            }
            5 => advance_bounded(bytes, &mut offset, 4)?,
            _ => {
                return Err(DecodeError::invalid_argument(
                    "unsupported enrollment wire type",
                ))
            }
        }
    }
    if fields
        .iter()
        .any(|(number, _)| !optional.contains(number) && !seen.contains(number))
    {
        return Err(DecodeError::invalid_argument(
            "missing enrollment wire field",
        ));
    }
    Ok(())
}

fn read_varint(bytes: &[u8], offset: &mut usize) -> Result<u64, DecodeError> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *bytes
            .get(*offset)
            .ok_or_else(|| DecodeError::invalid_argument("truncated enrollment varint"))?;
        *offset += 1;
        if index == 9 && byte > 1 {
            return Err(DecodeError::invalid_argument(
                "overflowing enrollment varint",
            ));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(DecodeError::invalid_argument(
                    "noncanonical enrollment varint",
                ));
            }
            return Ok(value);
        }
    }
    Err(DecodeError::invalid_argument(
        "overflowing enrollment varint",
    ))
}

fn advance_bounded(bytes: &[u8], offset: &mut usize, len: usize) -> Result<(), DecodeError> {
    let end = (*offset)
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| DecodeError::invalid_argument("truncated enrollment field"))?;
    *offset = end;
    Ok(())
}
fn decode_greeting(bytes: &[u8]) -> Result<wire::GreetingResponse, DecodeError> {
    strict_scan(bytes, &[(1, 0), (2, 2)], &[])?;
    let response = wire::GreetingResponse::decode(bytes)
        .map_err(|_| DecodeError::data_loss("malformed enrollment greeting"))?;
    if response.protocol_version != ENROLLMENT_PROTOCOL_VERSION || response.hub_id.is_empty() {
        return Err(DecodeError::failed_precondition(
            "unsupported enrollment protocol version",
        ));
    }
    Ok(response)
}

fn parse_ca_certificate(
    pem: &[u8],
    bootstrap: &HubBootstrapView,
) -> Result<CertificateDer<'static>, String> {
    if pem.is_empty() || pem.len() > MAX_TLS_PEM_BYTES {
        return Err("invalid bounded Hub CA certificate".into());
    }
    let mut reader = BufReader::new(pem);
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid Hub CA certificate")?;
    if certificates.len() != 1
        || hex_lower(&Sha256::digest(certificates[0].as_ref())) != bootstrap.ca_certificate_sha256
    {
        return Err("Hub CA certificate does not match the invitation pin".into());
    }
    Ok(certificates
        .into_iter()
        .next()
        .expect("one checked certificate"))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

#[derive(Clone)]
struct PinnedTlsConnector {
    config: Arc<ClientConfig>,
    expected_server_name: String,
    expected_spki_sha256: String,
    peer_certificate: Arc<Mutex<Option<Vec<u8>>>>,
}

impl Service<http::Uri> for PinnedTlsConnector {
    type Response = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let authority = uri.authority().map(|value| value.as_str().to_owned());
        let config = self.config.clone();
        let expected_name = self.expected_server_name.clone();
        let expected_pin = self.expected_spki_sha256.clone();
        let peer_certificate = self.peer_certificate.clone();
        Box::pin(async move {
            let authority = authority.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Hub endpoint has no authority")
            })?;
            let stream = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect(authority))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hub connect timed out"))??;
            stream.set_nodelay(true)?;
            let server_name = ServerName::try_from(expected_name).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid pinned Hub server name",
                )
            })?;
            let stream = tokio::time::timeout(
                REQUEST_TIMEOUT,
                TlsConnector::from(config).connect(server_name, stream),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hub TLS handshake timed out"))?
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hub TLS verification failed",
                )
            })?;
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Hub has no TLS certificate",
                    )
                })?;
            if leaf.as_ref().len() > 16 * 1024 || peer_spki_sha256(leaf.as_ref())? != expected_pin {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hub TLS key does not match the invitation pin",
                ));
            }
            *peer_certificate
                .lock()
                .map_err(|_| io::Error::other("Hub peer state unavailable"))? =
                Some(leaf.as_ref().to_vec());
            Ok(TokioIo::new(stream))
        })
    }
}

fn peer_spki_sha256(certificate_der: &[u8]) -> io::Result<String> {
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Hub certificate"))?;
    Ok(hex_lower(&Sha256::digest(certificate.public_key().raw)))
}

/// Build the existing normal NodeRegistry channel with client authentication
/// plus the Hub SPKI pin retained by managed enrollment. The TLS service and
/// gRPC API are unchanged; this only strengthens the connector used by managed
/// Node configurations.
pub(crate) async fn connect_managed_mtls_channel(
    endpoint: &str,
    expected_server_name: &str,
    expected_server_spki_sha256: &str,
    ca_pem: &[u8],
    client_certificate_pem: &[u8],
    client_private_key_pem: &[u8],
) -> Result<tonic::transport::Channel, String> {
    ensure_rustls_provider()?;
    let uri = Endpoint::from_shared(endpoint.to_owned())
        .map_err(|_| "invalid managed Hub endpoint")?
        .uri()
        .clone();
    if uri.scheme_str() != Some("https")
        || uri
            .authority()
            .is_none_or(|authority| authority.as_str().contains('@'))
        || uri.query().is_some()
        || uri.path() != "/"
        || expected_server_spki_sha256.len() != 64
        || !expected_server_spki_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err("invalid managed Hub TLS endpoint or pin".into());
    }
    let mut ca_reader = BufReader::new(ca_pem);
    let ca_certificates = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid managed Hub CA PEM")?;
    if ca_certificates.len() != 1 {
        return Err("managed Hub CA PEM must contain exactly one certificate".into());
    }
    let mut client_reader = BufReader::new(client_certificate_pem);
    let client_certificates = rustls_pemfile::certs(&mut client_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid managed Node certificate PEM")?;
    if client_certificates.len() != 1 {
        return Err("managed Node certificate PEM must contain exactly one certificate".into());
    }
    let mut key_reader = BufReader::new(client_private_key_pem);
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| "invalid managed Node private-key PEM")?
        .ok_or("managed Node private key is missing")?;
    let mut roots = RootCertStore::empty();
    roots
        .add(ca_certificates[0].clone())
        .map_err(|_| "invalid managed Hub CA certificate")?;
    let mut tls_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certificates, private_key)
        .map_err(|_| "managed Node certificate and key do not form a TLS identity")?;
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let peer_certificate = Arc::new(Mutex::new(None));
    let connector = PinnedTlsConnector {
        config: Arc::new(tls_config),
        expected_server_name: expected_server_name.to_owned(),
        expected_spki_sha256: expected_server_spki_sha256.to_owned(),
        peer_certificate,
    };
    // The custom connector owns TLS so the gRPC channel uses an internal HTTP
    // URI and never performs an unpinned second TLS handshake.
    let internal_endpoint = format!(
        "http://{}",
        uri.authority()
            .ok_or("managed Hub endpoint has no authority")?
    );
    Endpoint::from_shared(internal_endpoint)
        .map_err(|_| "invalid managed Hub endpoint")?
        .connect_timeout(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .connect_with_connector(connector)
        .await
        .map_err(|_| "cannot establish pinned managed Hub mTLS connection".into())
}

/// Submit a saved Begin request after authenticating the intended Hub. The
/// caller confirms the returned receipt through the protected local state API.
pub async fn submit_begin_enrollment(
    endpoint: &str,
    bootstrap: &HubBootstrapView,
    hub_ca_certificate_pem: &[u8],
    request: &BeginEnrollmentRequest,
) -> Result<PendingEnrollmentReceipt, String> {
    let uri = validate_enrollment_endpoint(endpoint, bootstrap)?;
    if bootstrap.server_spki_sha256.len() != 64
        || !bootstrap
            .server_spki_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("invalid Hub server-key pin".into());
    }
    let (mut grpc, _) =
        connect_pinned_enrollment_service(uri, bootstrap, hub_ca_certificate_pem, |error| {
            format!("cannot establish pinned Hub TLS connection: {error:?}")
        })
        .await?;
    if request.hub_id != bootstrap.hub_id
        || request.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || request.csr_der.len() > MAX_BEGIN_REQUEST_BYTES
    {
        return Err("saved enrollment request does not match the invitation".into());
    }
    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let mut begin = wire::BeginEnrollmentWire {
        protocol_version: request.protocol_version,
        hub_id: request.hub_id.clone(),
        invitation_id: request.invitation_id.clone(),
        request_id: request.request_id.clone(),
        invitation_secret: request.invitation_secret().to_owned(),
        csr_der: request.csr_der.clone(),
        requested_alias: request.requested_alias.clone(),
        proof_signature_der: request.proof_signature_der.clone(),
    };
    let encoded = begin.encode_to_vec();
    use zeroize::Zeroize;
    begin.invitation_secret.zeroize();
    let response = grpc
        .unary(
            Request::new(WireBytes::new(encoded)),
            http::uri::PathAndQuery::from_static(BEGIN_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|status| match status.code() {
            tonic::Code::FailedPrecondition => "Hub rejected the enrollment protocol version",
            tonic::Code::ResourceExhausted => "Hub enrollment request limit reached",
            _ => "Hub denied the enrollment request",
        })?;
    decode_receipt(response.get_ref().as_slice())
        .map_err(|_| "Hub returned an invalid Pending receipt".into())
}

/// Retrieve and atomically install the exact issued certificate for the saved
/// Node request. TLS is authenticated against the invitation before any
/// challenge proof is sent; a saved result is revalidated and returned exactly.
pub async fn fetch_enrollment_result(
    endpoint: &str,
    bootstrap: &HubBootstrapView,
    hub_ca_certificate_pem: &[u8],
    state_path: &Path,
) -> Result<enrollment_request::InstalledEnrollmentResult, String> {
    let (request_id, existing) =
        enrollment_request::result_delivery_context(state_path, bootstrap)?;
    if let Some(result) = existing {
        return Ok(result);
    }
    let uri = validate_enrollment_endpoint(endpoint, bootstrap)?;
    let (mut grpc, ca_certificate) =
        connect_pinned_enrollment_service(uri, bootstrap, hub_ca_certificate_pem, |_| {
            "cannot establish pinned Hub TLS connection".into()
        })
        .await?;

    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let challenge = grpc
        .unary(
            Request::new(WireBytes::new(
                wire::IssueEnrollmentResultChallengeRequest {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: request_id.clone(),
                    purpose: wire::EnrollmentChallengePurpose::Result as i32,
                }
                .encode_to_vec(),
            )),
            http::uri::PathAndQuery::from_static(RESULT_CHALLENGE_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|_| "Hub enrollment result challenge failed")?;
    strict_scan(
        challenge.get_ref().as_slice(),
        &[(1, 0), (2, 2), (3, 0), (4, 2), (5, 0)],
        &[],
    )
    .map_err(|_| "Hub enrollment result challenge is malformed")?;
    let challenge = wire::EnrollmentResultChallengeResponse::decode(challenge.get_ref().as_slice())
        .map_err(|_| "Hub enrollment result challenge is malformed")?;
    if challenge.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || challenge.request_id != request_id
        || challenge.purpose != wire::EnrollmentChallengePurpose::Result as i32
        || challenge.expires_in_seconds == 0
        || challenge.expires_in_seconds > RESULT_CHALLENGE_TTL.as_secs() as u32
    {
        return Err("Hub enrollment result challenge is invalid".into());
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(&challenge.nonce_base64url)
        .map_err(|_| "Hub enrollment result challenge is invalid")?;
    if nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || URL_SAFE_NO_PAD.encode(&nonce) != challenge.nonce_base64url
    {
        return Err("Hub enrollment result challenge is invalid".into());
    }
    let proof_signature_der = enrollment_request::sign_result_challenge_proof(state_path, &nonce)?;
    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let fetched = grpc
        .unary(
            Request::new(WireBytes::new(
                wire::FetchEnrollmentResultRequest {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: request_id.clone(),
                    purpose: wire::EnrollmentChallengePurpose::Result as i32,
                    nonce_base64url: challenge.nonce_base64url,
                    proof_signature_der,
                }
                .encode_to_vec(),
            )),
            http::uri::PathAndQuery::from_static(FETCH_RESULT_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|_| "Hub enrollment result is unavailable")?;
    strict_scan(
        fetched.get_ref().as_slice(),
        &[
            (1, 0),
            (2, 2),
            (3, 2),
            (4, 2),
            (5, 2),
            (6, 2),
            (7, 2),
            (8, 2),
            (9, 2),
            (10, 2),
            (11, 0),
            (12, 0),
            (13, 2),
        ],
        &[],
    )
    .map_err(|_| "Hub enrollment result is malformed")?;
    let fetched = wire::EnrollmentResultResponse::decode(fetched.get_ref().as_slice())
        .map_err(|_| "Hub enrollment result is malformed")?;
    if fetched.state != "issued"
        || fetched.certificate_der.is_empty()
        || fetched.certificate_der.len() > 4 * 1024
    {
        return Err("Hub enrollment result is invalid".into());
    }
    let delivered = crate::enrollment_invitation::DeliveredEnrollmentResult {
        protocol_version: fetched.protocol_version,
        hub_id: fetched.hub_id,
        invitation_id: fetched.invitation_id,
        request_id: fetched.request_id,
        csr_sha256: fetched.csr_sha256,
        public_key_sha256: fetched.public_key_sha256,
        node_id: fetched.node_id,
        certificate_der: fetched.certificate_der,
        certificate_sha256: fetched.certificate_sha256,
        serial_hex: fetched.serial_hex,
        not_before_unix: fetched.not_before_unix,
        not_after_unix: fetched.not_after_unix,
    };
    enrollment_request::install_delivered_enrollment_result(
        state_path,
        ca_certificate.as_ref(),
        &delivered,
        current_unix_time().map_err(|_| "local clock is invalid")?,
    )
}

/// Confirm that the Node has installed the exact issued result and persist
/// local completion only after the pinned Hub durably acknowledges it.
pub async fn acknowledge_enrollment(
    endpoint: &str,
    bootstrap: &HubBootstrapView,
    hub_ca_certificate_pem: &[u8],
    state_path: &Path,
) -> Result<enrollment_request::InstalledEnrollmentResult, String> {
    let context = enrollment_request::enrollment_acknowledgement_context(state_path, bootstrap)?;
    if context.completed {
        return enrollment_request::installed_enrollment_result(state_path)?
            .ok_or("completed Node enrollment is missing its installed result".into());
    }
    let response = request_enrollment_acknowledgement(
        endpoint,
        bootstrap,
        hub_ca_certificate_pem,
        state_path,
        &context,
    )
    .await?;
    enrollment_request::mark_enrollment_acknowledged(
        state_path,
        &response.request_id,
        &response.node_id,
        &response.certificate_sha256,
    )
}

async fn request_enrollment_acknowledgement(
    endpoint: &str,
    bootstrap: &HubBootstrapView,
    hub_ca_certificate_pem: &[u8],
    state_path: &Path,
    context: &enrollment_request::EnrollmentAcknowledgementContext,
) -> Result<wire::EnrollmentAcknowledgementResponse, String> {
    let uri = validate_enrollment_endpoint(endpoint, bootstrap)?;
    let (mut grpc, _) =
        connect_pinned_enrollment_service(uri, bootstrap, hub_ca_certificate_pem, |_| {
            "cannot establish pinned Hub TLS connection".into()
        })
        .await?;
    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let challenge = grpc
        .unary(
            Request::new(WireBytes::new(
                wire::IssueEnrollmentAcknowledgementChallengeRequest {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: context.request_id.clone(),
                    purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
                }
                .encode_to_vec(),
            )),
            http::uri::PathAndQuery::from_static(ACK_CHALLENGE_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|_| "Hub acknowledgement challenge failed")?;
    strict_scan(
        challenge.get_ref().as_slice(),
        &[(1, 0), (2, 2), (3, 0), (4, 2), (5, 0)],
        &[],
    )
    .map_err(|_| "Hub acknowledgement challenge is malformed")?;
    let challenge =
        wire::EnrollmentAcknowledgementChallengeResponse::decode(challenge.get_ref().as_slice())
            .map_err(|_| "Hub acknowledgement challenge is malformed")?;
    if challenge.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || challenge.request_id != context.request_id
        || challenge.purpose != wire::EnrollmentChallengePurpose::Acknowledgement as i32
        || challenge.expires_in_seconds == 0
        || challenge.expires_in_seconds > RESULT_CHALLENGE_TTL.as_secs() as u32
    {
        return Err("Hub acknowledgement challenge is invalid".into());
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(&challenge.nonce_base64url)
        .map_err(|_| "Hub acknowledgement challenge is invalid")?;
    if nonce.len() != enrollment_request::RESULT_CHALLENGE_NONCE_BYTES
        || URL_SAFE_NO_PAD.encode(&nonce) != challenge.nonce_base64url
    {
        return Err("Hub acknowledgement challenge is invalid".into());
    }
    let proof_signature_der =
        enrollment_request::sign_acknowledgement_challenge_proof(state_path, &nonce)?;
    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let response = grpc
        .unary(
            Request::new(WireBytes::new(
                wire::AcknowledgeEnrollmentRequest {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    request_id: context.request_id.clone(),
                    node_id: context.node_id.clone(),
                    certificate_sha256: context.certificate_sha256.clone(),
                    purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
                    nonce_base64url: challenge.nonce_base64url,
                    proof_signature_der,
                }
                .encode_to_vec(),
            )),
            http::uri::PathAndQuery::from_static(ACKNOWLEDGE_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|_| "Hub enrollment acknowledgement is unavailable")?;
    strict_scan(
        response.get_ref().as_slice(),
        &[(1, 0), (2, 2), (3, 2), (4, 2), (5, 2)],
        &[],
    )
    .map_err(|_| "Hub acknowledgement response is malformed")?;
    let response = wire::EnrollmentAcknowledgementResponse::decode(response.get_ref().as_slice())
        .map_err(|_| "Hub acknowledgement response is malformed")?;
    if response.protocol_version != ENROLLMENT_PROTOCOL_VERSION
        || response.request_id != context.request_id
        || response.node_id != context.node_id
        || response.certificate_sha256 != context.certificate_sha256
        || response.state != "acknowledged"
    {
        return Err("Hub acknowledgement response does not match the installed result".into());
    }
    Ok(response)
}

fn validate_enrollment_endpoint(
    endpoint: &str,
    bootstrap: &HubBootstrapView,
) -> Result<http::Uri, String> {
    ensure_rustls_provider()?;
    if endpoint != bootstrap.endpoint || endpoint.len() > 4096 {
        return Err("enrollment endpoint does not match the invitation".into());
    }
    let uri = Endpoint::from_shared(endpoint.to_owned())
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
    Ok(uri)
}

async fn connect_pinned_enrollment_service(
    uri: http::Uri,
    bootstrap: &HubBootstrapView,
    hub_ca_certificate_pem: &[u8],
    connection_error: impl FnOnce(tonic::transport::Error) -> String,
) -> Result<
    (
        tonic::client::Grpc<tonic::transport::Channel>,
        CertificateDer<'static>,
    ),
    String,
> {
    let ca_certificate = parse_ca_certificate(hub_ca_certificate_pem, bootstrap)?;
    let mut roots = RootCertStore::empty();
    roots
        .add(ca_certificate.clone())
        .map_err(|_| "invalid pinned Hub CA certificate")?;
    let mut tls_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    let peer_certificate = Arc::new(Mutex::new(None));
    let connector = PinnedTlsConnector {
        config: Arc::new(tls_config),
        expected_server_name: bootstrap.expected_tls_server_name.clone(),
        expected_spki_sha256: bootstrap.server_spki_sha256.to_ascii_lowercase(),
        peer_certificate: peer_certificate.clone(),
    };
    // Tonic otherwise adds a second TLS layer for HTTPS URIs. Callers checked
    // the invitation URL, and this connector owns TLS, so its internal Channel
    // URI is HTTP by design.
    let connector_endpoint = format!(
        "http://{}",
        uri.authority()
            .ok_or("invalid enrollment endpoint authority")?
    );
    let channel = Endpoint::from_shared(connector_endpoint)
        .map_err(|_| "invalid enrollment endpoint")?
        .connect_timeout(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .connect_with_connector(connector)
        .await
        .map_err(connection_error)?;
    let server_certificate_der = peer_certificate
        .lock()
        .map_err(|_| "Hub peer state unavailable")?
        .clone()
        .ok_or("Hub peer certificate was not observed")?;
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|_| "enrollment transport is unavailable")?;
    let greeting = grpc
        .unary(
            Request::new(WireBytes::new(
                wire::GreetingRequest {
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                }
                .encode_to_vec(),
            )),
            http::uri::PathAndQuery::from_static(GREETING_RPC_PATH),
            RawCodec,
        )
        .await
        .map_err(|_| "Hub enrollment greeting failed")?;
    let greeting = decode_greeting(greeting.get_ref().as_slice())
        .map_err(|_| "Hub enrollment greeting is invalid")?;
    enrollment_request::validate_supplied_hub_peer_identity(
        bootstrap,
        &greeting.hub_id,
        ca_certificate.as_ref(),
        &server_certificate_der,
        current_unix_time().map_err(|_| "local clock is invalid")?,
    )?;
    Ok((grpc, ca_certificate))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment_request::{prepare_node_enrollment, NodeEnrollmentInvitation};
    use crate::managed_pki::{self, HubInitOptions, HubInitOutcome};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn strict_scanner_rejects_duplicates_noncanonical_varints_and_truncation() {
        assert!(strict_scan(&[0x08, 0x01], &[(1, 0)], &[]).is_ok());
        assert!(strict_scan(&[0x08, 0x01, 0x08, 0x01], &[(1, 0)], &[]).is_err());
        assert!(strict_scan(&[0x88, 0x00, 0x01], &[(1, 0)], &[]).is_err());
        assert!(strict_scan(&[0x12, 0x05, 0x01], &[(2, 2)], &[]).is_err());
        assert!(strict_scan(&[], &[(1, 0)], &[]).is_err());
        let oversized = vec![0; MAX_TRANSPORT_MESSAGE_BYTES + 1];
        assert_eq!(
            strict_scan(&oversized, &[(1, 0)], &[]).unwrap_err().code,
            tonic::Code::ResourceExhausted
        );
        let incompatible_version = wire::GreetingResponse {
            protocol_version: ENROLLMENT_PROTOCOL_VERSION + 1,
            hub_id: "hub-test".to_owned(),
        }
        .encode_to_vec();
        assert_eq!(
            decode_greeting(&incompatible_version).unwrap_err().code,
            tonic::Code::FailedPrecondition
        );
    }

    #[test]
    fn challenges_are_purpose_bound_single_use_and_non_invalidating() {
        let mut store = EnrollmentChallengeStore::default();
        let first_result = store.issue(ChallengePurpose::Result, "req-one").unwrap();
        let second_result = store.issue(ChallengePurpose::Result, "req-one").unwrap();
        assert_ne!(first_result, second_result);
        assert!(!store.consume(ChallengePurpose::Result, "req-one", &[0u8; 32]));
        assert!(store.consume(ChallengePurpose::Result, "req-one", &first_result));
        assert!(
            !store.consume(ChallengePurpose::Result, "req-one", &first_result),
            "a challenge cannot be replayed"
        );
        assert!(
            store.consume(ChallengePurpose::Result, "req-one", &second_result),
            "a newer challenge must not invalidate an earlier one"
        );

        let result_nonce = store.issue(ChallengePurpose::Result, "req-two").unwrap();
        let acknowledgement_nonce = store
            .issue(ChallengePurpose::Acknowledgement, "req-two")
            .unwrap();
        assert!(!store.consume(ChallengePurpose::Acknowledgement, "req-two", &result_nonce));
        assert!(!store.consume(ChallengePurpose::Result, "req-three", &result_nonce));
        assert!(store.consume(
            ChallengePurpose::Acknowledgement,
            "req-two",
            &acknowledgement_nonce
        ));

        let expired_nonce = store
            .issue(ChallengePurpose::Acknowledgement, "req-expired")
            .unwrap();
        store.0.insert(
            ChallengeKey {
                purpose: ChallengePurpose::Acknowledgement,
                request_id: "req-expired".into(),
                nonce: expired_nonce,
            },
            std::time::Instant::now() - Duration::from_secs(1),
        );
        assert!(store
            .issue(ChallengePurpose::Result, "req-after-expiry")
            .is_ok());
        assert!(!store.consume(
            ChallengePurpose::Acknowledgement,
            "req-expired",
            &expired_nonce
        ));

        store.0.clear();
        for index in 0..MAX_ENROLLMENT_CHALLENGES {
            assert!(store
                .issue(ChallengePurpose::Result, &format!("req-{index}"))
                .is_ok());
        }
        assert!(store
            .issue(ChallengePurpose::Acknowledgement, "req-overflow")
            .is_err());
    }

    #[tokio::test]
    async fn result_handlers_reject_duplicate_and_oversized_frames_before_decode() {
        let state = ServerState {
            config_path: PathBuf::new(),
            hub_id: "hub-test".into(),
            begin_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_BEGIN)),
            challenges: Arc::new(Mutex::new(EnrollmentChallengeStore::default())),
            attempts: Arc::new(Mutex::new(AttemptLimits::default())),
        };
        let malformed = vec![0x08, 0x01, 0x08, 0x01];
        let mut challenge = ResultChallengeHandler {
            state: state.clone(),
        };
        let duplicate = challenge
            .call(Request::new(WireBytes::new(malformed.clone())))
            .await
            .err()
            .unwrap();
        assert_eq!(duplicate.code(), tonic::Code::InvalidArgument);
        let oversized = challenge
            .call(Request::new(WireBytes::new(vec![
                0;
                MAX_TRANSPORT_MESSAGE_BYTES
                    + 1
            ])))
            .await
            .err()
            .unwrap();
        assert_eq!(oversized.code(), tonic::Code::ResourceExhausted);

        let mut fetch = FetchResultHandler {
            state: state.clone(),
        };
        let duplicate = fetch
            .call(Request::new(WireBytes::new(malformed)))
            .await
            .err()
            .unwrap();
        assert_eq!(duplicate.code(), tonic::Code::InvalidArgument);
        let oversized = fetch
            .call(Request::new(WireBytes::new(vec![
                0;
                MAX_TRANSPORT_MESSAGE_BYTES
                    + 1
            ])))
            .await
            .err()
            .unwrap();
        assert_eq!(oversized.code(), tonic::Code::ResourceExhausted);

        let mut acknowledgement_challenge = AcknowledgementChallengeHandler {
            state: state.clone(),
        };
        let duplicate = acknowledgement_challenge
            .call(Request::new(WireBytes::new(vec![0x08, 0x01, 0x08, 0x01])))
            .await
            .err()
            .unwrap();
        assert_eq!(duplicate.code(), tonic::Code::InvalidArgument);
        let oversized = acknowledgement_challenge
            .call(Request::new(WireBytes::new(vec![
                0;
                MAX_TRANSPORT_MESSAGE_BYTES
                    + 1
            ])))
            .await
            .err()
            .unwrap();
        assert_eq!(oversized.code(), tonic::Code::ResourceExhausted);

        let mut acknowledge = AcknowledgeHandler { state };
        let duplicate = acknowledge
            .call(Request::new(WireBytes::new(vec![0x08, 0x01, 0x08, 0x01])))
            .await
            .err()
            .unwrap();
        assert_eq!(duplicate.code(), tonic::Code::InvalidArgument);
        let oversized = acknowledge
            .call(Request::new(WireBytes::new(vec![
                0;
                MAX_TRANSPORT_MESSAGE_BYTES
                    + 1
            ])))
            .await
            .err()
            .unwrap();
        assert_eq!(oversized.code(), tonic::Code::ResourceExhausted);

        let mut no_proof = wire::AcknowledgeEnrollmentRequest {
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            request_id: format!("req-{}", "0".repeat(32)),
            node_id: format!("node-{}", "1".repeat(32)),
            certificate_sha256: "a".repeat(64),
            purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
            nonce_base64url: URL_SAFE_NO_PAD.encode([0u8; 32]),
            proof_signature_der: Vec::new(),
        }
        .encode_to_vec();
        no_proof.extend_from_slice(&[0x3a, 0x00]);
        let denied = acknowledge
            .call(Request::new(WireBytes::new(no_proof)))
            .await
            .err()
            .unwrap();
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn admission_limits_are_bounded_and_fail_closed() {
        let mut limits = AttemptLimits::default();
        let source = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for _ in 0..MAX_SOURCE_ATTEMPTS_PER_MINUTE {
            assert!(limits.admit_source_attempt(source));
        }
        assert!(!limits.admit_source_attempt(source));

        let mut invitation_limits = AttemptLimits::default();
        for _ in 0..MAX_INVALID_INVITATION_ATTEMPTS {
            assert!(invitation_limits.invitation_allowed("inv-test"));
            invitation_limits.record_failed_invitation("inv-test".to_owned());
        }
        assert!(!invitation_limits.invitation_allowed("inv-test"));
        for index in 0..512 {
            invitation_limits.invalid_invitation.insert(
                format!("inv-{index}"),
                VecDeque::from([std::time::Instant::now()]),
            );
        }
        assert!(!invitation_limits.invitation_allowed("inv-new"));
        let expired = std::time::Instant::now() - Duration::from_secs(61);
        for attempts in invitation_limits.invalid_invitation.values_mut() {
            *attempts = VecDeque::from([expired]);
        }
        assert!(invitation_limits.invitation_allowed("inv-new"));
        assert!(invitation_limits.invalid_invitation.is_empty());
    }

    #[tokio::test]
    async fn remote_enrollment_surface_rejects_operator_operations() {
        let mut service = EnrollmentHttpService {
            state: ServerState {
                config_path: PathBuf::new(),
                hub_id: "hub-test".into(),
                begin_permits: Arc::new(Semaphore::new(MAX_INFLIGHT_BEGIN)),
                challenges: Arc::new(Mutex::new(EnrollmentChallengeStore::default())),
                attempts: Arc::new(Mutex::new(AttemptLimits::default())),
            },
        };
        for path in [
            "/traceweaver.enrollment.v1.EnrollmentTransport/CreateInvitation",
            "/traceweaver.enrollment.v1.EnrollmentTransport/IssueCertificate",
            "/traceweaver.enrollment.v1.AnalystQuery/Handshake",
        ] {
            let request = http::Request::builder()
                .method("POST")
                .uri(path)
                .body(tonic::body::empty_body())
                .unwrap();
            let response = service.call(request).await.unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(Status::GRPC_STATUS)
                    .and_then(|value| value.to_str().ok()),
                Some("12")
            );
        }
    }

    #[tokio::test]
    async fn plaintext_server_receives_tls_hello_and_no_http_fallback() {
        use tokio::io::AsyncReadExt;

        ensure_rustls_provider().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let observed_prefix = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 3];
            stream.read_exact(&mut prefix).await.unwrap();
            prefix
        });

        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let mut connector = PinnedTlsConnector {
            config: Arc::new(tls_config),
            expected_server_name: "localhost".to_owned(),
            expected_spki_sha256: "00".repeat(32),
            peer_certificate: Arc::new(Mutex::new(None)),
        };
        let uri = format!("http://{address}").parse::<http::Uri>().unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), connector.call(uri))
            .await
            .expect("TLS-only connector timed out");
        assert!(result.is_err(), "plaintext listener must not be accepted");
        let prefix = observed_prefix.await.unwrap();
        assert_eq!(prefix[0], 0x16, "client must start a TLS handshake");
        assert_eq!(prefix[1], 0x03, "client must not send an HTTP request");
    }
    #[tokio::test]
    async fn stalled_connection_deadline_releases_connection_permit() {
        use tokio::io::AsyncRead;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().try_acquire_owned().unwrap();
        let mut limited = LimitedTcpStream {
            stream,
            _permit: permit,
            deadline: Box::pin(tokio::time::sleep(Duration::from_millis(10))),
        };
        assert_eq!(permits.available_permits(), 0);
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut storage = [0u8; 1];
        let mut buffer = tokio::io::ReadBuf::new(&mut storage);
        std::future::poll_fn(|cx| Pin::new(&mut limited).poll_read(cx, &mut buffer))
            .await
            .unwrap();
        assert!(buffer.filled().is_empty(), "expired stream reads as EOF");
        drop(limited);
        assert_eq!(permits.available_permits(), 1);
        drop(client);
    }

    fn test_root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "tw-enrollment-transport-{}-{nonce}",
            std::process::id()
        ))
    }

    async fn start_test_owner(
        config_path: &Path,
    ) -> (
        Arc<crate::enrollment_invitation::HubProvisioningOwner>,
        tokio::task::JoinHandle<Result<(), String>>,
    ) {
        use tokio::net::UnixStream;

        let owner = Arc::new(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(
                config_path,
                current_unix_time().unwrap(),
            )
            .unwrap(),
        );
        let task = tokio::spawn(crate::enrollment_control::serve_owner(owner.clone()));
        let socket = managed_pki::enrollment_bootstrap_info(config_path)
            .unwrap()
            .paths
            .operator_socket;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(stream) = UnixStream::connect(&socket).await {
                    drop(stream);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Hub owner socket did not become ready");
        (owner, task)
    }

    fn test_connector(bootstrap: &HubBootstrapView, ca_pem: Option<&[u8]>) -> PinnedTlsConnector {
        ensure_rustls_provider().unwrap();
        let mut roots = RootCertStore::empty();
        if let Some(ca_pem) = ca_pem {
            roots
                .add(parse_ca_certificate(ca_pem, bootstrap).unwrap())
                .unwrap();
        }
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        PinnedTlsConnector {
            config: Arc::new(config),
            expected_server_name: bootstrap.expected_tls_server_name.clone(),
            expected_spki_sha256: bootstrap.server_spki_sha256.clone(),
            peer_certificate: Arc::new(Mutex::new(None)),
        }
    }

    async fn test_greeting(
        grpc: &mut tonic::client::Grpc<tonic::transport::Channel>,
    ) -> wire::GreetingResponse {
        grpc.ready().await.unwrap();
        let response = grpc
            .unary(
                Request::new(WireBytes::new(
                    wire::GreetingRequest {
                        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    }
                    .encode_to_vec(),
                )),
                http::uri::PathAndQuery::from_static(GREETING_RPC_PATH),
                RawCodec,
            )
            .await
            .unwrap();
        decode_greeting(response.get_ref().as_slice()).unwrap()
    }

    async fn assert_connector_rejects(connector: &mut PinnedTlsConnector, uri: http::Uri) {
        let result = tokio::time::timeout(Duration::from_secs(5), connector.call(uri))
            .await
            .expect("pinned TLS rejection timed out");
        assert!(result.is_err());
    }

    async fn test_result_challenge(
        grpc: &mut tonic::client::Grpc<tonic::transport::Channel>,
        request_id: &str,
    ) -> wire::EnrollmentResultChallengeResponse {
        grpc.ready().await.unwrap();
        let response = grpc
            .unary(
                Request::new(WireBytes::new(
                    wire::IssueEnrollmentResultChallengeRequest {
                        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                        request_id: request_id.to_owned(),
                        purpose: wire::EnrollmentChallengePurpose::Result as i32,
                    }
                    .encode_to_vec(),
                )),
                http::uri::PathAndQuery::from_static(RESULT_CHALLENGE_RPC_PATH),
                RawCodec,
            )
            .await
            .unwrap();
        strict_scan(
            response.get_ref().as_slice(),
            &[(1, 0), (2, 2), (3, 0), (4, 2), (5, 0)],
            &[],
        )
        .unwrap();
        wire::EnrollmentResultChallengeResponse::decode(response.get_ref().as_slice()).unwrap()
    }

    async fn test_fetch_result(
        grpc: &mut tonic::client::Grpc<tonic::transport::Channel>,
        request_id: &str,
        nonce_base64url: &str,
        proof_signature_der: Vec<u8>,
    ) -> Result<wire::EnrollmentResultResponse, tonic::Code> {
        grpc.ready().await.map_err(|_| tonic::Code::Unavailable)?;
        let response = grpc
            .unary(
                Request::new(WireBytes::new(
                    wire::FetchEnrollmentResultRequest {
                        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                        request_id: request_id.to_owned(),
                        purpose: wire::EnrollmentChallengePurpose::Result as i32,
                        nonce_base64url: nonce_base64url.to_owned(),
                        proof_signature_der,
                    }
                    .encode_to_vec(),
                )),
                http::uri::PathAndQuery::from_static(FETCH_RESULT_RPC_PATH),
                RawCodec,
            )
            .await
            .map_err(|status| status.code())?;
        wire::EnrollmentResultResponse::decode(response.get_ref().as_slice())
            .map_err(|_| tonic::Code::DataLoss)
    }

    async fn test_acknowledgement_challenge(
        grpc: &mut tonic::client::Grpc<tonic::transport::Channel>,
        request_id: &str,
    ) -> wire::EnrollmentAcknowledgementChallengeResponse {
        grpc.ready().await.unwrap();
        let response = grpc
            .unary(
                Request::new(WireBytes::new(
                    wire::IssueEnrollmentAcknowledgementChallengeRequest {
                        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                        request_id: request_id.to_owned(),
                        purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
                    }
                    .encode_to_vec(),
                )),
                http::uri::PathAndQuery::from_static(ACK_CHALLENGE_RPC_PATH),
                RawCodec,
            )
            .await
            .unwrap();
        strict_scan(
            response.get_ref().as_slice(),
            &[(1, 0), (2, 2), (3, 0), (4, 2), (5, 0)],
            &[],
        )
        .unwrap();
        wire::EnrollmentAcknowledgementChallengeResponse::decode(response.get_ref().as_slice())
            .unwrap()
    }

    async fn test_acknowledge(
        grpc: &mut tonic::client::Grpc<tonic::transport::Channel>,
        request_id: &str,
        node_id: &str,
        certificate_sha256: &str,
        nonce_base64url: &str,
        proof_signature_der: Vec<u8>,
    ) -> Result<wire::EnrollmentAcknowledgementResponse, tonic::Code> {
        grpc.ready().await.map_err(|_| tonic::Code::Unavailable)?;
        let empty_proof = proof_signature_der.is_empty();
        let mut encoded_request = wire::AcknowledgeEnrollmentRequest {
            protocol_version: ENROLLMENT_PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            node_id: node_id.to_owned(),
            certificate_sha256: certificate_sha256.to_owned(),
            purpose: wire::EnrollmentChallengePurpose::Acknowledgement as i32,
            nonce_base64url: nonce_base64url.to_owned(),
            proof_signature_der,
        }
        .encode_to_vec();
        // Prost omits an empty bytes value. Include the explicit empty field
        // so this exercises a well-formed request with no proof, not a
        // structurally missing required wire field.
        if empty_proof {
            encoded_request.extend_from_slice(&[0x3a, 0x00]);
        }
        let response = grpc
            .unary(
                Request::new(WireBytes::new(encoded_request)),
                http::uri::PathAndQuery::from_static(ACKNOWLEDGE_RPC_PATH),
                RawCodec,
            )
            .await
            .map_err(|status| status.code())?;
        strict_scan(
            response.get_ref().as_slice(),
            &[(1, 0), (2, 2), (3, 2), (4, 2), (5, 2)],
            &[],
        )
        .map_err(|_| tonic::Code::DataLoss)?;
        wire::EnrollmentAcknowledgementResponse::decode(response.get_ref().as_slice())
            .map_err(|_| tonic::Code::DataLoss)
    }

    #[tokio::test]
    async fn loopback_pinned_tls_greeting_begin_and_exact_retry_do_not_mutate_trust() {
        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config_path = root.join("hub.json");
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let enrollment_address = probe.local_addr().unwrap();
        drop(probe);

        let mut options = HubInitOptions::loopback(config_path.clone());
        options.enrollment_listen_address = Some(enrollment_address);
        let HubInitOutcome::Created { .. } =
            managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap()
        else {
            panic!("expected a newly initialized Hub");
        };
        let listener = TcpListener::bind(enrollment_address).await.unwrap();
        let bootstrap = managed_pki::enrollment_bootstrap_info(&config_path).unwrap();
        let hub_config = managed_pki::inspect_hub_init(&config_path)
            .unwrap()
            .unwrap();
        let ca_pem = fs::read(hub_config.trusted_node_ca.as_ref().unwrap().as_path()).unwrap();
        let trust_before =
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap();

        let (_owner, owner_server) = start_test_owner(&config_path).await;
        let invitation = match crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Create {
                display_name: Some("loopback".to_owned()),
            },
        )
        .await
        .unwrap()
        {
            crate::enrollment_control::OperatorResponse::Created(created) => created,
            _ => panic!("owner returned the wrong response for Create"),
        };
        let node_invitation = NodeEnrollmentInvitation::new(
            invitation.bootstrap.clone(),
            invitation.invitation_id.clone(),
            invitation.code.to_string(),
        )
        .unwrap();
        let node_state = root.join("node-state.json");
        let request = prepare_node_enrollment(&node_state, &node_invitation, "node-a").unwrap();

        let mut mismatched_bootstrap = bootstrap.view.clone();
        mismatched_bootstrap.server_spki_sha256 = "z".repeat(64);
        assert_eq!(
            submit_begin_enrollment(
                "https://mismatch.invalid",
                &mismatched_bootstrap,
                &[],
                &request,
            )
            .await
            .unwrap_err(),
            "enrollment endpoint does not match the invitation"
        );

        let mut non_https_bootstrap = bootstrap.view.clone();
        non_https_bootstrap.endpoint = bootstrap.view.endpoint.replacen("https://", "http://", 1);
        non_https_bootstrap.server_spki_sha256 = "z".repeat(64);
        assert_eq!(
            submit_begin_enrollment(
                &non_https_bootstrap.endpoint,
                &non_https_bootstrap,
                &[],
                &request,
            )
            .await
            .unwrap_err(),
            "enrollment endpoint must be a bounded HTTPS URL"
        );

        let mut invalid_pin_bootstrap = bootstrap.view.clone();
        invalid_pin_bootstrap.server_spki_sha256 = "z".repeat(64);
        assert_eq!(
            submit_begin_enrollment(
                &invalid_pin_bootstrap.endpoint,
                &invalid_pin_bootstrap,
                &[],
                &request,
            )
            .await
            .unwrap_err(),
            "invalid Hub server-key pin"
        );

        let server = tokio::spawn(serve_enrollment_transport(listener, config_path.clone()));
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !server.is_finished(),
            "enrollment server stopped before accepting loopback TLS"
        );
        let direct_uri = bootstrap.view.endpoint.parse::<http::Uri>().unwrap();
        let mut direct_connector = test_connector(&bootstrap.view, Some(&ca_pem));
        let direct_stream = tokio::time::timeout(
            Duration::from_secs(5),
            direct_connector.call(direct_uri.clone()),
        )
        .await
        .unwrap()
        .unwrap();
        drop(direct_stream);

        let mut wrong_pin = test_connector(&bootstrap.view, Some(&ca_pem));
        wrong_pin.expected_spki_sha256 = "00".repeat(32);
        assert_connector_rejects(&mut wrong_pin, direct_uri.clone()).await;

        let mut wrong_name = test_connector(&bootstrap.view, Some(&ca_pem));
        wrong_name.expected_server_name = "wrong.invalid".to_owned();
        assert_connector_rejects(&mut wrong_name, direct_uri.clone()).await;
        let mut wrong_secret = request.invitation_secret().to_owned();
        let replacement = if wrong_secret.as_bytes()[0] == b'A' {
            "B"
        } else {
            "A"
        };
        wrong_secret.replace_range(0..1, replacement);
        let wrong_secret_request =
            BeginEnrollmentRequest::from_transport_fields(BeginEnrollmentTransportFields {
                protocol_version: request.protocol_version,
                hub_id: request.hub_id.clone(),
                invitation_id: request.invitation_id.clone(),
                request_id: request.request_id.clone(),
                secret: Zeroizing::new(wrong_secret),
                csr_der: request.csr_der.clone(),
                requested_alias: request.requested_alias.clone(),
                proof_signature_der: request.proof_signature_der.clone(),
            })
            .unwrap();
        let secret_denial = submit_begin_enrollment(
            &bootstrap.view.endpoint,
            &bootstrap.view,
            &ca_pem,
            &wrong_secret_request,
        )
        .await
        .unwrap_err();

        let wrong_proof_request =
            BeginEnrollmentRequest::from_transport_fields(BeginEnrollmentTransportFields {
                protocol_version: request.protocol_version,
                hub_id: request.hub_id.clone(),
                invitation_id: request.invitation_id.clone(),
                request_id: request.request_id.clone(),
                secret: Zeroizing::new(request.invitation_secret().to_owned()),
                csr_der: request.csr_der.clone(),
                requested_alias: "node-b".to_owned(),
                proof_signature_der: request.proof_signature_der.clone(),
            })
            .unwrap();
        let proof_denial = submit_begin_enrollment(
            &bootstrap.view.endpoint,
            &bootstrap.view,
            &ca_pem,
            &wrong_proof_request,
        )
        .await
        .unwrap_err();
        assert_eq!(secret_denial, "Hub denied the enrollment request");
        assert_eq!(proof_denial, secret_denial);
        assert_eq!(
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap(),
            trust_before
        );

        let mut wrong_ca = test_connector(&bootstrap.view, None);
        assert_connector_rejects(&mut wrong_ca, direct_uri).await;
        let first =
            submit_begin_enrollment(&bootstrap.view.endpoint, &bootstrap.view, &ca_pem, &request)
                .await
                .unwrap();
        let retry =
            submit_begin_enrollment(&bootstrap.view.endpoint, &bootstrap.view, &ca_pem, &request)
                .await
                .unwrap();
        assert_eq!(first, retry);
        crate::enrollment_request::confirm_pending_enrollment(&node_state, &first).unwrap();
        let approved = crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Approve {
                invitation_id: invitation.invitation_id.clone(),
                request_id: first.request_id.clone(),
                public_key_sha256: first.public_key_sha256.clone(),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(approved, crate::enrollment_control::OperatorResponse::Invitation(view) if view.state == crate::enrollment_invitation::InvitationState::Approved)
        );
        let passphrase_file = root.join("ca-passphrase");
        fs::write(&passphrase_file, b"test-secret-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&passphrase_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let issued = crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Issue {
                invitation_id: invitation.invitation_id.clone(),
                request_id: first.request_id.clone(),
                public_key_sha256: first.public_key_sha256.clone(),
                ca_passphrase_file: passphrase_file,
            },
        )
        .await
        .unwrap();
        let crate::enrollment_control::OperatorResponse::Issued(issued) = issued else {
            panic!("owner did not issue the approved Node result");
        };
        let trust_after_issue =
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap();
        assert_eq!(trust_after_issue.nodes.len(), trust_before.nodes.len() + 1);

        let channel = Endpoint::from_shared(format!("http://{enrollment_address}"))
            .unwrap()
            .connect_timeout(REQUEST_TIMEOUT)
            .connect_with_connector(test_connector(&bootstrap.view, Some(&ca_pem)))
            .await
            .unwrap();
        let mut grpc = tonic::client::Grpc::new(channel);
        let unknown_request_id = format!("req-{}", "a".repeat(32));
        let unknown_challenge = test_result_challenge(&mut grpc, &unknown_request_id).await;
        let known_challenge = test_result_challenge(&mut grpc, &first.request_id).await;
        assert_eq!(
            unknown_challenge.protocol_version,
            known_challenge.protocol_version
        );
        assert_eq!(unknown_challenge.purpose, known_challenge.purpose);
        assert_eq!(
            unknown_challenge.expires_in_seconds,
            known_challenge.expires_in_seconds
        );
        assert_eq!(
            unknown_challenge.nonce_base64url.len(),
            known_challenge.nonce_base64url.len()
        );

        let unknown_nonce = URL_SAFE_NO_PAD
            .decode(&unknown_challenge.nonce_base64url)
            .unwrap();
        let proof_for_known_request =
            enrollment_request::sign_result_challenge_proof(&node_state, &unknown_nonce).unwrap();
        assert_eq!(
            test_fetch_result(
                &mut grpc,
                &unknown_request_id,
                &unknown_challenge.nonce_base64url,
                proof_for_known_request,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "public request identifiers alone do not reveal an issued result"
        );

        let wrong_key_challenge = test_result_challenge(&mut grpc, &first.request_id).await;
        let wrong_key_nonce = URL_SAFE_NO_PAD
            .decode(&wrong_key_challenge.nonce_base64url)
            .unwrap();
        let context = enrollment_request::canonical_result_challenge_context(
            &bootstrap.view.hub_id,
            &invitation.invitation_id,
            &first.request_id,
            &first.csr_sha256,
            request.protocol_version,
            &wrong_key_nonce,
        )
        .unwrap();
        let wrong_key = rcgen::KeyPair::generate().unwrap();
        let rng = ring::rand::SystemRandom::new();
        let wrong_signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &wrong_key.serialize_der(),
            &rng,
        )
        .unwrap();
        let wrong_signature = wrong_signer.sign(&rng, &context).unwrap().as_ref().to_vec();
        let wrong_key_response = test_fetch_result(
            &mut grpc,
            &first.request_id,
            &wrong_key_challenge.nonce_base64url,
            wrong_signature.clone(),
        )
        .await;
        assert_eq!(wrong_key_response, Err(tonic::Code::PermissionDenied));
        assert_eq!(
            test_fetch_result(
                &mut grpc,
                &first.request_id,
                &wrong_key_challenge.nonce_base64url,
                wrong_signature,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "result challenges cannot be replayed"
        );

        let valid_challenge = test_result_challenge(&mut grpc, &first.request_id).await;
        let valid_nonce = URL_SAFE_NO_PAD
            .decode(&valid_challenge.nonce_base64url)
            .unwrap();
        let valid_signature =
            enrollment_request::sign_result_challenge_proof(&node_state, &valid_nonce).unwrap();
        let result = test_fetch_result(
            &mut grpc,
            &first.request_id,
            &valid_challenge.nonce_base64url,
            valid_signature,
        )
        .await
        .unwrap();
        assert_eq!(result.state, "issued");
        assert_eq!(result.request_id, first.request_id);
        assert_eq!(result.node_id, issued.node_id);
        assert_eq!(result.certificate_sha256, issued.certificate_sha256);
        assert!(!result.certificate_der.is_empty());

        assert_eq!(
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap(),
            trust_after_issue
        );
        server.abort();
        let _ = server.await;
        owner_server.abort();
        let _ = owner_server.await;
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn loopback_acknowledgement_commit_retry_and_node_completion_survive_owner_restart() {
        use tokio::io::AsyncReadExt;

        let root = test_root();
        fs::create_dir_all(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let config_path = root.join("hub.json");
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let enrollment_address = probe.local_addr().unwrap();
        drop(probe);

        let mut options = HubInitOptions::loopback(config_path.clone());
        options.enrollment_listen_address = Some(enrollment_address);
        let HubInitOutcome::Created { .. } =
            managed_pki::initialize_hub(&options, "test-secret-passphrase").unwrap()
        else {
            panic!("expected a newly initialized Hub");
        };
        let listener = TcpListener::bind(enrollment_address).await.unwrap();
        let bootstrap = managed_pki::enrollment_bootstrap_info(&config_path).unwrap();
        let hub_config = managed_pki::inspect_hub_init(&config_path)
            .unwrap()
            .unwrap();
        let ca_pem = fs::read(hub_config.trusted_node_ca.as_ref().unwrap().as_path()).unwrap();
        let (owner, owner_server) = start_test_owner(&config_path).await;
        let invitation = match crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Create {
                display_name: Some("ack-loopback".to_owned()),
            },
        )
        .await
        .unwrap()
        {
            crate::enrollment_control::OperatorResponse::Created(created) => created,
            _ => panic!("owner returned the wrong response for Create"),
        };
        let node_invitation = NodeEnrollmentInvitation::new(
            invitation.bootstrap.clone(),
            invitation.invitation_id.clone(),
            invitation.code.to_string(),
        )
        .unwrap();
        let node_state_path = root.join("node-state.json");
        let begin =
            prepare_node_enrollment(&node_state_path, &node_invitation, "ack-node").unwrap();

        let server = tokio::spawn(serve_enrollment_transport(listener, config_path.clone()));
        tokio::time::sleep(Duration::from_millis(25)).await;
        let pending =
            submit_begin_enrollment(&bootstrap.view.endpoint, &bootstrap.view, &ca_pem, &begin)
                .await
                .unwrap();
        crate::enrollment_request::confirm_pending_enrollment(&node_state_path, &pending).unwrap();
        crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Approve {
                invitation_id: invitation.invitation_id.clone(),
                request_id: pending.request_id.clone(),
                public_key_sha256: pending.public_key_sha256.clone(),
            },
        )
        .await
        .unwrap();
        let passphrase_file = root.join("ca-passphrase");
        fs::write(&passphrase_file, b"test-secret-passphrase\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&passphrase_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let issued = crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Issue {
                invitation_id: invitation.invitation_id.clone(),
                request_id: pending.request_id.clone(),
                public_key_sha256: pending.public_key_sha256.clone(),
                ca_passphrase_file: passphrase_file,
            },
        )
        .await
        .unwrap();
        let crate::enrollment_control::OperatorResponse::Issued(issued) = issued else {
            panic!("owner did not issue the approved Node result");
        };
        let trust_after_issue =
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap();
        let installed = fetch_enrollment_result(
            &bootstrap.view.endpoint,
            &bootstrap.view,
            &ca_pem,
            &node_state_path,
        )
        .await
        .unwrap();
        assert_eq!(installed.node_id, issued.node_id);
        assert_eq!(installed.certificate_sha256, issued.certificate_sha256);

        assert_eq!(
            fetch_enrollment_result("not-an-endpoint", &bootstrap.view, &[], &node_state_path)
                .await
                .unwrap(),
            installed,
            "an installed result is returned offline before endpoint or CA validation"
        );

        assert!(enrollment_request::mark_enrollment_acknowledged(
            &node_state_path,
            &installed.request_id,
            &installed.node_id,
            &"0".repeat(64),
        )
        .is_err());
        assert!(
            !enrollment_request::enrollment_acknowledgement_context(
                &node_state_path,
                &bootstrap.view
            )
            .unwrap()
            .completed
        );
        let original_local: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        let original_private_key = original_local["private_key_pkcs8_base64url"].clone();
        let original_result = original_local["result"].clone();

        // A pre-ack v2 sidecar without the new marker migrates only after its
        // installed result and key have already passed full validation.
        let mut v2_local: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        v2_local["schema_version"] = serde_json::json!(2);
        v2_local
            .as_object_mut()
            .unwrap()
            .remove("enrollment_complete");
        crate::identity_config::write_replace_atomic(&node_state_path, &v2_local).unwrap();
        let migrated = enrollment_request::enrollment_acknowledgement_context(
            &node_state_path,
            &bootstrap.view,
        )
        .unwrap();
        assert!(!migrated.completed);
        let migrated_local: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        assert_eq!(migrated_local["schema_version"], serde_json::json!(3));
        assert_eq!(
            migrated_local["enrollment_complete"],
            serde_json::json!(false)
        );
        assert_eq!(
            migrated_local["private_key_pkcs8_base64url"],
            original_private_key
        );
        assert_eq!(migrated_local["result"], original_result);

        // A legacy schema cannot claim a transaction-completion fact that it
        // had no field to persist, even if an installed result is present.
        let mut forged_v2 = migrated_local.clone();
        forged_v2["schema_version"] = serde_json::json!(2);
        forged_v2["enrollment_complete"] = serde_json::json!(true);
        crate::identity_config::write_replace_atomic(&node_state_path, &forged_v2).unwrap();
        assert!(enrollment_request::enrollment_acknowledgement_context(
            &node_state_path,
            &bootstrap.view
        )
        .is_err());
        let unchanged_forgery: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        assert_eq!(unchanged_forgery["schema_version"], serde_json::json!(2));
        assert_eq!(
            unchanged_forgery["enrollment_complete"],
            serde_json::json!(true)
        );

        // Explicit false v2 markers are also valid migration input and retain
        // the exact installed result and key.
        let mut false_v2 = migrated_local.clone();
        false_v2["schema_version"] = serde_json::json!(2);
        false_v2["enrollment_complete"] = serde_json::json!(false);
        crate::identity_config::write_replace_atomic(&node_state_path, &false_v2).unwrap();
        let _ = enrollment_request::enrollment_acknowledgement_context(
            &node_state_path,
            &bootstrap.view,
        )
        .unwrap();

        let local_before: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        let private_key_before = local_before["private_key_pkcs8_base64url"]
            .as_str()
            .unwrap()
            .to_owned();
        let private_key_der_before = URL_SAFE_NO_PAD.decode(&private_key_before).unwrap();
        let certificate_before = local_before["result"]["certificate_der_base64url"]
            .as_str()
            .unwrap()
            .to_owned();
        let certificate_der_before = URL_SAFE_NO_PAD.decode(&certificate_before).unwrap();
        let ack_context = enrollment_request::enrollment_acknowledgement_context(
            &node_state_path,
            &bootstrap.view,
        )
        .unwrap();
        let ack_channel = Endpoint::from_shared(format!("http://{enrollment_address}"))
            .unwrap()
            .connect_timeout(REQUEST_TIMEOUT)
            .connect_with_connector(test_connector(&bootstrap.view, Some(&ca_pem)))
            .await
            .unwrap();
        let mut ack_grpc = tonic::client::Grpc::new(ack_channel);

        let operation_challenge =
            test_acknowledgement_challenge(&mut ack_grpc, &ack_context.request_id).await;
        let operation_nonce = URL_SAFE_NO_PAD
            .decode(&operation_challenge.nonce_base64url)
            .unwrap();
        let operation_proof = enrollment_request::sign_acknowledgement_challenge_proof(
            &node_state_path,
            &operation_nonce,
        )
        .unwrap();
        assert_eq!(
            test_fetch_result(
                &mut ack_grpc,
                &ack_context.request_id,
                &operation_challenge.nonce_base64url,
                operation_proof,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "an acknowledgement challenge cannot authorize result retrieval"
        );

        let wrong_key_challenge =
            test_acknowledgement_challenge(&mut ack_grpc, &ack_context.request_id).await;
        let wrong_key_nonce = URL_SAFE_NO_PAD
            .decode(&wrong_key_challenge.nonce_base64url)
            .unwrap();
        let local_state: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        let csr_sha256 = local_state["result"]["csr_sha256"].as_str().unwrap();
        let wrong_key_context = enrollment_request::canonical_acknowledgement_challenge_context(
            enrollment_request::AcknowledgementChallengeFields {
                hub_id: &ack_context.hub_id,
                invitation_id: &ack_context.invitation_id,
                request_id: &ack_context.request_id,
                csr_sha256,
                node_id: &ack_context.node_id,
                certificate_sha256: &ack_context.certificate_sha256,
                protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                nonce: &wrong_key_nonce,
            },
        )
        .unwrap();
        let wrong_key = rcgen::KeyPair::generate().unwrap();
        let rng = ring::rand::SystemRandom::new();
        let wrong_signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &wrong_key.serialize_der(),
            &rng,
        )
        .unwrap();
        let wrong_key_signature = wrong_signer
            .sign(&rng, &wrong_key_context)
            .unwrap()
            .as_ref()
            .to_vec();
        assert_eq!(
            test_acknowledge(
                &mut ack_grpc,
                &ack_context.request_id,
                &ack_context.node_id,
                &ack_context.certificate_sha256,
                &wrong_key_challenge.nonce_base64url,
                wrong_key_signature,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "a different private key cannot acknowledge"
        );

        let wrong_id_challenge =
            test_acknowledgement_challenge(&mut ack_grpc, &ack_context.request_id).await;
        let wrong_id_nonce = URL_SAFE_NO_PAD
            .decode(&wrong_id_challenge.nonce_base64url)
            .unwrap();
        let wrong_id_proof = enrollment_request::sign_acknowledgement_challenge_proof(
            &node_state_path,
            &wrong_id_nonce,
        )
        .unwrap();
        let wrong_node_id = format!("node-{}", "d".repeat(32));
        assert_eq!(
            test_acknowledge(
                &mut ack_grpc,
                &ack_context.request_id,
                &wrong_node_id,
                &ack_context.certificate_sha256,
                &wrong_id_challenge.nonce_base64url,
                wrong_id_proof,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "the stable Node ID is bound into acknowledgement proof"
        );

        // The Hub commits Acknowledged and sends success, but the Node does
        // not persist the response. Its restart retry uses a fresh challenge.
        let fingerprint_challenge =
            test_acknowledgement_challenge(&mut ack_grpc, &ack_context.request_id).await;
        let fingerprint_nonce = URL_SAFE_NO_PAD
            .decode(&fingerprint_challenge.nonce_base64url)
            .unwrap();
        let wrong_fingerprint = "0".repeat(64);
        let wrong_fingerprint_context =
            enrollment_request::canonical_acknowledgement_challenge_context(
                enrollment_request::AcknowledgementChallengeFields {
                    hub_id: &ack_context.hub_id,
                    invitation_id: &ack_context.invitation_id,
                    request_id: &ack_context.request_id,
                    csr_sha256,
                    node_id: &ack_context.node_id,
                    certificate_sha256: &wrong_fingerprint,
                    protocol_version: ENROLLMENT_PROTOCOL_VERSION,
                    nonce: &fingerprint_nonce,
                },
            )
            .unwrap();
        let node_private_key = URL_SAFE_NO_PAD
            .decode(local_state["private_key_pkcs8_base64url"].as_str().unwrap())
            .unwrap();
        let fingerprint_signer = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &node_private_key,
            &rng,
        )
        .unwrap();
        let wrong_fingerprint_proof = fingerprint_signer
            .sign(&rng, &wrong_fingerprint_context)
            .unwrap()
            .as_ref()
            .to_vec();
        assert_eq!(
            test_acknowledge(
                &mut ack_grpc,
                &ack_context.request_id,
                &ack_context.node_id,
                &wrong_fingerprint,
                &fingerprint_challenge.nonce_base64url,
                wrong_fingerprint_proof,
            )
            .await,
            Err(tonic::Code::PermissionDenied),
            "a valid key proof over the wrong certificate fingerprint cannot acknowledge"
        );

        let valid_ack_challenge =
            test_acknowledgement_challenge(&mut ack_grpc, &ack_context.request_id).await;
        let valid_ack_nonce = URL_SAFE_NO_PAD
            .decode(&valid_ack_challenge.nonce_base64url)
            .unwrap();
        let valid_ack_proof = enrollment_request::sign_acknowledgement_challenge_proof(
            &node_state_path,
            &valid_ack_nonce,
        )
        .unwrap();
        let first_ack = test_acknowledge(
            &mut ack_grpc,
            &ack_context.request_id,
            &ack_context.node_id,
            &ack_context.certificate_sha256,
            &valid_ack_challenge.nonce_base64url,
            valid_ack_proof,
        )
        .await
        .unwrap();
        assert_eq!(first_ack.state, "acknowledged");
        drop(ack_grpc);
        assert!(
            !enrollment_request::enrollment_acknowledgement_context(
                &node_state_path,
                &bootstrap.view
            )
            .unwrap()
            .completed
        );

        let committed_before_restart: crate::enrollment_invitation::InvitationStore =
            crate::identity_config::read_bounded_json(
                &bootstrap.paths.provisioning_state,
                "test provisioning state",
            )
            .unwrap();
        let record_before_restart = committed_before_restart.invitations[0].clone();
        assert_eq!(
            record_before_restart.state,
            crate::enrollment_invitation::InvitationState::Acknowledged
        );
        assert_eq!(
            record_before_restart.issued.as_ref().unwrap().node_id,
            installed.node_id
        );
        assert_eq!(
            record_before_restart
                .issued
                .as_ref()
                .unwrap()
                .certificate_sha256,
            installed.certificate_sha256
        );
        assert_eq!(
            record_before_restart.issued.as_ref().unwrap().serial_hex,
            installed.serial_hex
        );

        owner_server.abort();
        let _ = owner_server.await;
        drop(owner);
        let (owner, owner_server) = start_test_owner(&config_path).await;
        let retried = acknowledge_enrollment(
            &bootstrap.view.endpoint,
            &bootstrap.view,
            &ca_pem,
            &node_state_path,
        )
        .await
        .unwrap();
        assert_eq!(retried, installed);
        assert_eq!(
            acknowledge_enrollment("not-an-endpoint", &bootstrap.view, &[], &node_state_path)
                .await
                .unwrap(),
            installed,
            "a completed acknowledgement is returned offline before endpoint or CA validation"
        );
        assert!(
            enrollment_request::enrollment_acknowledgement_context(
                &node_state_path,
                &bootstrap.view
            )
            .unwrap()
            .completed
        );
        let local_after: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        assert_eq!(
            local_after["private_key_pkcs8_base64url"].as_str(),
            Some(private_key_before.as_str())
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(local_after["private_key_pkcs8_base64url"].as_str().unwrap())
                .unwrap(),
            private_key_der_before
        );
        assert_eq!(
            local_after["result"]["certificate_der_base64url"].as_str(),
            Some(certificate_before.as_str())
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(
                    local_after["result"]["certificate_der_base64url"]
                        .as_str()
                        .unwrap()
                )
                .unwrap(),
            certificate_der_before
        );
        assert_eq!(local_after["result"]["node_id"], installed.node_id);
        assert_eq!(
            local_after["result"]["certificate_sha256"],
            installed.certificate_sha256
        );
        assert_eq!(local_after["result"]["serial_hex"], installed.serial_hex);
        assert_eq!(local_after["enrollment_complete"], true);

        let committed_after_restart: crate::enrollment_invitation::InvitationStore =
            crate::identity_config::read_bounded_json(
                &bootstrap.paths.provisioning_state,
                "test provisioning state",
            )
            .unwrap();
        let record_after_restart = &committed_after_restart.invitations[0];
        assert_eq!(
            record_after_restart.state,
            crate::enrollment_invitation::InvitationState::Acknowledged
        );
        assert_eq!(
            serde_json::to_value(&record_after_restart.issued).unwrap(),
            serde_json::to_value(&record_before_restart.issued).unwrap()
        );
        assert_eq!(
            committed_after_restart.trust_registry,
            committed_before_restart.trust_registry
        );
        assert_eq!(
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap(),
            trust_after_issue
        );
        let invitation_view = crate::enrollment_control::call_operator(
            &config_path,
            crate::enrollment_control::OperatorRequest::Show {
                invitation_id: invitation.invitation_id.clone(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            invitation_view,
            crate::enrollment_control::OperatorResponse::Invitation(view)
                if view.state == crate::enrollment_invitation::InvitationState::Acknowledged
        ));

        // Saturate the production bounded incoming layer with stalled TLS
        // handshakes. The next connection must be rejected, and freeing the
        // admitted slots must restore a real pinned-TLS Greeting RPC.
        let mut stalled_clients = Vec::with_capacity(MAX_ENROLLMENT_CONNECTIONS);
        for _ in 0..MAX_ENROLLMENT_CONNECTIONS {
            stalled_clients.push(TcpStream::connect(enrollment_address).await.unwrap());
        }
        let mut excess_client = TcpStream::connect(enrollment_address).await.unwrap();
        let mut byte = [0u8; 1];
        let excess_read =
            tokio::time::timeout(Duration::from_secs(5), excess_client.read(&mut byte))
                .await
                .expect("the saturated listener did not reject its excess connection")
                .unwrap();
        assert_eq!(excess_read, 0, "excess connection is closed promptly");
        drop(excess_client);
        drop(stalled_clients);

        let greeting_channel = Endpoint::from_shared(format!("http://{enrollment_address}"))
            .unwrap()
            .connect_timeout(REQUEST_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .connect_with_connector(test_connector(&bootstrap.view, Some(&ca_pem)))
            .await
            .expect("listener recovers after admitted connections close");
        let mut greeting_grpc = tonic::client::Grpc::new(greeting_channel);
        let greeting =
            tokio::time::timeout(Duration::from_secs(5), test_greeting(&mut greeting_grpc))
                .await
                .expect("pinned TLS Greeting timed out after admission recovery");
        assert_eq!(greeting.hub_id, bootstrap.view.hub_id);
        drop(greeting_grpc);

        let mut complete_without_result: serde_json::Value =
            serde_json::from_slice(&fs::read(&node_state_path).unwrap()).unwrap();
        complete_without_result["enrollment_complete"] = serde_json::json!(true);
        complete_without_result["result"] = serde_json::Value::Null;
        crate::identity_config::write_replace_atomic(&node_state_path, &complete_without_result)
            .unwrap();
        assert!(enrollment_request::enrollment_acknowledgement_context(
            &node_state_path,
            &bootstrap.view
        )
        .is_err());

        // Restore the validated ACK state after the malformed-state negative
        // check, then project the exact result into ordinary Node config.
        crate::identity_config::write_replace_atomic(&node_state_path, &local_after).unwrap();
        let mut stale_projection =
            enrollment_request::completed_node_join_material(&node_state_path).unwrap();
        stale_projection.node_certificate_sha256 = "0".repeat(64);
        assert!(enrollment_request::remove_completed_node_join_state(
            &node_state_path,
            &stale_projection,
        )
        .is_err());
        assert!(node_state_path.exists(), "changed transaction is preserved");
        let node_config_path = root.join("node.json");
        let normal_probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let normal_address = normal_probe.local_addr().unwrap();
        drop(normal_probe);
        let normal_endpoint = format!("https://localhost:{}", normal_address.port());
        assert!(crate::node_join::complete_node_join(
            Some(&node_state_path),
            &node_config_path,
            &format!("{normal_endpoint}/not-a-service-root"),
        )
        .is_err());
        assert!(node_state_path.exists());
        assert!(!node_config_path.exists());

        // An exact partial credential install is safe to reuse; a conflicting
        // partial install is preserved and cannot commit configuration.
        let partial_dir = root.join("node.credentials");
        fs::create_dir(&partial_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&partial_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let ca_pem_expected = pem::encode(&pem::Pem::new(
            "CERTIFICATE",
            URL_SAFE_NO_PAD
                .decode(
                    local_after["result"]["ca_certificate_der_base64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        ));
        fs::write(partial_dir.join("hub-ca.pem"), ca_pem_expected.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                partial_dir.join("hub-ca.pem"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        let conflict_config_path = root.join("conflict.json");
        let conflict_directory = root.join("conflict.credentials");
        fs::create_dir(&conflict_directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&conflict_directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(
            conflict_directory.join("hub-ca.pem"),
            b"conflicting user data",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                conflict_directory.join("hub-ca.pem"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(crate::node_join::complete_node_join(
            Some(&node_state_path),
            &conflict_config_path,
            &normal_endpoint,
        )
        .is_err());
        assert!(node_state_path.exists());
        assert!(!conflict_config_path.exists());
        assert_eq!(
            fs::read(conflict_directory.join("hub-ca.pem")).unwrap(),
            b"conflicting user data"
        );

        let manual_config_path = root.join("manual-node.json");
        let missing_config_path = root.join("missing-node.json");
        assert!(
            crate::node_join::complete_node_join(None, &missing_config_path, &normal_endpoint,)
                .is_err()
        );
        let malformed_config_path = root.join("malformed-node.json");
        fs::write(&malformed_config_path, b"{ malformed").unwrap();
        assert!(crate::node_join::complete_node_join(
            None,
            &malformed_config_path,
            &normal_endpoint,
        )
        .is_err());
        let mut manual_config = crate::identity_config::NodeConfig::for_initialization().unwrap();
        manual_config.hub_endpoint = Some(normal_endpoint.clone());
        crate::identity_config::create_node_config(&manual_config_path, &manual_config).unwrap();
        let manual_bytes = fs::read(&manual_config_path).unwrap();
        assert!(crate::node_join::complete_node_join(
            Some(&node_state_path),
            &manual_config_path,
            &normal_endpoint,
        )
        .is_err());
        assert_eq!(fs::read(&manual_config_path).unwrap(), manual_bytes);
        assert!(
            node_state_path.exists(),
            "manual config conflict preserves transaction"
        );

        let different_managed_path = root.join("different-managed.json");
        let mut different_managed =
            crate::identity_config::NodeConfig::for_initialization().unwrap();
        different_managed.node_id = format!("node-{}", "d".repeat(32));
        different_managed.hub_endpoint = Some(normal_endpoint.clone());
        different_managed.hub_ca = Some(
            crate::identity_config::CredentialFileRef::new(partial_dir.join("hub-ca.pem")).unwrap(),
        );
        different_managed.node_certificate = Some(
            crate::identity_config::CredentialFileRef::new(partial_dir.join("node-cert.pem"))
                .unwrap(),
        );
        different_managed.node_private_key = Some(
            crate::identity_config::CredentialFileRef::new(partial_dir.join("node-key.pem"))
                .unwrap(),
        );
        different_managed.expected_server_name =
            Some(bootstrap.view.expected_tls_server_name.clone());
        different_managed.platform = Some("linux".into());
        different_managed.architecture = Some(std::env::consts::ARCH.into());
        different_managed.managed_enrollment = Some(crate::identity_config::ManagedNodeMetadata {
            schema_version: 1,
            hub_id: bootstrap.view.hub_id.clone(),
            invitation_id: invitation.invitation_id.clone(),
            request_id: installed.request_id.clone(),
            public_key_sha256: pending.public_key_sha256.clone(),
            node_certificate_sha256: installed.certificate_sha256.clone(),
            hub_ca_sha256: bootstrap.view.ca_certificate_sha256.clone(),
            hub_server_spki_sha256: bootstrap.view.server_spki_sha256.to_ascii_lowercase(),
        });
        different_managed.capability_model = Some(tw_core::NodeCapabilityModel {
            node_id: tw_core::NodeId(different_managed.node_id.clone()),
            platform: tw_core::NodePlatform::Linux,
            architecture: std::env::consts::ARCH.into(),
            adapters: vec![tw_core::CaptureAdapterKind::Local],
            capture_capabilities: vec![tw_core::NodeCapability {
                name: "capture".into(),
                status: tw_core::CapabilityStatus::Unsupported,
                detail: Some("test placeholder".into()),
            }],
            environment_capabilities: Vec::new(),
        });
        crate::identity_config::create_node_config(&different_managed_path, &different_managed)
            .unwrap();
        let different_managed_bytes = fs::read(&different_managed_path).unwrap();
        let retained_state_copy = root.join("retained-state-copy.json");
        fs::copy(&node_state_path, &retained_state_copy).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&retained_state_copy, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(crate::node_join::complete_node_join(
            Some(&retained_state_copy),
            &different_managed_path,
            &normal_endpoint,
        )
        .is_err());
        assert!(retained_state_copy.exists());
        assert_eq!(
            fs::read(&different_managed_path).unwrap(),
            different_managed_bytes
        );

        let issued_trust =
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap();
        assert_eq!(issued_trust, trust_after_issue);
        let normal_transport = crate::MtlsHubTransportConfig {
            server_certificate_pem: fs::read(
                hub_config.server_certificate.as_ref().unwrap().as_path(),
            )
            .unwrap(),
            server_private_key_pem: fs::read(
                hub_config.server_private_key.as_ref().unwrap().as_path(),
            )
            .unwrap(),
            trusted_node_ca_pem: ca_pem.clone(),
            node_certificate_sha256: issued_trust.mtls_bindings().unwrap(),
        };
        let projected = crate::node_join::complete_node_join(
            Some(&node_state_path),
            &node_config_path,
            &normal_endpoint,
        )
        .unwrap();
        assert!(
            !node_state_path.exists(),
            "committed transaction is cleaned up"
        );
        assert_eq!(projected.node_id, installed.node_id);
        assert_eq!(
            projected.hub_endpoint.as_deref(),
            Some(normal_endpoint.as_str())
        );
        assert_eq!(
            projected.managed_enrollment.as_ref().unwrap().hub_id,
            bootstrap.view.hub_id
        );
        assert_eq!(
            projected
                .managed_enrollment
                .as_ref()
                .unwrap()
                .node_certificate_sha256,
            installed.certificate_sha256
        );
        let mut wrong_hub_identity = projected.clone();
        wrong_hub_identity
            .managed_enrollment
            .as_mut()
            .unwrap()
            .hub_id = format!("hub-{}", "f".repeat(32));
        assert!(crate::node_join::validate_managed_node_config(&wrong_hub_identity).is_err());
        let capability_model = projected.capability_model.as_ref().unwrap();
        assert_eq!(capability_model.node_id.0, installed.node_id);
        assert_eq!(
            capability_model.adapters,
            vec![tw_core::CaptureAdapterKind::Local]
        );
        assert_eq!(capability_model.capture_capabilities.len(), 1);
        assert_eq!(
            capability_model.capture_capabilities[0].status,
            tw_core::CapabilityStatus::Unsupported
        );
        let key_file = fs::read(projected.node_private_key.as_ref().unwrap().as_path()).unwrap();
        let key_der = pem::parse(&key_file).unwrap().contents().to_vec();
        assert_eq!(key_der, private_key_der_before);
        let certificate_file =
            fs::read(projected.node_certificate.as_ref().unwrap().as_path()).unwrap();
        let certificate_der = pem::parse(&certificate_file).unwrap().contents().to_vec();
        assert_eq!(certificate_der, certificate_der_before);
        let ca_file = fs::read(projected.hub_ca.as_ref().unwrap().as_path()).unwrap();
        let ca_der = pem::parse(&ca_file).unwrap().contents().to_vec();
        assert_eq!(
            ca_der,
            URL_SAFE_NO_PAD
                .decode(
                    local_after["result"]["ca_certificate_der_base64url"]
                        .as_str()
                        .unwrap()
                )
                .unwrap()
        );

        let metadata = projected.managed_enrollment.as_ref().unwrap();
        assert!(
            crate::node_join::validate_managed_node_pem_material(
                &format!("node-{}", "d".repeat(32)),
                metadata,
                &ca_file,
                &certificate_file,
                &key_file,
            )
            .is_err(),
            "certificate SAN cannot be rebound to another Node ID"
        );
        let different_key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        assert!(
            crate::node_join::validate_managed_node_pem_material(
                &projected.node_id,
                metadata,
                &ca_file,
                &certificate_file,
                different_key.as_bytes(),
            )
            .is_err(),
            "a replaced key cannot be paired with the issued certificate"
        );
        assert!(
            crate::node_join::validate_managed_node_pem_material(
                &projected.node_id,
                metadata,
                &certificate_file,
                &certificate_file,
                &key_file,
            )
            .is_err(),
            "a replaced CA is refused"
        );
        let mut wrong_certificate_commitment = metadata.clone();
        wrong_certificate_commitment.node_certificate_sha256 = "0".repeat(64);
        assert!(
            crate::node_join::validate_managed_node_pem_material(
                &projected.node_id,
                &wrong_certificate_commitment,
                &ca_file,
                &certificate_file,
                &key_file,
            )
            .is_err(),
            "leaf fingerprint commitment is enforced"
        );

        let symlink_directory = root.join("symlink.credentials");
        fs::create_dir(&symlink_directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::set_permissions(&symlink_directory, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(symlink_directory.join("hub-ca.pem"), &ca_file).unwrap();
            fs::write(symlink_directory.join("node-key.pem"), &key_file).unwrap();
            fs::set_permissions(
                symlink_directory.join("hub-ca.pem"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            fs::set_permissions(
                symlink_directory.join("node-key.pem"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            symlink(
                projected.node_certificate.as_ref().unwrap().as_path(),
                symlink_directory.join("node-cert.pem"),
            )
            .unwrap();
        }
        let mut symlink_config = projected.clone();
        symlink_config.node_certificate = Some(
            crate::identity_config::CredentialFileRef::new(symlink_directory.join("node-cert.pem"))
                .unwrap(),
        );
        symlink_config.hub_ca = Some(
            crate::identity_config::CredentialFileRef::new(symlink_directory.join("hub-ca.pem"))
                .unwrap(),
        );
        symlink_config.node_private_key = Some(
            crate::identity_config::CredentialFileRef::new(symlink_directory.join("node-key.pem"))
                .unwrap(),
        );
        assert!(crate::node_join::validate_managed_node_config(&symlink_config).is_err());

        // Canonical config can be reloaded and validated after the transaction
        // and enrollment listener are gone; no startup dependency remains.
        let reloaded = crate::identity_config::load_node_config(&node_config_path).unwrap();
        let relative_directory =
            PathBuf::from(format!(".tw-node-join-relative-{}", std::process::id()));
        let _ = fs::remove_dir_all(&relative_directory);
        fs::create_dir(&relative_directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&relative_directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let relative_config_path = relative_directory.join("node.json");
        crate::identity_config::create_node_config(&relative_config_path, &reloaded).unwrap();
        assert_eq!(
            crate::identity_config::load_node_config(&relative_config_path).unwrap(),
            reloaded,
            "relative paths to protected managed configs are supported"
        );
        fs::remove_dir_all(&relative_directory).unwrap();
        let idempotent =
            crate::node_join::complete_node_join(None, &node_config_path, &normal_endpoint)
                .unwrap();
        assert_eq!(idempotent, reloaded);
        server.abort();
        let _ = server.await;

        // Restart the Hub owner after Node configuration commit. The normal
        // service is rebuilt from the reopened owner's canonical live map.
        owner_server.abort();
        let _ = owner_server.await;
        drop(owner);
        let (owner, owner_server) = start_test_owner(&config_path).await;
        let normal_service = crate::HubService::default();
        let retained_normal_service = normal_service.clone();
        let normal_server = tokio::spawn(crate::serve_mtls_with_live_auth_bindings(
            normal_address,
            normal_service,
            normal_transport,
            owner.live_bindings(),
        ));
        let mut normal_listener_ready = false;
        for _ in 0..100 {
            if TcpStream::connect(normal_address).await.is_ok() {
                normal_listener_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            normal_listener_ready,
            "normal mTLS Hub listener did not start after owner restart"
        );

        let transport = crate::MtlsNodeTransportConfig {
            hub_ca_pem: ca_file,
            node_certificate_pem: certificate_file,
            node_private_key_pem: key_file,
            expected_server_name: reloaded.expected_server_name.clone().unwrap(),
            managed_identity: Some(crate::node_join::ManagedNodeIdentity {
                node_id: reloaded.node_id.clone(),
                metadata: reloaded.managed_enrollment.clone().unwrap(),
            }),
        };
        let mut wrong_pin_transport = transport.clone();
        wrong_pin_transport
            .managed_identity
            .as_mut()
            .unwrap()
            .metadata
            .hub_server_spki_sha256 = "0".repeat(64);
        assert!(crate::connect_mtls_node_registry_client(
            normal_endpoint.clone(),
            &wrong_pin_transport,
        )
        .await
        .is_err());

        for attempt in 0..2 {
            let mut client =
                crate::connect_mtls_node_registry_client(normal_endpoint.clone(), &transport)
                    .await
                    .unwrap();
            let model = reloaded.capability_model.as_ref().unwrap();
            if attempt == 0 {
                let denied = client
                    .register_node(crate::protocol::RegisterNodeRequest {
                        supported_run_control_versions: Vec::new(),
                        protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                        node_id: format!("node-{}", "d".repeat(32)),
                        node_version: reloaded.node_version.clone().unwrap(),
                        platform: reloaded.platform.clone().unwrap(),
                        architecture: reloaded.architecture.clone().unwrap(),
                        capture_adapters: vec!["local".into()],
                        capture_capabilities: vec![crate::protocol::RegistrationCapability {
                            name: model.capture_capabilities[0].name.clone(),
                            status: crate::protocol::CapabilityStatus::Unsupported as i32,
                            detail: model.capture_capabilities[0].detail.clone().unwrap(),
                        }],
                        environment_capabilities: Vec::new(),
                    })
                    .await;
                assert!(
                    denied.is_err(),
                    "Hub claims cannot replace certificate Node ID"
                );
            }
            let response = client
                .register_node(crate::protocol::RegisterNodeRequest {
                    supported_run_control_versions: Vec::new(),
                    protocol_version: crate::HUB_NODE_PROTOCOL_VERSION,
                    node_id: reloaded.node_id.clone(),
                    node_version: reloaded.node_version.clone().unwrap(),
                    platform: reloaded.platform.clone().unwrap(),
                    architecture: reloaded.architecture.clone().unwrap(),
                    capture_adapters: vec!["local".into()],
                    capture_capabilities: vec![crate::protocol::RegistrationCapability {
                        name: model.capture_capabilities[0].name.clone(),
                        status: crate::protocol::CapabilityStatus::Unsupported as i32,
                        detail: model.capture_capabilities[0].detail.clone().unwrap(),
                    }],
                    environment_capabilities: Vec::new(),
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.node_id, installed.node_id);
            assert_eq!(
                response.accepted_protocol_version,
                crate::HUB_NODE_PROTOCOL_VERSION
            );
        }
        let registered = retained_normal_service
            .registry
            .nodes
            .lock()
            .unwrap()
            .get(&installed.node_id)
            .cloned()
            .unwrap();
        assert_eq!(
            &registered.capability_model,
            reloaded.capability_model.as_ref().unwrap()
        );
        assert_eq!(
            crate::identity_config::load_trust_registry(&bootstrap.paths.trust_registry).unwrap(),
            issued_trust,
            "Node join does not alter the Hub's canonical trust binding"
        );
        normal_server.abort();
        let _ = normal_server.await;

        owner_server.abort();
        let _ = owner_server.await;
        drop(owner);
        let mut malformed_acknowledged: crate::enrollment_invitation::InvitationStore =
            crate::identity_config::read_bounded_json(
                &bootstrap.paths.provisioning_state,
                "test provisioning state",
            )
            .unwrap();
        malformed_acknowledged.invitations[0].issued = None;
        crate::identity_config::write_replace_atomic(
            &bootstrap.paths.provisioning_state,
            &malformed_acknowledged,
        )
        .unwrap();
        assert!(
            crate::enrollment_invitation::HubProvisioningOwner::acquire(
                &config_path,
                current_unix_time().unwrap(),
            )
            .is_err(),
            "owner startup rejects Acknowledged without its canonical issued binding"
        );
        let _ = fs::remove_dir_all(root);
    }
}
