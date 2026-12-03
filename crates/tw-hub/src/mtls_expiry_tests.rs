use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::{wrappers::TcpListenerStream, StreamExt};

const EXPIRY_TEST_IO_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

struct ExpiryTestServer {
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), &'static str>>>,
}

impl Drop for ExpiryTestServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl ExpiryTestServer {
    async fn stop(&mut self) -> Result<(), &'static str> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let task = self.task.as_mut().ok_or("test Hub task missing")?;
        match tokio::time::timeout(EXPIRY_TEST_IO_BOUND, task).await {
            Ok(Ok(Ok(()))) => {
                self.task.take();
                Ok(())
            }
            Ok(Ok(Err(_))) | Ok(Err(_)) => {
                self.task.take();
                Err("test Hub did not shut down cleanly")
            }
            Err(_) => {
                if let Some(task) = self.task.as_mut() {
                    task.abort();
                    let _ = task.await;
                }
                self.task.take();
                Err("test Hub shutdown timed out")
            }
        }
    }
}

fn make_guided_node_certificate(
    node_id: &str,
    ca: &rcgen::Certificate,
    ca_key: &KeyPair,
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![SanType::URI(
        crate::enrollment_invitation::node_uri_san(node_id)
            .try_into()
            .unwrap(),
    )];
    params.not_before = not_before;
    params.not_after = not_after;
    params.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate().unwrap();
    (params.signed_by(&key, ca, ca_key).unwrap(), key)
}

fn node_tls_config(
    ca_pem: &[u8],
    certificate: &rcgen::Certificate,
    key: &KeyPair,
) -> MtlsNodeTransportConfig {
    MtlsNodeTransportConfig {
        hub_ca_pem: ca_pem.to_vec(),
        node_certificate_pem: certificate.pem().into_bytes(),
        node_private_key_pem: key.serialize_pem().into_bytes(),
        expected_server_name: "localhost".into(),
        managed_identity: None,
    }
}

fn register_request(node_id: &str) -> RegisterNodeRequest {
    RegisterNodeRequest {
        supported_run_control_versions: Vec::new(),
        protocol_version: HUB_NODE_PROTOCOL_VERSION,
        node_id: node_id.into(),
        node_version: "expiry-test".into(),
        platform: "linux".into(),
        architecture: "x64".into(),
        capture_adapters: Vec::new(),
        capture_capabilities: Vec::new(),
        environment_capabilities: Vec::new(),
    }
}

async fn register(
    client: &mut protocol::node_registry_client::NodeRegistryClient<Channel>,
    node_id: &str,
) -> Result<(), &'static str> {
    let response = tokio::time::timeout(
        EXPIRY_TEST_IO_BOUND,
        client.register_node(register_request(node_id)),
    )
    .await
    .map_err(|_| "registration timed out")?
    .map_err(|_| "registration failed")?
    .into_inner();
    if response.node_id == node_id {
        Ok(())
    } else {
        Err("registration returned a different Node ID")
    }
}

async fn heartbeat(
    client: &mut protocol::node_registry_client::NodeRegistryClient<Channel>,
    node_id: &str,
) -> Result<(), &'static str> {
    let response = tokio::time::timeout(
        EXPIRY_TEST_IO_BOUND,
        client.heartbeat(HeartbeatRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: node_id.into(),
        }),
    )
    .await
    .map_err(|_| "heartbeat timed out")?
    .map_err(|_| "heartbeat failed")?
    .into_inner();
    if response.node_id == node_id {
        Ok(())
    } else {
        Err("heartbeat returned a different Node ID")
    }
}

fn current_unix_seconds() -> Result<i64, &'static str> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs();
    i64::try_from(seconds).map_err(|_| "system clock is outside the supported range")
}

async fn wait_for_unix_second(
    target: i64,
    deadline: tokio::time::Instant,
) -> Result<i64, &'static str> {
    loop {
        let now = current_unix_seconds()?;
        if now >= target {
            return Ok(now);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("wall-clock boundary wait exceeded the monotonic deadline");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

struct ExpiryClientFixture<'a> {
    endpoint: String,
    ca_pem: &'a [u8],
    short_certificate: &'a rcgen::Certificate,
    short_key: &'a KeyPair,
    control_certificate: &'a rcgen::Certificate,
    control_key: &'a KeyPair,
    short_not_after: i64,
    accepted_connections: &'a AtomicUsize,
    short_node_id: &'a str,
    control_node_id: &'a str,
}

async fn exercise_client_channels(
    fixture: ExpiryClientFixture<'_>,
) -> Result<(i64, usize), &'static str> {
    let ExpiryClientFixture {
        endpoint,
        ca_pem,
        short_certificate,
        short_key,
        control_certificate,
        control_key,
        short_not_after,
        accepted_connections,
        short_node_id,
        control_node_id,
    } = fixture;
    let short_config = node_tls_config(ca_pem, short_certificate, short_key);
    let mut short_client = tokio::time::timeout(
        EXPIRY_TEST_IO_BOUND,
        connect_mtls_node_registry_client(endpoint.clone(), &short_config),
    )
    .await
    .map_err(|_| "short Node connection timed out")?
    .map_err(|_| "short Node connection failed")?;
    let control_config = node_tls_config(ca_pem, control_certificate, control_key);
    let mut control_client = tokio::time::timeout(
        EXPIRY_TEST_IO_BOUND,
        connect_mtls_node_registry_client(endpoint, &control_config),
    )
    .await
    .map_err(|_| "control Node connection timed out")?
    .map_err(|_| "control Node connection failed")?;

    register(&mut short_client, short_node_id).await?;
    register(&mut control_client, control_node_id).await?;
    if accepted_connections.load(Ordering::SeqCst) != 2 {
        return Err("expected exactly two accepted Node TLS connections");
    }
    if current_unix_seconds()? >= short_not_after {
        return Err("short leaf expired before baseline registration completed");
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
    wait_for_unix_second(short_not_after - 3, deadline).await?;
    heartbeat(&mut short_client, short_node_id).await?;
    heartbeat(&mut control_client, control_node_id).await?;
    let after_boundary = wait_for_unix_second(short_not_after, deadline).await?;

    let expired_result = tokio::time::timeout(
        EXPIRY_TEST_IO_BOUND,
        short_client.heartbeat(HeartbeatRequest {
            protocol_version: HUB_NODE_PROTOCOL_VERSION,
            node_id: short_node_id.into(),
        }),
    )
    .await
    .map_err(|_| "expired-leaf heartbeat timed out")?;
    let expired_status = match expired_result {
        Ok(_) => return Err("expired-leaf heartbeat unexpectedly succeeded"),
        Err(status) => status,
    };
    if expired_status.code() != tonic::Code::Unauthenticated
        || expired_status.message() != INVALID_NODE_CERTIFICATE_VALIDITY
    {
        return Err("expired-leaf heartbeat returned the wrong status");
    }
    heartbeat(&mut control_client, control_node_id).await?;
    let accepted = accepted_connections.load(Ordering::SeqCst);
    if accepted != 2 {
        return Err("a Node TLS channel reconnected during the expiry check");
    }

    drop(short_client);
    drop(control_client);
    Ok((after_boundary, accepted))
}

async fn run_reused_channel_expiry_fixture() -> Result<(), &'static str> {
    const SHORT_NODE_ID: &str = "node-expiry-short";
    const CONTROL_NODE_ID: &str = "node-expiry-control";

    let created_at = time::OffsetDateTime::now_utc().unix_timestamp();
    let not_before = time::OffsetDateTime::from_unix_timestamp(created_at - 60).unwrap();
    let short_not_after = time::OffsetDateTime::from_unix_timestamp(created_at + 15).unwrap();
    let long_not_after = time::OffsetDateTime::from_unix_timestamp(created_at + 300).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = not_before;
    ca_params.not_after = long_not_after;
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_params.not_before = not_before;
    server_params.not_after = long_not_after;
    server_params.use_authority_key_identifier_extension = true;
    let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

    let (short_certificate, short_key) =
        make_guided_node_certificate(SHORT_NODE_ID, &ca, &ca_key, not_before, short_not_after);
    let (control_certificate, control_key) =
        make_guided_node_certificate(CONTROL_NODE_ID, &ca, &ca_key, not_before, long_not_after);

    let short_fingerprint = tw_core::sha256_hex(short_certificate.der().as_ref());
    let control_fingerprint = tw_core::sha256_hex(control_certificate.der().as_ref());
    let bindings = Arc::new(RwLock::new(BTreeMap::from([
        (short_fingerprint.clone(), (SHORT_NODE_ID.into(), true)),
        (control_fingerprint.clone(), (CONTROL_NODE_ID.into(), true)),
    ])));
    let hub_config = MtlsHubTransportConfig {
        server_certificate_pem: server.pem().into_bytes(),
        server_private_key_pem: server_key.serialize_pem().into_bytes(),
        trusted_node_ca_pem: ca.pem().into_bytes(),
        node_certificate_sha256: BTreeMap::from([
            (short_fingerprint, SHORT_NODE_ID.into()),
            (control_fingerprint, CONTROL_NODE_ID.into()),
        ]),
    };
    hub_config
        .validate()
        .map_err(|_| "test TLS configuration invalid")?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "could not prebind the test listener")?;
    let address = listener
        .local_addr()
        .map_err(|_| "could not read the test listener address")?;
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let observed_connections = accepted_connections.clone();
    let incoming = TcpListenerStream::new(listener).map(move |accepted| {
        if accepted.is_ok() {
            observed_connections.fetch_add(1, Ordering::SeqCst);
        }
        accepted
    });

    crate::enrollment_transport::ensure_rustls_provider()
        .map_err(|_| "TLS provider setup failed")?;
    let mut service = HubService::default().with_live_node_auth_bindings(bindings);
    service
        .prepare_delivery_state_writer()
        .map_err(|_| "test Hub preparation failed")?;
    let tls = tonic::transport::ServerTlsConfig::new()
        .identity(Identity::from_pem(
            hub_config.server_certificate_pem,
            hub_config.server_private_key_pem,
        ))
        .client_ca_root(Certificate::from_pem(hub_config.trusted_node_ca_pem));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(tls)
            .map_err(|_| "test TLS server configuration failed")?
            .add_service(
                NodeRegistryServer::new(service)
                    .max_decoding_message_size(MAX_GRPC_DECODING_MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(|_| "test Hub server failed")?;
        Ok(())
    });
    let mut server = ExpiryTestServer {
        shutdown: Some(shutdown_tx),
        task: Some(task),
    };

    let ca_pem = ca.pem().into_bytes();
    let endpoint = format!("https://127.0.0.1:{}", address.port());
    let phase = exercise_client_channels(ExpiryClientFixture {
        endpoint,
        ca_pem: &ca_pem,
        short_certificate: &short_certificate,
        short_key: &short_key,
        control_certificate: &control_certificate,
        control_key: &control_key,
        short_not_after: short_not_after.unix_timestamp(),
        accepted_connections: &accepted_connections,
        short_node_id: SHORT_NODE_ID,
        control_node_id: CONTROL_NODE_ID,
    })
    .await;
    let cleanup = server.stop().await;
    let (after_boundary, accepted) = phase?;
    cleanup?;
    eprintln!(
        "reused TLS expiry fixture: leaf_not_after_unix={}, observed_unix={}, status=Unauthenticated, accepted_tcp={}, cleanup=joined",
        short_not_after.unix_timestamp(),
        after_boundary,
        accepted
    );
    Ok(())
}

#[tokio::test]
#[ignore = "real-time TLS expiry fixture; run only after independent pre-run review"]
async fn mtls_reused_channel_rechecks_leaf_expiry_without_reconnect() {
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(45),
        run_reused_channel_expiry_fixture(),
    )
    .await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "reused-channel expiry fixture did not complete within its bounded window"
    );
}
