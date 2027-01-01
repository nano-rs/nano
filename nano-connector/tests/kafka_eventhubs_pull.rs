// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end integration tests for NAN-6104 Workstream 2:
//! pure-Rust Kafka & Azure Event Hubs wire protocol consumer, SASL PLAIN &
//! SCRAM-SHA-256 & OAUTHBEARER, TLS with custom CA PEM, gzip & uncompressed
//! RecordBatch v2, strict post-WAL checkpointing, backpressure retry without
//! offset advance, Azure `records` fan-out & 10,000 cap truncation marker,
//! point-forward Event Hubs startup, and SSRF endpoint refusal.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::constant_time;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nano_connector::kafka_pull::{
    AZURE_RECORDS_CAP, AzureEntraTokenProvider, BatchSink, BearerTokenProvider, CheckpointStore,
    Compression,
    ERR_TOPIC_AUTHORIZATION_FAILED, KafkaBatchEvent, KafkaPullConfig, KafkaPullDriver,
    KafkaPullError, MemoryCheckpointStore, RecordInput, SaslConfig, ScramVariant, SinkError,
    WireError, crc32c, encode_record_batch_v2, kafka_broker_circuit_key, kafka_hec_circuit_key,
};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

// ============================================================================
// In-Process Async Kafka Mock Broker (Plain TCP & Optional TLS)
// ============================================================================

#[derive(Clone)]
enum MockSaslAuth {
    None,
    Plain { username: String, password: String },
    ScramSha256 { username: String, password: String },
    OAuthBearer { expected_token: String },
}

/// What the broker does when a request would get partition's first batch whole.
#[derive(Clone, Copy, PartialEq)]
enum FetchFault {
    /// Announce an answer larger than any client accepts.
    FrameTooLarge,
    /// Close the connection.
    Reset,
    /// Never answer.
    Stall,
    /// Go down, for every client.
    BrokerDies,
}

#[derive(Clone)]
struct StoredBatch {
    next_offset: i64,
    encoded: Vec<u8>,
}

struct MockPartition {
    earliest_offset: i64,
    latest_offset: i64,
    batches: Vec<StoredBatch>,
}

struct MockBrokerState {
    auth: MockSaslAuth,
    advertised_host: String,
    advertised_port: i32,
    sasl_v0_raw: bool,
    metadata_min_version: i16,
    metadata_max_version: i16,
    fetch_delay: Option<Duration>,
    fetch_error_code: Option<i16>,
    partitions: HashMap<(String, i32), MockPartition>,
    fetch_requests: Vec<(String, i32, i64)>,
    /// Honor the request's size limits the way a broker does (KIP-74).
    enforce_fetch_limits: bool,
    /// By partition: the fault, and to how many bytes the partition's data is
    /// cut when it is not the first one of the request.
    fetch_faults: HashMap<i32, (FetchFault, usize)>,
    /// The partitions of every Fetch request.
    fetches: Vec<Vec<i32>>,
    /// Close every connection.
    down: bool,
    /// All brokers as (node, port) when there is more than this one, and the
    /// leader of each partition (node 1 when not listed).
    cluster: Vec<(i32, u16)>,
    leaders: HashMap<i32, i32>,
    list_offset_requests: Vec<(String, i32, i64)>,
    observed_sasl_handshake_versions: Vec<i16>,
    observed_raw_sasl_rounds: usize,
    observed_metadata_versions: Vec<i16>,
    observed_allow_auto_topic_creation: Vec<bool>,
    auth_success_count: usize,
}

impl MockBrokerState {
    fn new(auth: MockSaslAuth) -> Self {
        Self {
            auth,
            advertised_host: "127.0.0.1".into(),
            advertised_port: 0,
            sasl_v0_raw: false,
            metadata_min_version: 0,
            metadata_max_version: 1,
            fetch_delay: None,
            fetch_error_code: None,
            partitions: HashMap::new(),
            fetch_requests: Vec::new(),
            enforce_fetch_limits: false,
            fetch_faults: HashMap::new(),
            fetches: Vec::new(),
            down: false,
            cluster: Vec::new(),
            leaders: HashMap::new(),
            list_offset_requests: Vec::new(),
            observed_sasl_handshake_versions: Vec::new(),
            observed_raw_sasl_rounds: 0,
            observed_metadata_versions: Vec::new(),
            observed_allow_auto_topic_creation: Vec::new(),
            auth_success_count: 0,
        }
    }

    fn append_raw_batch(
        &mut self,
        topic: &str,
        partition: i32,
        base_offset: i64,
        next_offset: i64,
        encoded: Vec<u8>,
    ) {
        let part = self
            .partitions
            .entry((topic.to_string(), partition))
            .or_insert_with(|| MockPartition {
                earliest_offset: base_offset,
                latest_offset: next_offset,
                batches: Vec::new(),
            });
        if part.batches.is_empty() && part.earliest_offset > base_offset {
            part.earliest_offset = base_offset;
        }
        if next_offset > part.latest_offset {
            part.latest_offset = next_offset;
        }
        part.batches.push(StoredBatch {
            next_offset,
            encoded,
        });
    }

    fn add_partition(&mut self, topic: &str, partition: i32, earliest: i64, latest: i64) {
        self.partitions.insert(
            (topic.to_string(), partition),
            MockPartition {
                earliest_offset: earliest,
                latest_offset: latest,
                batches: Vec::new(),
            },
        );
    }

    fn append_batch(
        &mut self,
        topic: &str,
        partition: i32,
        base_offset: i64,
        base_ts: i64,
        records: &[RecordInput],
        compression: Compression,
    ) {
        let encoded =
            encode_record_batch_v2(base_offset, base_ts, records, compression).expect("encode");
        let last_delta = records.iter().map(|r| r.offset_delta).max().unwrap_or(0);
        let next_offset = base_offset + i64::from(last_delta) + 1;
        let part = self
            .partitions
            .entry((topic.to_string(), partition))
            .or_insert_with(|| MockPartition {
                earliest_offset: base_offset,
                latest_offset: next_offset,
                batches: Vec::new(),
            });
        if part.batches.is_empty() && part.earliest_offset > base_offset {
            part.earliest_offset = base_offset;
        }
        if next_offset > part.latest_offset {
            part.latest_offset = next_offset;
        }
        part.batches.push(StoredBatch {
            next_offset,
            encoded,
        });
    }
}

struct MockBrokerHandle {
    port: u16,
    state: Arc<Mutex<MockBrokerState>>,
    ca_pem: Option<String>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for MockBrokerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn start_mock_broker(
    mut initial_state: MockBrokerState,
    with_tls: bool,
) -> MockBrokerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    initial_state.advertised_port = i32::from(port);

    let (ca_pem, tls_acceptor) = if with_tls {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        (
            Some(ca.pem()),
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))),
        )
    } else {
        (None, None)
    };

    let state = Arc::new(Mutex::new(initial_state));
    let state_bg = state.clone();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    // As a real broker does. The length and the body are two writes, so without
                    // this Nagle holds the body until the client's delayed ACK (40 ms on Linux).
                    tcp.set_nodelay(true).unwrap();
                    let st = state_bg.clone();
                    let acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        if let Some(acc) = acceptor {
                            if let Ok(tls) = acc.accept(tcp).await {
                                let _ = serve_kafka_conn(tls, st).await;
                            }
                        } else {
                            let _ = serve_kafka_conn(tcp, st).await;
                        }
                    });
                }
            }
        }
    });

    MockBrokerHandle {
        port,
        state,
        ca_pem,
        shutdown_tx,
    }
}

struct ScramServerStep {
    client_first_bare: String,
    server_first: String,
    server_nonce: String,
    salt: Vec<u8>,
    iterations: u32,
}

fn eval_mock_sasl_round(
    selected_mech: Option<&str>,
    auth_bytes: &[u8],
    state: &Arc<Mutex<MockBrokerState>>,
    authenticated: &mut bool,
    scram_step: &mut Option<ScramServerStep>,
) -> (i16, Option<&'static str>, Vec<u8>) {
    let auth_cfg = state.lock().unwrap().auth.clone();
    match (selected_mech, auth_cfg) {
        (Some("PLAIN"), MockSaslAuth::Plain { username, password }) => {
            let mut expected = Vec::new();
            expected.push(0);
            expected.extend_from_slice(username.as_bytes());
            expected.push(0);
            expected.extend_from_slice(password.as_bytes());
            if auth_bytes == expected {
                *authenticated = true;
                state.lock().unwrap().auth_success_count += 1;
                (0, None, Vec::new())
            } else {
                (58, Some("invalid PLAIN credentials"), Vec::new())
            }
        }
        (Some("OAUTHBEARER"), MockSaslAuth::OAuthBearer { expected_token }) => {
            let expected = format!("n,,\x01auth=Bearer {expected_token}\x01\x01");
            if auth_bytes == expected.as_bytes() {
                *authenticated = true;
                state.lock().unwrap().auth_success_count += 1;
                (0, None, Vec::new())
            } else {
                (58, Some("invalid OAUTHBEARER token"), Vec::new())
            }
        }
        (
            Some("SCRAM-SHA-256"),
            MockSaslAuth::ScramSha256 {
                username: exp_user,
                password: exp_pass,
            },
        ) => {
            let msg = std::str::from_utf8(auth_bytes).unwrap_or("");
            if let Some(step) = scram_step.take() {
                let mut r_val = None;
                let mut p_val = None;
                for part in msg.split(',') {
                    if let Some((k, v)) = part.split_once('=') {
                        if k == "r" {
                            r_val = Some(v);
                        } else if k == "p" {
                            p_val = Some(v);
                        }
                    }
                }
                let without_proof = format!("c=biws,r={}", step.server_nonce);
                let auth_message = format!(
                    "{},{},{}",
                    step.client_first_bare, step.server_first, without_proof
                );
                let salted = ScramVariant::Sha256
                    .derive_salted_password(exp_pass.as_bytes(), &step.salt, step.iterations)
                    .unwrap();
                let client_key = ScramVariant::Sha256.hmac(&salted, b"Client Key");
                let stored_key = ScramVariant::Sha256.hash(&client_key);
                let client_sig =
                    ScramVariant::Sha256.hmac(&stored_key, auth_message.as_bytes());
                let server_key = ScramVariant::Sha256.hmac(&salted, b"Server Key");
                let server_sig =
                    ScramVariant::Sha256.hmac(&server_key, auth_message.as_bytes());

                let proof_ok = r_val == Some(step.server_nonce.as_str())
                    && p_val
                        .and_then(|b64| BASE64.decode(b64).ok())
                        .is_some_and(|proof| {
                            if proof.len() != client_sig.len() {
                                return false;
                            }
                            let recovered_client_key: Vec<u8> = proof
                                .iter()
                                .zip(client_sig.iter())
                                .map(|(a, b)| a ^ b)
                                .collect();
                            let recovered_stored =
                                ScramVariant::Sha256.hash(&recovered_client_key);
                            constant_time::verify_slices_are_equal(&recovered_stored, &stored_key)
                                .is_ok()
                        });

                if proof_ok {
                    *authenticated = true;
                    state.lock().unwrap().auth_success_count += 1;
                    let server_final = format!("v={}", BASE64.encode(&server_sig));
                    (0, None, server_final.into_bytes())
                } else {
                    (58, Some("invalid SCRAM proof"), b"e=invalid-proof".to_vec())
                }
            } else {
                let bare = msg.strip_prefix("n,,").unwrap_or("");
                let mut user = None;
                let mut c_nonce = None;
                for part in bare.split(',') {
                    if let Some((k, v)) = part.split_once('=') {
                        if k == "n" {
                            user = Some(v);
                        } else if k == "r" {
                            c_nonce = Some(v);
                        }
                    }
                }
                if user == Some(exp_user.as_str()) {
                    let c_nonce = c_nonce.unwrap_or("");
                    let server_nonce = format!("{c_nonce}MockServerNonce9876");
                    let salt = b"MockScramSalt12345".to_vec();
                    let iterations = 4096u32;
                    let server_first = format!(
                        "r={server_nonce},s={},i={iterations}",
                        BASE64.encode(&salt)
                    );
                    *scram_step = Some(ScramServerStep {
                        client_first_bare: bare.to_string(),
                        server_first: server_first.clone(),
                        server_nonce,
                        salt,
                        iterations,
                    });
                    (0, None, server_first.into_bytes())
                } else {
                    (58, Some("unknown SCRAM user"), Vec::new())
                }
            }
        }
        _ => (58, Some("unexpected SASL state"), Vec::new()),
    }
}

async fn serve_kafka_conn<S>(mut stream: S, state: Arc<Mutex<MockBrokerState>>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut authenticated = matches!(state.lock().unwrap().auth, MockSaslAuth::None);
    let mut selected_mech: Option<String> = None;
    let mut scram_step: Option<ScramServerStep> = None;
    let mut raw_sasl_active = false;

    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let len = i32::from_be_bytes(len_buf) as usize;
        let mut req = vec![0u8; len];
        stream.read_exact(&mut req).await?;
        if state.lock().unwrap().down {
            return Ok(());
        }

        // KIP-43 raw length-prefixed SASL mode after SaslHandshake v0 (no Kafka header).
        if raw_sasl_active {
            state.lock().unwrap().observed_raw_sasl_rounds += 1;
            let (err_code, _err_msg, server_bytes) = eval_mock_sasl_round(
                selected_mech.as_deref(),
                &req,
                &state,
                &mut authenticated,
                &mut scram_step,
            );
            if err_code != 0 {
                // On raw SASL failure, close the socket per KIP-43.
                return Ok(());
            }
            let resp_len = (server_bytes.len() as i32).to_be_bytes();
            stream.write_all(&resp_len).await?;
            stream.write_all(&server_bytes).await?;
            stream.flush().await?;
            if authenticated {
                raw_sasl_active = false;
            }
            continue;
        }

        let mut p = 0usize;
        let api_key = read_i16(&req, &mut p);
        let api_version = read_i16(&req, &mut p);
        let corr_id = read_i32(&req, &mut p);
        let _client_id = read_nullable_string(&req, &mut p);

        let mut resp = Vec::new();
        resp.extend_from_slice(&corr_id.to_be_bytes());

        match api_key {
            // ApiVersions (18)
            18 => {
                let (sasl_v0_raw, meta_min, meta_max) = {
                    let st = state.lock().unwrap();
                    (st.sasl_v0_raw, st.metadata_min_version, st.metadata_max_version)
                };
                resp.extend_from_slice(&0i16.to_be_bytes()); // error_code
                let mut apis: Vec<(i16, i16, i16)> = vec![
                    (1, 0, 4),                // Fetch
                    (2, 0, 1),                // ListOffsets
                    (3, meta_min, meta_max),  // Metadata
                    (17, 0, if sasl_v0_raw { 0 } else { 1 }), // SaslHandshake
                    (18, 0, 1),               // ApiVersions
                ];
                if !sasl_v0_raw {
                    apis.push((36, 0, 1)); // SaslAuthenticate
                }
                resp.extend_from_slice(&(apis.len() as i32).to_be_bytes());
                for (k, min_v, max_v) in apis {
                    resp.extend_from_slice(&k.to_be_bytes());
                    resp.extend_from_slice(&min_v.to_be_bytes());
                    resp.extend_from_slice(&max_v.to_be_bytes());
                }
                if api_version >= 1 {
                    resp.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
                }
            }
            // SaslHandshake (17)
            17 => {
                let mech = read_string(&req, &mut p);
                let (expected, sasl_v0_raw) = {
                    let mut st = state.lock().unwrap();
                    st.observed_sasl_handshake_versions.push(api_version);
                    let exp = match &st.auth {
                        MockSaslAuth::Plain { .. } => "PLAIN",
                        MockSaslAuth::ScramSha256 { .. } => "SCRAM-SHA-256",
                        MockSaslAuth::OAuthBearer { .. } => "OAUTHBEARER",
                        MockSaslAuth::None => "",
                    };
                    (exp, st.sasl_v0_raw)
                };
                if sasl_v0_raw && api_version != 0 {
                    resp.extend_from_slice(&35i16.to_be_bytes()); // UNSUPPORTED_VERSION
                    resp.extend_from_slice(&0i32.to_be_bytes());
                } else if mech == expected {
                    selected_mech = Some(mech);
                    if api_version == 0 {
                        raw_sasl_active = true;
                    }
                    resp.extend_from_slice(&0i16.to_be_bytes());
                    resp.extend_from_slice(&1i32.to_be_bytes());
                    write_string(&mut resp, expected);
                } else {
                    resp.extend_from_slice(&33i16.to_be_bytes()); // UNSUPPORTED_SASL_MECHANISM
                    resp.extend_from_slice(&1i32.to_be_bytes());
                    write_string(&mut resp, expected);
                }
            }
            // SaslAuthenticate (36)
            36 => {
                let auth_bytes = read_bytes(&req, &mut p);
                let (err_code, err_msg, server_bytes) = eval_mock_sasl_round(
                    selected_mech.as_deref(),
                    &auth_bytes,
                    &state,
                    &mut authenticated,
                    &mut scram_step,
                );
                resp.extend_from_slice(&err_code.to_be_bytes());
                write_nullable_string(&mut resp, err_msg);
                write_bytes(&mut resp, &server_bytes);
                if api_version >= 1 {
                    resp.extend_from_slice(&0i64.to_be_bytes()); // session_lifetime_ms
                }
            }
            // Metadata (3, v1..v4)
            3 => {
                if !authenticated {
                    return Ok(());
                }
                let (meta_min, meta_max) = {
                    let mut st = state.lock().unwrap();
                    st.observed_metadata_versions.push(api_version);
                    (st.metadata_min_version, st.metadata_max_version)
                };
                if api_version < meta_min || api_version > meta_max {
                    return Ok(());
                }
                let topic_count = read_i32(&req, &mut p);
                let mut req_topics = Vec::new();
                for _ in 0..topic_count.max(0) {
                    req_topics.push(read_string(&req, &mut p));
                }
                if api_version >= 4 {
                    let allow_auto = req[p] != 0;
                    state
                        .lock()
                        .unwrap()
                        .observed_allow_auto_topic_creation
                        .push(allow_auto);
                }
                let st = state.lock().unwrap();
                if api_version >= 3 {
                    resp.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
                }
                // brokers array (by default 1 broker: node_id=1)
                let mut brokers: Vec<(i32, i32)> =
                    st.cluster.iter().map(|&(node, port)| (node, i32::from(port))).collect();
                if brokers.is_empty() {
                    brokers.push((1, st.advertised_port));
                }
                resp.extend_from_slice(&(brokers.len() as i32).to_be_bytes());
                for (node, port) in brokers {
                    resp.extend_from_slice(&node.to_be_bytes());
                    write_string(&mut resp, &st.advertised_host);
                    resp.extend_from_slice(&port.to_be_bytes());
                    write_nullable_string(&mut resp, None); // rack
                }
                if api_version >= 2 {
                    write_nullable_string(&mut resp, Some("mock-kafka-cluster")); // cluster_id
                }
                resp.extend_from_slice(&1i32.to_be_bytes()); // controller_id

                resp.extend_from_slice(&(req_topics.len() as i32).to_be_bytes());
                for t in &req_topics {
                    let mut parts: Vec<i32> = st
                        .partitions
                        .keys()
                        .filter(|(tn, _)| tn == t)
                        .map(|(_, pid)| *pid)
                        .collect();
                    parts.sort_unstable();
                    if parts.is_empty() {
                        resp.extend_from_slice(&3i16.to_be_bytes()); // UNKNOWN_TOPIC_OR_PARTITION
                        write_string(&mut resp, t);
                        resp.push(0); // is_internal
                        resp.extend_from_slice(&0i32.to_be_bytes());
                    } else {
                        resp.extend_from_slice(&0i16.to_be_bytes());
                        write_string(&mut resp, t);
                        resp.push(0);
                        resp.extend_from_slice(&(parts.len() as i32).to_be_bytes());
                        for pid in parts {
                            resp.extend_from_slice(&0i16.to_be_bytes()); // error_code
                            resp.extend_from_slice(&pid.to_be_bytes()); // partition_id
                            let leader = st.leaders.get(&pid).copied().unwrap_or(1);
                            resp.extend_from_slice(&leader.to_be_bytes());
                            resp.extend_from_slice(&1i32.to_be_bytes());
                            resp.extend_from_slice(&1i32.to_be_bytes()); // replicas = [1]
                            resp.extend_from_slice(&1i32.to_be_bytes());
                            resp.extend_from_slice(&1i32.to_be_bytes()); // isr = [1]
                        }
                    }
                }
            }
            // ListOffsets (2, v1)
            2 => {
                if !authenticated {
                    return Ok(());
                }
                let _replica_id = read_i32(&req, &mut p);
                let topic_count = read_i32(&req, &mut p);
                let mut parsed = Vec::new();
                for _ in 0..topic_count {
                    let t = read_string(&req, &mut p);
                    let pcount = read_i32(&req, &mut p);
                    let mut ps = Vec::new();
                    for _ in 0..pcount {
                        let pid = read_i32(&req, &mut p);
                        let ts = read_i64(&req, &mut p);
                        ps.push((pid, ts));
                    }
                    parsed.push((t, ps));
                }

                let mut st = state.lock().unwrap();
                resp.extend_from_slice(&(parsed.len() as i32).to_be_bytes());
                for (t, ps) in parsed {
                    write_string(&mut resp, &t);
                    resp.extend_from_slice(&(ps.len() as i32).to_be_bytes());
                    for (pid, ts) in ps {
                        st.list_offset_requests.push((t.clone(), pid, ts));
                        resp.extend_from_slice(&pid.to_be_bytes());
                        if let Some(part) = st.partitions.get(&(t.clone(), pid)) {
                            let off = if ts == -2 {
                                part.earliest_offset
                            } else {
                                part.latest_offset
                            };
                            resp.extend_from_slice(&0i16.to_be_bytes());
                            resp.extend_from_slice(&0i64.to_be_bytes()); // timestamp
                            resp.extend_from_slice(&off.to_be_bytes());
                        } else {
                            resp.extend_from_slice(&3i16.to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                        }
                    }
                }
            }
            // Fetch (1, v4)
            1 => {
                if !authenticated {
                    return Ok(());
                }
                let _replica_id = read_i32(&req, &mut p);
                let _max_wait_ms = read_i32(&req, &mut p);
                let _min_bytes = read_i32(&req, &mut p);
                let mut room = read_i32(&req, &mut p) as usize;
                let mut first_answer = true;
                let _isolation = req[p];
                p += 1;
                let topic_count = read_i32(&req, &mut p);
                let mut parsed = Vec::new();
                for _ in 0..topic_count {
                    let t = read_string(&req, &mut p);
                    let pcount = read_i32(&req, &mut p);
                    let mut ps = Vec::new();
                    for _ in 0..pcount {
                        let pid = read_i32(&req, &mut p);
                        let fetch_offset = read_i64(&req, &mut p);
                        let max_b = read_i32(&req, &mut p) as usize;
                        ps.push((pid, fetch_offset, max_b));
                    }
                    parsed.push((t, ps));
                }

                let fetch_delay = state.lock().unwrap().fetch_delay;
                if let Some(delay) = fetch_delay {
                    tokio::time::sleep(delay).await;
                }

                let fault = {
                    let mut st = state.lock().unwrap();
                    let asked: Vec<i32> = parsed.iter().flat_map(|(_, ps)| ps.iter().map(|p| p.0)).collect();
                    // The first partition with data gets its first batch whole.
                    let first = parsed
                        .iter()
                        .flat_map(|(t, ps)| ps.iter().map(move |p| (t.clone(), p.0, p.1)))
                        .find(|(t, pid, offset)| {
                            st.partitions
                                .get(&(t.clone(), *pid))
                                .is_some_and(|part| part.batches.iter().any(|b| b.next_offset > *offset))
                        });
                    st.fetches.push(asked);
                    let fault = first.and_then(|(_, pid, _)| st.fetch_faults.get(&pid).map(|f| f.0));
                    st.down |= fault == Some(FetchFault::BrokerDies);
                    fault
                };
                match fault {
                    Some(FetchFault::FrameTooLarge) => {
                        stream.write_all(&(64 * 1024 * 1024 + 1i32).to_be_bytes()).await?;
                        stream.flush().await?;
                        return Ok(());
                    }
                    Some(FetchFault::Reset | FetchFault::BrokerDies) => return Ok(()),
                    Some(FetchFault::Stall) => {
                        // Until the client gives up.
                        let _ = stream.read_exact(&mut len_buf).await;
                        return Ok(());
                    }
                    None => {}
                }

                let mut st = state.lock().unwrap();
                resp.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
                resp.extend_from_slice(&(parsed.len() as i32).to_be_bytes());
                for (t, ps) in parsed {
                    write_string(&mut resp, &t);
                    resp.extend_from_slice(&(ps.len() as i32).to_be_bytes());
                    for (pid, fetch_offset, max_b) in ps {
                        st.fetch_requests.push((t.clone(), pid, fetch_offset));
                        resp.extend_from_slice(&pid.to_be_bytes());
                        if let Some(forced_err) = st.fetch_error_code {
                            resp.extend_from_slice(&forced_err.to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&(-1i32).to_be_bytes());
                            resp.extend_from_slice(&(-1i32).to_be_bytes());
                        } else if let Some(part) = st.partitions.get(&(t.clone(), pid)) {
                            resp.extend_from_slice(&0i16.to_be_bytes()); // error_code
                            resp.extend_from_slice(&part.latest_offset.to_be_bytes()); // hwm
                            resp.extend_from_slice(&part.latest_offset.to_be_bytes()); // lso
                            resp.extend_from_slice(&(-1i32).to_be_bytes()); // aborted_transactions = null

                            let mut payload = Vec::new();
                            let mut first_batch = 0;
                            for b in &part.batches {
                                if b.next_offset > fetch_offset {
                                    payload.extend_from_slice(&b.encoded);
                                    if first_batch == 0 {
                                        first_batch = payload.len();
                                    }
                                }
                            }
                            if st.enforce_fetch_limits && !payload.is_empty() {
                                let whole = if first_answer { first_batch } else { 0 };
                                payload.truncate(max_b.min(room).max(whole));
                                first_answer = false;
                                room = room.saturating_sub(payload.len());
                            }
                            if let Some((_, cut_to)) = st.fetch_faults.get(&pid) {
                                payload.truncate(*cut_to);
                            }
                            if payload.is_empty() {
                                resp.extend_from_slice(&0i32.to_be_bytes());
                            } else {
                                write_bytes(&mut resp, &payload);
                            }
                        } else {
                            resp.extend_from_slice(&3i16.to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&(-1i32).to_be_bytes());
                            resp.extend_from_slice(&(-1i32).to_be_bytes());
                        }
                    }
                }
            }
            _ => return Ok(()),
        }

        let resp_len = (resp.len() as i32).to_be_bytes();
        stream.write_all(&resp_len).await?;
        stream.write_all(&resp).await?;
        stream.flush().await?;
    }
}

fn read_i16(b: &[u8], p: &mut usize) -> i16 {
    let v = i16::from_be_bytes([b[*p], b[*p + 1]]);
    *p += 2;
    v
}
fn read_i32(b: &[u8], p: &mut usize) -> i32 {
    let v = i32::from_be_bytes([b[*p], b[*p + 1], b[*p + 2], b[*p + 3]]);
    *p += 4;
    v
}
fn read_i64(b: &[u8], p: &mut usize) -> i64 {
    let v = i64::from_be_bytes(b[*p..*p + 8].try_into().unwrap());
    *p += 8;
    v
}
fn read_string(b: &[u8], p: &mut usize) -> String {
    let n = read_i16(b, p) as usize;
    let s = String::from_utf8(b[*p..*p + n].to_vec()).unwrap();
    *p += n;
    s
}
fn read_nullable_string(b: &[u8], p: &mut usize) -> Option<String> {
    let n = read_i16(b, p);
    if n < 0 {
        return None;
    }
    let s = String::from_utf8(b[*p..*p + n as usize].to_vec()).unwrap();
    *p += n as usize;
    Some(s)
}
fn read_bytes(b: &[u8], p: &mut usize) -> Vec<u8> {
    let n = read_i32(b, p);
    if n <= 0 {
        return Vec::new();
    }
    let v = b[*p..*p + n as usize].to_vec();
    *p += n as usize;
    v
}
fn write_string(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as i16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn write_nullable_string(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => write_string(out, v),
        None => out.extend_from_slice(&(-1i16).to_be_bytes()),
    }
}
fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
    out.extend_from_slice(bytes);
}

// ============================================================================
// Controllable Test BatchSink (Happy Path + Backpressure Injection)
// ============================================================================

struct RecordingSink {
    events: Mutex<Vec<KafkaBatchEvent>>,
    fail_backpressure_remaining: AtomicUsize,
}

impl RecordingSink {
    fn new(backpressure_failures: usize) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail_backpressure_remaining: AtomicUsize::new(backpressure_failures),
        }
    }

    fn events(&self) -> Vec<KafkaBatchEvent> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl BatchSink for RecordingSink {
    async fn emit_batch(&self, batch: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
        let prev = self.fail_backpressure_remaining.load(Ordering::SeqCst);
        if prev > 0
            && self
                .fail_backpressure_remaining
                .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(SinkError::Backpressure {
                retry_after: Some(Duration::from_millis(5)),
            });
        }
        self.events.lock().unwrap().extend(batch);
        Ok(())
    }
}

// ============================================================================
// Test 1: Standard Kafka Consume (Uncompressed + Gzip) + Headers + Checkpoints
// ============================================================================

#[tokio::test]
async fn standard_kafka_consume_gzip_and_uncompressed_advances_checkpoint_after_sink_ok() {
    let mut state = MockBrokerState::new(MockSaslAuth::Plain {
        username: "nano-ingest".into(),
        password: "kafka-password-secret".into(),
    });
    state.append_batch(
        "siem-logs",
        0,
        10,
        1_700_000_000_000,
        &[
            RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: Some(b"host-1".to_vec()),
                value: br#"{"event":"ssh_login","user":"alice"}"#.to_vec(),
                headers: vec![("source_type".into(), b"linux_auth".to_vec())],
            },
            RecordInput {
                offset_delta: 1,
                timestamp_delta: 100,
                key: None,
                value: br#"{"event":"sudo","user":"bob"}"#.to_vec(),
                headers: vec![("tenant".into(), b"prod".to_vec())],
            },
        ],
        Compression::None,
    );
    state.append_batch(
        "siem-logs",
        0,
        12,
        1_700_000_001_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 50,
            key: Some(b"host-2".to_vec()),
            value: br#"{"event":"gzip_event","ok":true}"#.to_vec(),
            headers: vec![("encoding".into(), b"gzip".to_vec())],
        }],
        Compression::Gzip,
    );

    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["siem-logs"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "PLAIN",
            "sasl_username": "nano-ingest",
            "sasl_password": "kafka-password-secret",
            "tls_enabled": false
        })),
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;

    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(cfg, checkpoints.clone(), sink.clone()).unwrap();

    driver.discover_and_init().await.unwrap();
    // No checkpoint persisted yet before first successful sink emit.
    assert_eq!(checkpoints.get_sync(source_id, "siem-logs:0"), None);

    let outcome = driver.poll_once().await.unwrap();
    assert_eq!(outcome.records_fetched, 3);
    assert_eq!(outcome.events_emitted, 3);
    assert_eq!(outcome.backpressure, None);

    // Durable checkpoint MUST advance to last_offset + 1 (12 + 1 = 13) AFTER sink Ok(()).
    assert_eq!(checkpoints.get_sync(source_id, "siem-logs:0"), Some(13));

    let events = sink.events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].offset, 10);
    assert_eq!(events[0].headers, vec![("source_type".into(), b"linux_auth".to_vec())]);
    assert_eq!(events[1].offset, 11);
    assert_eq!(events[2].offset, 12);
    assert_eq!(events[2].message, r#"{"event":"gzip_event","ok":true}"#);
    assert_eq!(events[2].headers, vec![("encoding".into(), b"gzip".to_vec())]);

    // Second poll fetches from offset 13 and receives 0 new records.
    let outcome2 = driver.poll_once().await.unwrap();
    assert_eq!(outcome2.records_fetched, 0);
    let fetches = broker.state.lock().unwrap().fetch_requests.clone();
    assert_eq!(fetches, vec![
        ("siem-logs".to_string(), 0, 10),
        ("siem-logs".to_string(), 0, 13),
    ]);
}

// ============================================================================
// Test 2: Backpressure Retries Exact Same Offset Without Advancing Checkpoint
// ============================================================================

#[tokio::test]
async fn sink_backpressure_does_not_advance_checkpoint_and_retries_exact_same_offset() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_batch(
        "bp-topic",
        0,
        50,
        1_700_000_000_000,
        &[
            RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: None,
                value: b"evt-50".to_vec(),
                headers: Vec::new(),
            },
            RecordInput {
                offset_delta: 1,
                timestamp_delta: 10,
                key: None,
                value: b"evt-51".to_vec(),
                headers: Vec::new(),
            },
        ],
        Compression::Gzip,
    );

    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["bp-topic"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;

    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    // Inject 1 backpressure failure before succeeding!
    let sink = Arc::new(RecordingSink::new(1));
    let mut driver = KafkaPullDriver::new(cfg, checkpoints.clone(), sink.clone()).unwrap();

    driver.discover_and_init().await.unwrap();

    // Poll 1: sink returns Backpressure -> checkpoint MUST stay None, 0 emitted.
    let out1 = driver.poll_once().await.unwrap();
    assert!(out1.backpressure.is_some());
    assert_eq!(out1.events_emitted, 0);
    assert_eq!(checkpoints.get_sync(source_id, "bp-topic:0"), None);
    assert!(sink.events().is_empty());

    // Poll 2: driver re-fetches exact same offset 50 -> sink returns Ok -> checkpoint advances to 52!
    let out2 = driver.poll_once().await.unwrap();
    assert_eq!(out2.backpressure, None);
    assert_eq!(out2.events_emitted, 2);
    assert_eq!(checkpoints.get_sync(source_id, "bp-topic:0"), Some(52));
    assert_eq!(sink.events().len(), 2);

    let fetches = broker.state.lock().unwrap().fetch_requests.clone();
    assert_eq!(
        fetches,
        vec![
            ("bp-topic".to_string(), 0, 50),
            ("bp-topic".to_string(), 0, 50),
        ],
        "driver MUST re-fetch exact same offset 50 after Backpressure"
    );
}

// ============================================================================
// Test 3: Azure Event Hubs Mode (TLS + $ConnectionString PLAIN + Batch Splitting
//         + >10,000 Cap Truncation Marker + Point-Forward Latest + SSRF Refusal)
// ============================================================================

#[tokio::test]
async fn azure_event_hubs_tls_plain_splitting_truncation_point_forward_and_ssrf() {
    let source_id = Uuid::new_v4();

    // 3a. SSRF refusal for non-Azure hosts without allowlist.
    let ssrf_err = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
        source_id,
        &json!({ "event_hub_name": "insights-logs" }),
        Some(&json!({
            "connection_string": "Endpoint=sb://metadata.internal/;SharedAccessKeyName=k;SharedAccessKey=v"
        })),
        None,
    )
    .unwrap_err();
    assert!(ssrf_err.to_string().contains("not an Azure Event Hubs endpoint"));

    // Start TLS mock broker with historical records 0..100 already in the hub
    // to verify point-forward `latest` skips historical backlog and persists checkpoint 100!
    let conn_str_template = |port: u16| {
        format!(
            "Endpoint=sb://127.0.0.1:{port}/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=dGVzdC1zZWNyZXQta2V5"
        )
    };

    // We need the bound port first, so create state with placeholder and update auth after bind.
    let mut initial = MockBrokerState::new(MockSaslAuth::Plain {
        username: "$ConnectionString".into(),
        password: String::new(),
    });
    initial.add_partition("insights-logs", 0, 0, 100);
    let broker = start_mock_broker(initial, true).await;
    let conn_str = conn_str_template(broker.port);
    broker.state.lock().unwrap().auth = MockSaslAuth::Plain {
        username: "$ConnectionString".into(),
        password: conn_str.clone(),
    };

    // Allowlist 127.0.0.1 explicitly for this local emulator test, with rcgen CA PEM.
    let cfg = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
        source_id,
        &json!({
            "event_hub_name": "insights-logs",
            "consumer_group": "$Default",
            "start_position": "latest"
        }),
        Some(&json!({
            "connection_string": conn_str,
            "tls_ca_cert": broker.ca_pem.as_ref().unwrap()
        })),
        Some("127.0.0.1"),
    )
    .unwrap();

    assert!(cfg.tls_enabled);
    assert!(cfg.split_azure_records);
    assert!(cfg.persist_initial_checkpoint);
    assert!(!format!("{cfg:?}").contains("dGVzdC1zZWNyZXQta2V5"));

    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(cfg, checkpoints.clone(), sink.clone()).unwrap();

    // Point-forward initialization: queries ListOffsets(-1 = latest) -> 100 and persists immediately!
    driver.discover_and_init().await.unwrap();
    assert_eq!(checkpoints.get_sync(source_id, "insights-logs:0"), Some(100));
    assert_eq!(broker.state.lock().unwrap().auth_success_count, 1);
    assert_eq!(
        broker.state.lock().unwrap().list_offset_requests,
        vec![("insights-logs".to_string(), 0, -1)]
    );

    // Append two new Azure Monitor messages at offsets 100 and 101:
    //  - offset 100: normal {"records":[{...},{...}]} envelope (2 records)
    //  - offset 101: oversized {"records":[...]} with 10,003 records -> capped to 10,000 + 1 truncation marker!
    let normal_batch = json!({
        "records": [
            {"category": "SignInLogs", "user": "alice@contoso.com"},
            {"category": "AuditLogs", "user": "bob@contoso.com"}
        ]
    })
    .to_string();
    let oversized_records: Vec<Value> = (0..10_003).map(|i| json!({"seq": i})).collect();
    let oversized_batch = json!({ "records": oversized_records }).to_string();

    broker.state.lock().unwrap().append_batch(
        "insights-logs",
        0,
        100,
        1_700_000_010_000,
        &[
            RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: None,
                value: normal_batch.into_bytes(),
                headers: vec![
                    ("x-opt-enqueued-time".into(), b"123".to_vec()),
                    ("category".into(), b"SignInLogs".to_vec()),
                ],
            },
            RecordInput {
                offset_delta: 1,
                timestamp_delta: 5,
                key: None,
                value: oversized_batch.into_bytes(),
                headers: Vec::new(),
            },
        ],
        Compression::Gzip,
    );

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.records_fetched, 2);
    // 2 records from offset 100 + 10,000 kept + 1 truncation marker from offset 101 = 10,003 events
    assert_eq!(out.events_emitted, 2 + AZURE_RECORDS_CAP + 1);
    assert_eq!(checkpoints.get_sync(source_id, "insights-logs:0"), Some(102));

    let events = sink.events();
    assert_eq!(events.len(), 2 + AZURE_RECORDS_CAP + 1);
    assert_eq!(events[0].event_hub_name.as_deref(), Some("insights-logs"));
    assert!(events[0].message.contains("alice@contoso.com"));
    assert!(events[1].message.contains("bob@contoso.com"));
    // Pull P0-1: Azure batch split MUST preserve outer envelope headers/properties on every
    // exploded record so KafkaHecBatchSink + CloudPullRouter can evaluate `properties.*` rules.
    let expected_hdrs = vec![
        ("x-opt-enqueued-time".to_string(), b"123".to_vec()),
        ("category".to_string(), b"SignInLogs".to_vec()),
    ];
    assert_eq!(events[0].headers, expected_hdrs);
    assert_eq!(events[1].headers, expected_hdrs);

    let last = events.last().unwrap();
    assert!(last.is_truncation_marker);
    let marker: Value = serde_json::from_str(&last.message).unwrap();
    assert_eq!(marker["nano_pull_error"], "azure_records_truncated");
    assert_eq!(marker["records_total"], 10_003);
    assert_eq!(marker["records_kept"], AZURE_RECORDS_CAP);
}

// ============================================================================
// Test 4: Full SCRAM-SHA-256 Challenge-Response Handshake Against Mock Broker
// ============================================================================

#[tokio::test]
async fn scram_sha256_full_handshake_succeeds_and_rejects_bad_password() {
    let mut state = MockBrokerState::new(MockSaslAuth::ScramSha256 {
        username: "scram-user".into(),
        password: "correct-horse-battery-staple".into(),
    });
    state.append_batch(
        "scram-events",
        0,
        0,
        1_700_000_020_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: br#"{"auth":"scram256_verified"}"#.to_vec(),
            headers: Vec::new(),
        }],
        Compression::None,
    );

    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();

    // 4a. Valid SCRAM-SHA-256 credentials complete full 2-round RFC 5802 handshake and consume records.
    let mut good_cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["scram-events"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "SCRAM-SHA-256",
            "sasl_username": "scram-user",
            "sasl_password": "correct-horse-battery-staple",
            "tls_enabled": false
        })),
    )
    .unwrap();
    good_cfg.allow_loopback_for_tests = true;

    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(good_cfg, checkpoints.clone(), sink.clone()).unwrap();
    driver.discover_and_init().await.unwrap();
    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.events_emitted, 1);
    assert_eq!(sink.events()[0].message, r#"{"auth":"scram256_verified"}"#);
    assert_eq!(checkpoints.get_sync(source_id, "scram-events:0"), Some(1));
    assert_eq!(broker.state.lock().unwrap().auth_success_count, 1);

    // 4b. Wrong password MUST fail SCRAM verification and never leak the password in the error!
    let mut bad_cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["scram-events"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "SCRAM-SHA-256",
            "sasl_username": "scram-user",
            "sasl_password": "wrong-super-secret-password",
            "tls_enabled": false
        })),
    )
    .unwrap();
    bad_cfg.allow_loopback_for_tests = true;

    let mut bad_driver =
        KafkaPullDriver::new(bad_cfg, Arc::new(MemoryCheckpointStore::new()), sink).unwrap();
    let err = bad_driver.discover_and_init().await.unwrap_err();
    assert!(!err.to_string().contains("wrong-super-secret-password"));
}

// ============================================================================
// Test 5: Azure Entra Client-Credentials & IMDS Caching + OAUTHBEARER Wire Flow
// ============================================================================

#[tokio::test]
async fn azure_entra_client_credentials_imds_caching_and_oauthbearer_consume() {
    let token_hits = Arc::new(AtomicUsize::new(0));
    let imds_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_bg = token_hits.clone();
    let imds_hits_bg = imds_hits.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = listener.local_addr().unwrap().port();
    let (http_stop_tx, mut http_stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = http_stop_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let th = token_hits_bg.clone();
                    let ih = imds_hits_bg.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let th = th.clone();
                            let ih = ih.clone();
                            async move {
                                let path = req.uri().path().to_string();
                                let query = req.uri().query().unwrap_or("").to_string();
                                let has_metadata_hdr = req
                                    .headers()
                                    .get("metadata")
                                    .and_then(|v| v.to_str().ok())
                                    == Some("true");
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .unwrap()
                                    .to_bytes();
                                let body_str = String::from_utf8_lossy(&body_bytes);

                                let json_body = if path == "/tenant-123/oauth2/v2.0/token" {
                                    assert!(body_str.contains("grant_type=client_credentials"));
                                    assert!(body_str.contains("client_id=cid-1"));
                                    assert!(body_str.contains("client_secret=csec-1"));
                                    assert!(body_str.contains("scope=https%3A%2F%2Facme.servicebus.windows.net%2F.default"));
                                    let n = th.fetch_add(1, Ordering::SeqCst) + 1;
                                    json!({
                                        "access_token": format!("entra-jwt-token-{n}"),
                                        "expires_in": 3600
                                    })
                                    .to_string()
                                } else if path == "/metadata/identity/oauth2/token" {
                                    assert!(has_metadata_hdr, "IMDS request MUST send Metadata: true");
                                    assert!(query.contains("api-version=2018-02-01"));
                                    assert!(query.contains("resource=https%3A%2F%2Facme.servicebus.windows.net%2F"));
                                    ih.fetch_add(1, Ordering::SeqCst);
                                    // IMDS returns expires_in as a JSON string!
                                    json!({
                                        "access_token": "imds-jwt-token-1",
                                        "expires_in": "3599"
                                    })
                                    .to_string()
                                } else {
                                    return Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                };

                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("Content-Type", "application/json")
                                    .body(Full::new(Bytes::from(json_body)))
                                    .unwrap())
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    let base_url = format!("http://127.0.0.1:{http_port}");

    // 5a. Entra client_credentials fetches once and serves subsequent call from cache!
    let entra_provider = Arc::new(
        AzureEntraTokenProvider::client_credentials_with_authority(
            "tenant-123",
            "cid-1",
            "csec-1",
            "acme.servicebus.windows.net",
            &base_url,
        )
        .unwrap(),
    );
    let t1 = entra_provider.fetch_token().await.unwrap();
    let t2 = entra_provider.fetch_token().await.unwrap();
    assert_eq!(t1.expose(), "entra-jwt-token-1");
    assert_eq!(t2.expose(), "entra-jwt-token-1");
    assert_eq!(token_hits.load(Ordering::SeqCst), 1, "second fetch must hit cache");

    // 5b. Azure IMDS sends `Metadata: true`, parses string `expires_in`, and caches!
    let imds_provider = AzureEntraTokenProvider::managed_identity_with_endpoint(
        "acme.servicebus.windows.net",
        None,
        &base_url,
    )
    .unwrap();
    let m1 = imds_provider.fetch_token().await.unwrap();
    let m2 = imds_provider.fetch_token().await.unwrap();
    assert_eq!(m1.expose(), "imds-jwt-token-1");
    assert_eq!(m2.expose(), "imds-jwt-token-1");
    assert_eq!(imds_hits.load(Ordering::SeqCst), 1, "IMDS token must be cached");

    // 5c. Wire OAUTHBEARER end-to-end against mock Kafka broker!
    let mut state = MockBrokerState::new(MockSaslAuth::OAuthBearer {
        expected_token: "entra-jwt-token-1".into(),
    });
    state.append_batch(
        "eh-oauth",
        0,
        7,
        1_700_000_030_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: br#"{"oauth":"ok"}"#.to_vec(),
            headers: Vec::new(),
        }],
        Compression::None,
    );
    let broker = start_mock_broker(state, false).await;

    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["eh-oauth"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;
    cfg.sasl = SaslConfig::OAuthBearer {
        provider: entra_provider.clone(),
        extensions: Vec::new(),
    };

    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(cfg.clone(), checkpoints.clone(), sink.clone()).unwrap();
    driver.discover_and_init().await.unwrap();
    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.events_emitted, 1);
    assert_eq!(checkpoints.get_sync(source_id, "eh-oauth:0"), Some(8));
    assert_eq!(broker.state.lock().unwrap().auth_success_count, 1);

    // 5d. Pull P2-3: When broker rejects a revoked/stale cached token, SaslAuthenticate
    // automatically calls `provider.invalidate()` so the next connect fetches a fresh token!
    broker.state.lock().unwrap().auth = MockSaslAuth::OAuthBearer {
        expected_token: "entra-jwt-token-2".into(),
    };
    let mut driver_stale = KafkaPullDriver::new(cfg.clone(), checkpoints.clone(), sink.clone()).unwrap();
    assert!(
        driver_stale.discover_and_init().await.is_err(),
        "cached revoked token entra-jwt-token-1 must fail auth and trigger invalidate()"
    );
    let mut driver_fresh = KafkaPullDriver::new(cfg, checkpoints, sink).unwrap();
    driver_fresh.discover_and_init().await.unwrap();
    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        2,
        "invalidate() must force immediate refresh on next auth attempt"
    );
    assert_eq!(broker.state.lock().unwrap().auth_success_count, 2);

    let _ = http_stop_tx.send(true);
}

// ============================================================================
// Test 6: Metadata-Redirect SSRF Refusal & Crash-Restart Checkpoint Resume
// ============================================================================

#[tokio::test]
async fn azure_metadata_redirect_ssrf_is_refused_and_restart_resumes_from_checkpoint() {
    // 6a. Metadata advertising a non-Azure host MUST be rejected by Event Hubs driver!
    let mut bad_meta = MockBrokerState::new(MockSaslAuth::Plain {
        username: "$ConnectionString".into(),
        password: String::new(),
    });
    bad_meta.advertised_host = "169.254.169.254".into();
    bad_meta.add_partition("insights-logs", 0, 0, 10);
    let evil_broker = start_mock_broker(bad_meta, true).await;
    let conn_str = format!(
        "Endpoint=sb://127.0.0.1:{}/;SharedAccessKeyName=Root;SharedAccessKey=secret",
        evil_broker.port
    );
    evil_broker.state.lock().unwrap().auth = MockSaslAuth::Plain {
        username: "$ConnectionString".into(),
        password: conn_str.clone(),
    };

    let eh_cfg = KafkaPullConfig::from_azure_event_hubs_source_with_allowlist(
        Uuid::new_v4(),
        &json!({ "event_hub_name": "insights-logs" }),
        Some(&json!({
            "connection_string": conn_str,
            "tls_ca_cert": evil_broker.ca_pem.as_ref().unwrap()
        })),
        Some("127.0.0.1"),
    )
    .unwrap();
    let mut eh_driver = KafkaPullDriver::new(
        eh_cfg,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    let err = eh_driver.discover_and_init().await.unwrap_err();
    assert!(
        err.to_string().contains("disallowed non-Azure Event Hubs broker host"),
        "unexpected error: {err}"
    );

    // 6b. Fresh driver instance restarts and resumes strictly from persisted checkpoint.
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_batch(
        "resume-topic",
        0,
        0,
        1_700_000_040_000,
        &[
            RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: None,
                value: b"evt-0".to_vec(),
                headers: Vec::new(),
            },
            RecordInput {
                offset_delta: 1,
                timestamp_delta: 1,
                key: None,
                value: b"evt-1".to_vec(),
                headers: Vec::new(),
            },
        ],
        Compression::None,
    );
    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["resume-topic"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;
    let checkpoints = Arc::new(MemoryCheckpointStore::new());
    let sink1 = Arc::new(RecordingSink::new(0));
    let mut driver1 = KafkaPullDriver::new(cfg.clone(), checkpoints.clone(), sink1.clone()).unwrap();
    driver1.discover_and_init().await.unwrap();
    assert_eq!(driver1.poll_once().await.unwrap().events_emitted, 2);
    assert_eq!(checkpoints.get_sync(source_id, "resume-topic:0"), Some(2));
    drop(driver1);

    // Append offset 2 while consumer is "crashed".
    broker.state.lock().unwrap().append_batch(
        "resume-topic",
        0,
        2,
        1_700_000_041_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: b"evt-2".to_vec(),
            headers: Vec::new(),
        }],
        Compression::None,
    );

    // Restarted driver resumes from checkpoint 2 without re-emitting 0 or 1.
    let sink2 = Arc::new(RecordingSink::new(0));
    let mut driver2 = KafkaPullDriver::new(cfg, checkpoints.clone(), sink2.clone()).unwrap();
    driver2.discover_and_init().await.unwrap();
    assert_eq!(driver2.poll_once().await.unwrap().events_emitted, 1);
    assert_eq!(sink2.events().len(), 1);
    assert_eq!(sink2.events()[0].offset, 2);
    assert_eq!(sink2.events()[0].message, "evt-2");
    assert_eq!(checkpoints.get_sync(source_id, "resume-topic:0"), Some(3));
}

// ============================================================================
// Test 7: Pull P0-2 — SaslHandshake v0 Raw-SASL (PLAIN + Multi-Round SCRAM)
//         & Kafka 4.0+ Metadata v4 (allow_auto_topic_creation = false) + v1 Fallback
// ============================================================================

#[tokio::test]
async fn sasl_v0_raw_framing_and_metadata_v4_negotiation_and_v1_fallback() {
    // 7a. Kafka 4.0+ Metadata v4 (min=4, max=12) + SaslHandshake v0 (no key 36) with PLAIN.
    let mut state_v4_plain = MockBrokerState::new(MockSaslAuth::Plain {
        username: "k4-user".into(),
        password: "k4-password".into(),
    });
    state_v4_plain.sasl_v0_raw = true;
    state_v4_plain.metadata_min_version = 4;
    state_v4_plain.metadata_max_version = 12;
    state_v4_plain.append_batch(
        "k4-topic",
        0,
        0,
        1_700_000_050_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: br#"{"kafka":"4.0-plain-v0"}"#.to_vec(),
            headers: Vec::new(),
        }],
        Compression::Zstd,
    );
    let broker_v4_plain = start_mock_broker(state_v4_plain, false).await;

    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker_v4_plain.port),
            "topics": ["k4-topic"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "PLAIN",
            "sasl_username": "k4-user",
            "sasl_password": "k4-password",
            "tls_enabled": false
        })),
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;

    let cp = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(cfg, cp.clone(), sink.clone()).unwrap();
    driver.discover_and_init().await.unwrap();
    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.events_emitted, 1);
    assert_eq!(sink.events()[0].message, r#"{"kafka":"4.0-plain-v0"}"#);
    {
        let st = broker_v4_plain.state.lock().unwrap();
        assert_eq!(st.observed_sasl_handshake_versions, vec![0]);
        assert_eq!(st.observed_raw_sasl_rounds, 1);
        assert_eq!(st.observed_metadata_versions, vec![4]);
        assert_eq!(st.observed_allow_auto_topic_creation, vec![false]);
    }

    // 7b. SaslHandshake v0 raw-SASL multi-round SCRAM-SHA-256 + Metadata v4!
    let mut state_v4_scram = MockBrokerState::new(MockSaslAuth::ScramSha256 {
        username: "scram-raw".into(),
        password: "raw-scram-password".into(),
    });
    state_v4_scram.sasl_v0_raw = true;
    state_v4_scram.metadata_min_version = 4;
    state_v4_scram.metadata_max_version = 12;
    state_v4_scram.append_batch(
        "k4-scram",
        0,
        5,
        1_700_000_055_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: br#"{"kafka":"4.0-scram-v0"}"#.to_vec(),
            headers: Vec::new(),
        }],
        Compression::Lz4,
    );
    let broker_v4_scram = start_mock_broker(state_v4_scram, false).await;

    let mut cfg_scram = KafkaPullConfig::from_kafka_source(
        Uuid::new_v4(),
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker_v4_scram.port),
            "topics": ["k4-scram"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "SCRAM-SHA-256",
            "sasl_username": "scram-raw",
            "sasl_password": "raw-scram-password",
            "tls_enabled": false
        })),
    )
    .unwrap();
    cfg_scram.allow_loopback_for_tests = true;

    let sink_scram = Arc::new(RecordingSink::new(0));
    let mut driver_scram = KafkaPullDriver::new(
        cfg_scram,
        Arc::new(MemoryCheckpointStore::new()),
        sink_scram.clone(),
    )
    .unwrap();
    driver_scram.discover_and_init().await.unwrap();
    let out_scram = driver_scram.poll_once().await.unwrap();
    assert_eq!(out_scram.events_emitted, 1);
    assert_eq!(sink_scram.events()[0].message, r#"{"kafka":"4.0-scram-v0"}"#);
    {
        let st = broker_v4_scram.state.lock().unwrap();
        assert_eq!(st.observed_sasl_handshake_versions, vec![0]);
        assert_eq!(st.observed_raw_sasl_rounds, 2, "SCRAM requires 2 raw SASL rounds");
        assert_eq!(st.observed_metadata_versions, vec![4]);
        assert_eq!(st.observed_allow_auto_topic_creation, vec![false]);
    }

    // 7c. Legacy broker advertising SaslHandshake v1 + SaslAuthenticate v1 + Metadata v1 only.
    let mut state_v1 = MockBrokerState::new(MockSaslAuth::Plain {
        username: "legacy-u".into(),
        password: "legacy-p".into(),
    });
    state_v1.sasl_v0_raw = false;
    state_v1.metadata_min_version = 0;
    state_v1.metadata_max_version = 1;
    state_v1.add_partition("legacy-t", 0, 0, 0);
    let broker_v1 = start_mock_broker(state_v1, false).await;

    let mut cfg_v1 = KafkaPullConfig::from_kafka_source(
        Uuid::new_v4(),
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker_v1.port),
            "topics": ["legacy-t"],
            "auto_offset_reset": "earliest"
        }),
        Some(&json!({
            "sasl_mechanism": "PLAIN",
            "sasl_username": "legacy-u",
            "sasl_password": "legacy-p",
            "tls_enabled": false
        })),
    )
    .unwrap();
    cfg_v1.allow_loopback_for_tests = true;
    let mut driver_v1 = KafkaPullDriver::new(
        cfg_v1,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    driver_v1.discover_and_init().await.unwrap();
    {
        let st = broker_v1.state.lock().unwrap();
        assert_eq!(st.observed_sasl_handshake_versions, vec![1]);
        assert_eq!(st.observed_raw_sasl_rounds, 0);
        assert_eq!(st.observed_metadata_versions, vec![1]);
    }
}

// ============================================================================
// Test 8: Pull P0-3 — All 5 Compression Codecs (None/Gzip/Snappy/LZ4/Zstd) +
//         Per-Partition Error Isolation (Corrupt Partition Does Not Starve Sibling)
// ============================================================================

#[tokio::test]
async fn all_five_codecs_and_per_partition_decode_error_isolation() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.metadata_min_version = 4;
    state.metadata_max_version = 12;

    // Partition 0: corrupted CRC RecordBatch v2 (must be isolated!).
    let mut bad_batch = encode_record_batch_v2(
        0,
        1_700_000_060_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: b"corrupted".to_vec(),
            headers: Vec::new(),
        }],
        Compression::None,
    )
    .unwrap();
    let last = bad_batch.len() - 1;
    bad_batch[last] ^= 0xFF;
    state.append_raw_batch("multi-codec", 0, 0, 1, bad_batch);

    // Partition 1 on the SAME broker leader: valid batches across ALL 5 codecs!
    let codecs = [
        (Compression::None, "codec-none"),
        (Compression::Gzip, "codec-gzip"),
        (Compression::Snappy, "codec-snappy-xerial"),
        (Compression::Lz4, "codec-lz4-framed"),
        (Compression::Zstd, "codec-zstd"),
    ];
    for (idx, (codec, label)) in codecs.iter().enumerate() {
        let payload = format!("{{\"codec\":\"{label}\",\"pad\":\"{}\"}}", "abc123_".repeat(20));
        state.append_batch(
            "multi-codec",
            1,
            idx as i64,
            1_700_000_060_000 + idx as i64 * 100,
            &[RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: Some(label.as_bytes().to_vec()),
                value: payload.into_bytes(),
                headers: vec![("codec".into(), label.as_bytes().to_vec())],
            }],
            *codec,
        );
    }

    // Also append a RAW Snappy (non-Xerial) RecordBatch v2 at offset 5 on partition 1!
    let raw_snappy_uncompressed = encode_record_batch_v2(
        5,
        1_700_000_060_500,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: Some(b"codec-snappy-raw".to_vec()),
            value: br#"{"codec":"codec-snappy-raw","raw":true}"#.to_vec(),
            headers: vec![("codec".into(), b"codec-snappy-raw".to_vec())],
        }],
        Compression::None,
    )
    .unwrap();
    let raw_snappy_payload = snap::raw::Encoder::new()
        .compress_vec(&raw_snappy_uncompressed[61..])
        .unwrap();
    let mut raw_crc_region = raw_snappy_uncompressed[21..61].to_vec();
    // Set compression codec bits = 2 (Snappy) in attributes (first 2 bytes of CRC region).
    raw_crc_region[0] = 0;
    raw_crc_region[1] = 2;
    raw_crc_region.extend_from_slice(&raw_snappy_payload);
    let raw_crc = crc32c(&raw_crc_region);
    let raw_batch_len = (4 + 1 + 4 + raw_crc_region.len()) as i32;
    let mut raw_snappy_batch = Vec::with_capacity(12 + raw_batch_len as usize);
    raw_snappy_batch.extend_from_slice(&5i64.to_be_bytes());
    raw_snappy_batch.extend_from_slice(&raw_batch_len.to_be_bytes());
    raw_snappy_batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
    raw_snappy_batch.push(2); // magic = 2
    raw_snappy_batch.extend_from_slice(&raw_crc.to_be_bytes());
    raw_snappy_batch.extend_from_slice(&raw_crc_region);
    state.append_raw_batch("multi-codec", 1, 5, 6, raw_snappy_batch);

    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["multi-codec"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;

    let cp = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(cfg, cp.clone(), sink.clone()).unwrap();
    driver.discover_and_init().await.unwrap();

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.partition_decode_errors, 1, "partition 0 decode failure must be isolated");
    assert_eq!(
        out.events_emitted, 6,
        "sibling partition 1 must consume all 5 codecs (incl. Xerial + raw Snappy) without starvation"
    );
    assert_eq!(cp.get_sync(source_id, "multi-codec:0"), None, "corrupt partition offset must not advance");
    assert_eq!(cp.get_sync(source_id, "multi-codec:1"), Some(6), "healthy sibling partition must advance checkpoint");

    let events = sink.events();
    assert_eq!(events.len(), 6);
    let expected_labels = [
        "codec-none",
        "codec-gzip",
        "codec-snappy-xerial",
        "codec-lz4-framed",
        "codec-zstd",
        "codec-snappy-raw",
    ];
    for (ev, label) in events.iter().zip(expected_labels.iter()) {
        assert!(
            ev.message.contains(label),
            "expected `{label}` in `{}`",
            ev.message
        );
    }
}

// ============================================================================
// Test 9: Pull P0-6 — Standard Kafka Loopback & Metadata-Redirect SSRF Blocking
// ============================================================================

#[tokio::test]
async fn kafka_ssrf_blocks_loopback_by_default_and_metadata_redirect_to_imds() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.add_partition("ssrf-topic", 0, 0, 0);
    let broker = start_mock_broker(state, false).await;

    // 9a. Without `allow_loopback_for_tests`, dialing 127.0.0.1 MUST be rejected by SSRF policy!
    let cfg_no_loopback = KafkaPullConfig::from_kafka_source(
        Uuid::new_v4(),
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["ssrf-topic"]
        }),
        None,
    )
    .unwrap();
    assert!(!cfg_no_loopback.allow_loopback_for_tests);
    let mut driver_blocked = KafkaPullDriver::new(
        cfg_no_loopback,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    let err = driver_blocked.discover_and_init().await.unwrap_err();
    assert!(
        err.to_string().contains("loopback"),
        "expected loopback SSRF rejection, got: {err}"
    );

    // 9b. Metadata advertising 169.254.169.254 on standard Kafka MUST be rejected!
    let mut evil_meta = MockBrokerState::new(MockSaslAuth::None);
    evil_meta.advertised_host = "169.254.169.254".into();
    evil_meta.add_partition("ssrf-topic", 0, 0, 0);
    let evil_broker = start_mock_broker(evil_meta, false).await;

    let mut cfg_evil = KafkaPullConfig::from_kafka_source(
        Uuid::new_v4(),
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", evil_broker.port),
            "topics": ["ssrf-topic"]
        }),
        None,
    )
    .unwrap();
    cfg_evil.allow_loopback_for_tests = true;
    let mut driver_evil = KafkaPullDriver::new(
        cfg_evil,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    let err2 = driver_evil.discover_and_init().await.unwrap_err();
    assert!(
        err2.to_string().contains("169.254.169.254") || err2.to_string().contains("blocked"),
        "expected IMDS Metadata-redirect rejection, got: {err2}"
    );
}

// ============================================================================
// Test 10: Pull P0-7 — Instant Cancellation of In-Flight Broker Fetch
// ============================================================================

#[tokio::test]
async fn cancellable_poll_and_run_abort_inflight_fetch_immediately() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.fetch_delay = Some(Duration::from_secs(10));
    state.add_partition("slow-topic", 0, 0, 0);
    let broker = start_mock_broker(state, false).await;

    let mut cfg = KafkaPullConfig::from_kafka_source(
        Uuid::new_v4(),
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["slow-topic"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;

    let mut driver = KafkaPullDriver::new(
        cfg,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    driver.discover_and_init().await.unwrap();

    // Cancel an in-flight 10-second Fetch after 60ms and verify immediate return!
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let cancel_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = cancel_tx.send(true);
    });
    let started = std::time::Instant::now();
    let out = driver.poll_once_cancellable(&mut cancel_rx).await.unwrap();
    let elapsed = started.elapsed();
    let _ = cancel_task.await;
    assert_eq!(out.events_emitted, 0);
    assert!(
        elapsed < Duration::from_secs(2),
        "poll_once_cancellable took {:?}, expected immediate cancellation",
        elapsed
    );

    // Also verify driver.run(cancel_rx) cancels in-flight Fetch cleanly.
    let (run_tx, run_rx) = watch::channel(false);
    let stop_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = run_tx.send(true);
    });
    let run_started = std::time::Instant::now();
    driver.run(run_rx).await.unwrap();
    let run_elapsed = run_started.elapsed();
    let _ = stop_task.await;
    assert!(
        run_elapsed < Duration::from_secs(2),
        "driver.run() took {:?}, expected immediate cancellation",
        run_elapsed
    );
}

struct AlwaysAuthFailSink;

#[async_trait::async_trait]
impl BatchSink for AlwaysAuthFailSink {
    async fn emit_batch(&self, _events: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
        Err(SinkError::Auth("HTTP 401 unauthorized HEC token".into()))
    }
}

#[tokio::test]
async fn kafka_hec_401_across_five_restarts_with_working_broker_opens_hec_circuit() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_batch(
        "hec-auth-topic",
        0,
        0,
        1_700_000_000_000,
        &[RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: br#"{"event":"auth-test"}"#.to_vec(),
            headers: Vec::new(),
        }],
        Compression::None,
    );
    let broker = start_mock_broker(state, false).await;

    let source_id = Uuid::new_v4();
    let broker_key = kafka_broker_circuit_key(source_id);
    let hec_key = kafka_hec_circuit_key(source_id);
    let registry = nanosiem_core::system_health::global_auth_circuit_registry();

    // Simulate 5 consecutive supervisor restarts: each time Kafka connect + Metadata +
    // Fetch succeed cleanly, then downstream HEC rejects the batch with HTTP 401.
    for attempt in 1..=5u32 {
        let mut cfg = KafkaPullConfig::from_kafka_source(
            source_id,
            &json!({
                "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
                "topics": ["hec-auth-topic"],
                "auto_offset_reset": "earliest"
            }),
            None,
        )
        .unwrap();
        cfg.allow_loopback_for_tests = true;

        let mut driver = KafkaPullDriver::new(
            cfg,
            Arc::new(MemoryCheckpointStore::new()),
            Arc::new(AlwaysAuthFailSink),
        )
        .unwrap();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let err = driver
            .run(cancel_rx)
            .await
            .expect_err("HEC 401 must terminate driver with SinkError::Auth");
        assert!(matches!(err, KafkaPullError::Sink(SinkError::Auth(_))));

        let hec_snap = registry
            .snapshot_for(&hec_key)
            .expect(":hec circuit entry must be tracked");
        assert_eq!(
            hec_snap.consecutive_auth_failures, attempt,
            "working Kafka connect must NEVER reset :hec consecutive failure counter"
        );
        assert_eq!(hec_snap.last_status_code, Some(401));
        assert!(
            !registry.is_open(&broker_key),
            "broker circuit key must stay closed when only HEC auth fails"
        );
    }

    assert!(
        registry.is_open(&hec_key),
        "5 restarts with working Kafka connect + HEC 401 MUST open :hec circuit"
    );

    // Delivering a batch after HEC token recovery closes the :hec circuit cleanly.
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["hec-auth-topic"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;
    cfg.poll_idle_sleep = Duration::from_millis(10);

    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(
        cfg,
        Arc::new(MemoryCheckpointStore::new()),
        sink.clone(),
    )
    .unwrap();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let stop_sink = sink.clone();
    let stopper = tokio::spawn(async move {
        for _ in 0..100 {
            if !stop_sink.events.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = cancel_tx.send(true);
    });
    driver.run(cancel_rx).await.unwrap();
    let _ = stopper.await;

    assert!(
        !registry.is_open(&hec_key),
        "successful batch delivery must close :hec auth circuit"
    );
}

#[tokio::test]
async fn kafka_acl_error_code_29_triggers_broker_auth_failure_and_opens_circuit() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.add_partition("restricted-topic", 0, 0, 5);
    state.fetch_error_code = Some(ERR_TOPIC_AUTHORIZATION_FAILED); // error code 29
    let broker = start_mock_broker(state, false).await;

    let source_id = Uuid::new_v4();
    let broker_key = kafka_broker_circuit_key(source_id);
    let registry = nanosiem_core::system_health::global_auth_circuit_registry();

    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{}", broker.port),
            "topics": ["restricted-topic"],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;
    cfg.initial_backoff = Duration::from_millis(2);
    cfg.max_backoff = Duration::from_millis(5);

    let mut driver = KafkaPullDriver::new(
        cfg.clone(),
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    driver.discover_and_init().await.unwrap();

    // Direct poll_once must classify Fetch error code 29 as BrokerError (NOT silent Ok).
    let err = driver
        .poll_once()
        .await
        .expect_err("Kafka ACL error code 29 must fail poll_once as BrokerError");
    assert!(
        matches!(
            err,
            KafkaPullError::Wire(WireError::BrokerError {
                context: "Fetch",
                code: ERR_TOPIC_AUTHORIZATION_FAILED,
            })
        ),
        "unexpected error for ACL code 29: {err:?}"
    );

    // Running driver.run() across repeated Fetch ACL 29 denials must open broker circuit
    // (discover_and_init succeeding on Metadata MUST NOT reset consecutive auth failures).
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let watch_key = broker_key.clone();
    let stopper = tokio::spawn(async move {
        for _ in 0..300 {
            if registry.is_open(&watch_key) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = cancel_tx.send(true);
    });
    let mut run_driver = KafkaPullDriver::new(
        cfg,
        Arc::new(MemoryCheckpointStore::new()),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap();
    run_driver.run(cancel_rx).await.unwrap();
    let _ = stopper.await;

    let snap = registry
        .snapshot_for(&broker_key)
        .expect("broker circuit entry must exist after ACL 29 failures");
    assert!(
        snap.is_open,
        "repeated Kafka ACL error code 29 must open broker auth circuit: {snap:?}"
    );
    assert_eq!(snap.last_status_code, Some(403));
    assert!(snap.consecutive_auth_failures >= 5);
}

// ============================================================================
// Undecodable batches and the per-response decode budget (NAN-6315)
// ============================================================================

fn one_record(value: Vec<u8>) -> RecordInput {
    RecordInput {
        offset_delta: 0,
        timestamp_delta: 0,
        key: None,
        value,
        headers: Vec::new(),
    }
}

fn plain_config(source_id: Uuid, port: u16, topic: &str) -> KafkaPullConfig {
    let mut cfg = KafkaPullConfig::from_kafka_source(
        source_id,
        &json!({
            "bootstrap_servers": format!("127.0.0.1:{port}"),
            "topics": [topic],
            "auto_offset_reset": "earliest"
        }),
        None,
    )
    .unwrap();
    cfg.allow_loopback_for_tests = true;
    cfg
}

#[tokio::test]
async fn undecodable_batch_is_retried_then_skipped_and_counted() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_batch("t", 0, 0, 0, &[one_record(b"before".to_vec())], Compression::None);
    let mut bad =
        encode_record_batch_v2(1, 0, &[one_record(b"damaged".to_vec())], Compression::None).unwrap();
    *bad.last_mut().unwrap() ^= 0xFF;
    state.append_raw_batch("t", 0, 1, 2, bad);
    state.append_batch("t", 0, 2, 0, &[one_record(b"after".to_vec())], Compression::None);
    let broker = start_mock_broker(state, false).await;

    let source_id = Uuid::new_v4();
    let cp = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut driver = KafkaPullDriver::new(
        plain_config(source_id, broker.port, "t"),
        cp.clone(),
        sink.clone(),
    )
    .unwrap()
    .with_poison_max_attempts(3)
    .with_poison_retry_delay(Duration::ZERO);

    // The good batch in front is not held back by the bad one behind it.
    let out = driver.poll_once().await.unwrap();
    assert_eq!((out.events_emitted, out.partition_decode_errors), (1, 0));
    assert_eq!(cp.get_sync(source_id, "t:0"), Some(1));

    for _ in 0..2 {
        let out = driver.poll_once().await.unwrap();
        assert_eq!((out.partition_decode_errors, out.poison_batches_skipped), (1, 0));
        assert_eq!(cp.get_sync(source_id, "t:0"), Some(1), "still retrying");
    }
    let out = driver.poll_once().await.unwrap();
    assert_eq!((out.partition_decode_errors, out.poison_batches_skipped), (1, 1));
    assert_eq!(cp.get_sync(source_id, "t:0"), Some(2));

    let out = driver.poll_once().await.unwrap();
    assert_eq!(out.events_emitted, 1);
    let messages: Vec<String> = sink.events().iter().map(|e| e.message.clone()).collect();
    assert_eq!(messages, vec!["before", "after"]);
}

/// A batch that names compression codec 5, which does not exist yet.
fn unknown_codec_batch(offset: i64) -> Vec<u8> {
    let mut b =
        encode_record_batch_v2(offset, 0, &[one_record(b"good".to_vec())], Compression::None).unwrap();
    b[22] = 5;
    let crc = crc32c(&b[21..]);
    b[17..21].copy_from_slice(&crc.to_be_bytes());
    b
}

fn damaged_batch(offset: i64) -> Vec<u8> {
    let mut b =
        encode_record_batch_v2(offset, 0, &[one_record(b"damaged".to_vec())], Compression::None).unwrap();
    *b.last_mut().unwrap() ^= 0xFF;
    b
}

#[tokio::test]
async fn tries_for_a_damaged_batch_are_spread_over_time() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_raw_batch("t", 0, 0, 1, damaged_batch(0));
    let broker = start_mock_broker(state, false).await;
    let cp = Arc::new(MemoryCheckpointStore::new());
    let source_id = Uuid::new_v4();
    let mut driver = KafkaPullDriver::new(
        plain_config(source_id, broker.port, "t"),
        cp.clone(),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap()
    .with_poison_max_attempts(3)
    .with_poison_retry_delay(Duration::from_millis(150));

    let started = std::time::Instant::now();
    let (mut tries, mut polls) = (0, 0);
    while cp.get_sync(source_id, "t:0").is_none() {
        let out = driver.poll_once().await.unwrap();
        tries += out.partition_decode_errors;
        polls += 1;
        assert!(started.elapsed() < Duration::from_secs(20), "never skipped");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Waits of 150 ms and 300 ms between the three tries.
    assert!(started.elapsed() >= Duration::from_millis(450));
    assert_eq!(tries, 3);
    assert!(polls > 3, "polls in between do not count as tries");
}

#[tokio::test]
async fn a_batch_nano_cannot_read_is_never_skipped_and_does_not_block_others() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_raw_batch("t", 0, 0, 1, unknown_codec_batch(0));
    for offset in 0..30 {
        state.append_batch("t", 1, offset, 0, &[one_record(b"other".to_vec())], Compression::None);
    }
    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let cp = Arc::new(MemoryCheckpointStore::new());
    let mut driver = KafkaPullDriver::new(
        plain_config(source_id, broker.port, "t"),
        cp.clone(),
        Arc::new(RecordingSink::new(0)),
    )
    .unwrap()
    .with_poison_max_attempts(2)
    .with_poison_retry_delay(Duration::ZERO);

    for _ in 0..12 {
        let out = driver.poll_once().await.unwrap();
        assert_eq!((out.partition_decode_errors, out.poison_batches_skipped), (1, 0));
    }
    assert_eq!(cp.get_sync(source_id, "t:0"), None, "the partition waits");
    assert_eq!(cp.get_sync(source_id, "t:1"), Some(30), "the other one goes on");
}

/// Two partitions whose batches are both larger than the fetch limits: the
/// broker cuts the second one off. It must arrive whole, not be skipped.
#[tokio::test]
async fn a_cut_off_batch_is_fetched_again_with_more_room() {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.enforce_fetch_limits = true;
    for partition in 0..3 {
        let record = one_record(vec![b'a' + partition as u8; 300_000]);
        state.append_batch("t", partition, 0, 0, &[record], Compression::None);
    }
    let broker = start_mock_broker(state, false).await;
    let source_id = Uuid::new_v4();
    let cp = Arc::new(MemoryCheckpointStore::new());
    let sink = Arc::new(RecordingSink::new(0));
    let mut cfg = plain_config(source_id, broker.port, "t");
    cfg.partition_max_bytes = 1000;
    cfg.fetch_max_bytes = 5000;
    let mut driver = KafkaPullDriver::new(cfg, cp.clone(), sink.clone())
        .unwrap()
        .with_poison_max_attempts(1)
        .with_poison_retry_delay(Duration::from_millis(20));

    let mut skipped = 0;
    for _ in 0..20 {
        skipped += driver.poll_once().await.unwrap().poison_batches_skipped;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(skipped, 0);
    for partition in 0..3 {
        assert_eq!(cp.get_sync(source_id, &format!("t:{partition}")), Some(1), "{partition}");
    }
    assert_eq!(sink.events().len(), 3, "each delivered exactly once");
}

/// Topic `t`: 40 small batches in every partition of `healthy`, and one batch in
/// every partition of `faulty` that breaks the request which would get it whole.
/// Anywhere else in a request it is cut off, before its size can be read.
fn state_with_faults(healthy: &[i32], faulty: &[i32], fault: FetchFault) -> MockBrokerState {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    for &partition in healthy {
        for offset in 0..40 {
            state.append_batch("t", partition, offset, 0, &[one_record(b"ok".to_vec())], Compression::None);
        }
    }
    for &partition in faulty {
        state.append_batch("t", partition, 0, 0, &[one_record(vec![b'x'; 5000])], Compression::None);
        state.fetch_faults.insert(partition, (fault, 8));
    }
    state
}

struct FaultRun {
    driver: KafkaPullDriver<MemoryCheckpointStore, RecordingSink>,
    checkpoints: Arc<MemoryCheckpointStore>,
    sink: Arc<RecordingSink>,
    source_id: Uuid,
}

impl FaultRun {
    fn new(port: u16, retry_delay: Duration) -> Self {
        Self::with_config(port, retry_delay, |_| {})
    }

    fn with_config(port: u16, retry_delay: Duration, adjust: impl FnOnce(&mut KafkaPullConfig)) -> Self {
        let source_id = Uuid::new_v4();
        let checkpoints = Arc::new(MemoryCheckpointStore::new());
        let mut cfg = plain_config(source_id, port, "t");
        cfg.io_timeout = Duration::from_millis(250);
        cfg.fetch_max_wait_ms = 10;
        adjust(&mut cfg);
        let sink = Arc::new(RecordingSink::new(0));
        let driver = KafkaPullDriver::new(cfg, checkpoints.clone(), sink.clone())
            .unwrap()
            .with_poison_max_attempts(1)
            .with_poison_retry_delay(retry_delay);
        Self { driver, checkpoints, sink, source_id }
    }

    fn offset(&self, partition: i32) -> Option<i64> {
        self.checkpoints.get_sync(self.source_id, &format!("t:{partition}"))
    }
}

fn add_data(broker: &MockBrokerHandle, partition: i32, offset: i64) {
    broker.state.lock().unwrap().append_batch(
        "t",
        partition,
        offset,
        0,
        &[one_record(b"new".to_vec())],
        Compression::None,
    );
}

/// The request for a cut-off batch fails, whatever the reason: the healthy
/// partitions deliver in every poll, and the batch arrives once it can be read.
#[tokio::test]
async fn a_failing_request_for_a_cut_off_batch_never_stops_the_other_partitions() {
    for fault in [FetchFault::FrameTooLarge, FetchFault::Reset, FetchFault::Stall] {
        // One cut-off partition, and several at once.
        for faulty in [vec![1], vec![1, 3, 4]] {
            let broker = start_mock_broker(state_with_faults(&[0, 2], &faulty, fault), false).await;
            let mut run = FaultRun::new(broker.port, Duration::from_millis(20));
            for poll in 0..12i64 {
                let out = run.driver.poll_once().await.expect("the source goes on");
                assert!(!out.metadata_refresh_needed);
                assert_eq!(out.poison_batches_skipped, 0);
                assert_eq!((run.offset(0), run.offset(2)), (Some(40 + poll), Some(40 + poll)));
                add_data(&broker, 0, 40 + poll);
                add_data(&broker, 2, 40 + poll);
            }
            for &partition in &faulty {
                assert_eq!(run.offset(partition), None, "never skipped");
            }
            {
                let mut st = broker.state.lock().unwrap();
                let lone = st.fetches.iter().filter(|f| f.len() == 1).count();
                assert!(lone >= 1, "the cut-off batch is asked for");
                assert!(
                    st.fetches.iter().skip(1).all(|f| f.len() == 1 || f.iter().all(|p| !faulty.contains(p))),
                    "never together with others again: {:?}",
                    st.fetches
                );
                st.fetch_faults.clear();
            }
            let started = std::time::Instant::now();
            while faulty.iter().any(|&p| run.offset(p) != Some(1)) {
                assert!(started.elapsed() < Duration::from_secs(20), "delivered after recovery");
                run.driver.poll_once().await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
}

/// A batch that is too large for any answer comes first in the normal request.
#[tokio::test]
async fn an_oversized_batch_in_the_normal_request_is_found_and_set_apart() {
    let broker = start_mock_broker(state_with_faults(&[1, 2], &[0], FetchFault::FrameTooLarge), false).await;
    let mut run = FaultRun::new(broker.port, Duration::from_millis(20));
    let out = run.driver.poll_once().await.unwrap();
    assert!(!out.metadata_refresh_needed);
    assert_eq!((run.offset(0), run.offset(1), run.offset(2)), (None, Some(40), Some(40)));

    // Also when it is the only partition.
    let broker = start_mock_broker(state_with_faults(&[], &[0], FetchFault::FrameTooLarge), false).await;
    let mut run = FaultRun::new(broker.port, Duration::from_millis(20));
    for _ in 0..5 {
        let out = run.driver.poll_once().await.unwrap();
        assert_eq!((out.metadata_refresh_needed, out.poison_batches_skipped), (false, 0));
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(run.offset(0), None);
}

/// Two brokers; the one with the cut-off batch leads a healthy partition too.
#[tokio::test]
async fn a_failing_cut_off_request_leaves_both_leaders_working() {
    for fault in [FetchFault::FrameTooLarge, FetchFault::Reset, FetchFault::Stall] {
        let leaders = HashMap::from([(0, 1), (1, 1), (2, 2)]);
        let mut brokers = Vec::new();
        for _ in 0..2 {
            let mut state = state_with_faults(&[0, 2], &[1], fault);
            state.leaders = leaders.clone();
            brokers.push(start_mock_broker(state, false).await);
        }
        let cluster = vec![(1, brokers[0].port), (2, brokers[1].port)];
        for broker in &brokers {
            broker.state.lock().unwrap().cluster = cluster.clone();
        }
        let mut run = FaultRun::new(brokers[0].port, Duration::from_millis(20));
        for poll in 0..8i64 {
            let out = run.driver.poll_once().await.unwrap();
            assert!(!out.metadata_refresh_needed);
            assert_eq!((run.offset(0), run.offset(2)), (Some(40 + poll), Some(40 + poll)));
            add_data(&brokers[0], 0, 40 + poll);
            add_data(&brokers[1], 2, 40 + poll);
        }
        assert_eq!(run.offset(1), None);
        brokers[0].state.lock().unwrap().fetch_faults.clear();
        let started = std::time::Instant::now();
        while run.offset(1) != Some(1) {
            assert!(started.elapsed() < Duration::from_secs(20), "delivered after recovery");
            run.driver.poll_once().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// A broker that is down says nothing about the batch: its tries, and with them
/// the wait before the next one, stay as they were.
#[tokio::test]
async fn a_broker_outage_is_not_counted_as_a_try() {
    // The broker goes down between two polls, or during the request for the batch.
    for dies_in_request in [false, true] {
        let fault = if dies_in_request { FetchFault::BrokerDies } else { FetchFault::FrameTooLarge };
        let broker = start_mock_broker(state_with_faults(&[0], &[1], fault), false).await;
        let mut run = FaultRun::new(broker.port, Duration::from_millis(100));
        let out = run.driver.poll_once().await.unwrap();
        assert_eq!(run.offset(0), Some(40));
        assert_eq!(out.metadata_refresh_needed, dies_in_request, "an outage does refresh");
        broker.state.lock().unwrap().down = true;
        for _ in 0..12 {
            assert!(run.driver.poll_once().await.is_err(), "a plain outage is still an error");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let mut st = broker.state.lock().unwrap();
            st.down = false;
            st.fetch_faults.clear();
        }
        // Twelve counted tries would mean a wait of several minutes.
        let started = std::time::Instant::now();
        while run.offset(1) != Some(1) {
            assert!(started.elapsed() < Duration::from_secs(5), "the outage was counted");
            run.driver.poll_once().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Batches that never arrive take a small part of the time, however many there
/// are, and a stop request does not wait for them.
#[tokio::test]
async fn a_slow_request_for_a_cut_off_batch_holds_up_nobody_for_long() {
    let broker = start_mock_broker(state_with_faults(&[0], &[1, 2, 3], FetchFault::Stall), false).await;
    let mut run = FaultRun::new(broker.port, Duration::ZERO);
    let started = std::time::Instant::now();
    let mut polls = 0;
    while started.elapsed() < Duration::from_millis(1500) {
        run.driver.poll_once().await.unwrap();
        polls += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let lone = broker.state.lock().unwrap().fetches.iter().filter(|f| **f != [0] && f.len() == 1).count();
    assert_eq!(lone, 1, "one request of 250 ms, then a pause of 2.5 s");
    assert!(polls > 30, "{polls}");

    for whole_run in [false, true] {
        let broker = start_mock_broker(state_with_faults(&[0], &[1], FetchFault::Stall), false).await;
        let mut run = FaultRun::new(broker.port, Duration::ZERO);
        run.driver = {
            let mut cfg = plain_config(run.source_id, broker.port, "t");
            cfg.fetch_max_wait_ms = 10;
            KafkaPullDriver::new(cfg, run.checkpoints.clone(), Arc::new(RecordingSink::new(0))).unwrap()
        };
        let (stop, mut stopped) = watch::channel(false);
        let state = broker.state.clone();
        tokio::spawn(async move {
            // Once the request for the cut-off batch is on its way.
            for _ in 0..600 {
                if state.lock().unwrap().fetches.contains(&vec![1]) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = stop.send(true);
        });
        let started = std::time::Instant::now();
        if whole_run {
            run.driver.run(stopped).await.unwrap();
        } else {
            run.driver.poll_once_cancellable(&mut stopped).await.unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert_eq!(run.offset(0), Some(40), "the healthy partition came first");
    }
}

/// Topic `t` with 30 batches of about 400 bytes in each of 8 partitions, and
/// limits so small that every response is full and cuts off a healthy batch.
fn busy_topic() -> MockBrokerState {
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.enforce_fetch_limits = true;
    for partition in 0..8 {
        for offset in 0..30 {
            state.append_batch("t", partition, offset, 0, &[one_record(vec![b'b'; 330])], Compression::None);
        }
    }
    state
}

fn small_limits(cfg: &mut KafkaPullConfig) {
    cfg.partition_max_bytes = 900;
    cfg.fetch_max_bytes = 2000;
}

/// Every partition of [`busy_topic`] arrived once and in order.
fn assert_busy_topic_delivered(run: &FaultRun) {
    let events = run.sink.events();
    for partition in 0..8 {
        let offsets: Vec<i64> = events.iter().filter(|e| e.partition == partition).map(|e| e.offset).collect();
        assert_eq!(offsets, (0..30).collect::<Vec<_>>(), "partition {partition}");
    }
}

/// A full response cuts off a batch. That is normal: the partition stays in the
/// normal requests, nothing is reported, and its turn to be first comes.
#[tokio::test]
async fn a_batch_cut_off_by_a_full_response_is_not_a_problem() {
    let broker = start_mock_broker(busy_topic(), false).await;
    let mut run = FaultRun::with_config(broker.port, Duration::from_secs(60), small_limits);
    for _ in 0..200 {
        let out = run.driver.poll_once().await.unwrap();
        assert_eq!(out.partition_decode_errors, 0, "a healthy batch counted as unreadable");
    }
    assert_busy_topic_delivered(&run);
    assert!(broker.state.lock().unwrap().fetches.iter().all(|f| f.len() == 8), "nothing set apart");

    // One more partition is asked for in some polls only. Still each of the
    // others comes first in time.
    let mut state = busy_topic();
    state.append_raw_batch("t", 8, 0, 1, unknown_codec_batch(0));
    let broker = start_mock_broker(state, false).await;
    let mut run = FaultRun::with_config(broker.port, Duration::from_millis(1), small_limits);
    for _ in 0..200 {
        run.driver.poll_once().await.unwrap();
    }
    assert_busy_topic_delivered(&run);
    let fetches = broker.state.lock().unwrap().fetches.clone();
    assert!(fetches.iter().any(|f| f.len() == 8) && fetches.iter().any(|f| f.len() == 9));
    for polls in fetches.windows(9) {
        for partition in 0..8 {
            assert!(polls.iter().any(|f| f[0] == partition), "{partition} was never first: {polls:?}");
        }
    }
}

/// `count` batches of 2 MiB in `partition`: more than a partition may get in a
/// normal request, so each is cut off unless the partition comes first.
fn add_large_batches(state: &mut MockBrokerState, partition: i32, count: i64) {
    state.enforce_fetch_limits = true;
    for offset in 0..count {
        let record = one_record(vec![b'l'; 2 * 1024 * 1024]);
        state.append_batch("t", partition, offset, 0, &[record], Compression::None);
    }
}

/// One partition stalls for ever. Another one has large batches only, each of
/// which needs a request of its own: it does not wait for the first one's pause.
#[tokio::test]
async fn a_stalling_partition_does_not_slow_down_one_with_large_batches() {
    let mut state = state_with_faults(&[0, 2, 3], &[1], FetchFault::Stall);
    add_large_batches(&mut state, 4, 12);
    let broker = start_mock_broker(state, false).await;
    let mut run = FaultRun::new(broker.port, Duration::ZERO);
    let started = std::time::Instant::now();
    let mut tick = 40;
    while run.offset(4) != Some(12) {
        assert!(started.elapsed() < Duration::from_secs(10), "stopped at {:?}", run.offset(4));
        // The other partitions stay busy.
        for partition in [0, 2, 3] {
            add_data(&broker, partition, tick);
        }
        tick += 1;
        run.driver.poll_once().await.unwrap();
    }
    assert_eq!(run.offset(1), None);
    let offsets: Vec<i64> = run.sink.events().iter().filter(|e| e.partition == 4).map(|e| e.offset).collect();
    assert_eq!(offsets, (0..12).collect::<Vec<_>>());
}

/// Five partitions stall. While that is new, the healthy one still gets most of
/// the time; later, a readable cut-off batch does not queue behind them.
#[tokio::test]
async fn a_new_cut_off_batch_goes_before_those_that_failed() {
    let stalling = [1, 2, 3, 4, 5];
    let mut state = state_with_faults(&[0, 7, 8], &stalling, FetchFault::Stall);
    state.add_partition("t", 6, 0, 0);
    let broker = start_mock_broker(state, false).await;
    let mut run = FaultRun::new(broker.port, Duration::ZERO);
    let started = std::time::Instant::now();
    let mut lost = Duration::ZERO;
    loop {
        let poll = std::time::Instant::now();
        run.driver.poll_once().await.unwrap();
        if poll.elapsed() >= Duration::from_millis(200) {
            lost += poll.elapsed();
        }
        let tried = |p: &i32| broker.state.lock().unwrap().fetches.contains(&vec![*p]);
        if stalling.iter().all(tried) {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(40), "each one gets its first try");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(lost < started.elapsed() / 2, "{lost:?} of {:?}", started.elapsed());

    add_large_batches(&mut broker.state.lock().unwrap(), 6, 4);
    let added = std::time::Instant::now();
    let mut tick = 40;
    while run.offset(6) != Some(4) {
        assert!(added.elapsed() < Duration::from_secs(5), "queued behind the stalling ones");
        // The healthy partitions stay busy, so partition 6 is often not first.
        for partition in [0, 7, 8] {
            add_data(&broker, partition, tick);
        }
        tick += 1;
        run.driver.poll_once().await.unwrap();
    }
}

/// The broker goes down during the request for a waiting batch. The wait that
/// follows ends when the source is connected again.
#[tokio::test]
async fn the_pause_after_an_outage_ends_with_the_reconnect() {
    let broker = start_mock_broker(state_with_faults(&[0], &[1], FetchFault::Stall), false).await;
    let mut run = FaultRun::with_config(broker.port, Duration::ZERO, |cfg| {
        cfg.io_timeout = Duration::from_secs(1);
    });
    let (stop, stopped) = watch::channel(false);
    let (checkpoints, source_id) = (run.checkpoints.clone(), run.source_id);
    let running = tokio::spawn(async move { run.driver.run(stopped).await });
    let asked = std::time::Instant::now();
    while !broker.state.lock().unwrap().fetches.contains(&vec![1]) {
        assert!(asked.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The request runs into its time limit of 1 s, and the broker stays away.
    broker.state.lock().unwrap().down = true;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    {
        let mut st = broker.state.lock().unwrap();
        st.down = false;
        st.fetch_faults.clear();
    }
    let back = std::time::Instant::now();
    while checkpoints.get_sync(source_id, "t:1") != Some(1) {
        assert!(back.elapsed() < Duration::from_secs(5), "still in the pause of 10 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.send(true).unwrap();
    running.await.unwrap().unwrap();
}

/// The admin sees a waiting partition and every skipped batch.
#[tokio::test]
#[ignore = "requires a disposable Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn waiting_and_skipped_batches_raise_health_events() {
    let pool = nanosiem_test_db::require_pg_pool(4).await;
    let migrations = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../migrations/postgres");
    let mut migrator = sqlx::migrate::Migrator::new(migrations).await.unwrap();
    migrator.set_ignore_missing(true).run(&pool).await.unwrap();
    let source_id = Uuid::new_v4();
    let events = || async {
        sqlx::query_as::<_, (String, String, Value)>(
            "SELECT dedup_key, status, diagnostic_context FROM system_health_events \
              WHERE resource_id = $1 ORDER BY dedup_key",
        )
        .bind(source_id.to_string())
        .fetch_all(&pool)
        .await
        .unwrap()
    };

    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_raw_batch("t", 0, 0, 1, unknown_codec_batch(0));
    state.append_raw_batch("t", 1, 7, 8, damaged_batch(7));
    let broker = start_mock_broker(state, false).await;
    let cp = Arc::new(MemoryCheckpointStore::new());
    cp.save_offset(source_id, "t:1", 7).await.unwrap();
    let build = |port| {
        KafkaPullDriver::new(
            plain_config(source_id, port, "t"),
            cp.clone(),
            Arc::new(RecordingSink::new(0)),
        )
        .unwrap()
        .with_auth_circuit_context(source_id, "fp".into(), pool.clone())
        .with_poison_max_attempts(2)
        .with_poison_retry_delay(Duration::ZERO)
    };
    let mut driver = build(broker.port);
    for _ in 0..3 {
        driver.poll_once().await.unwrap();
    }

    let seen = events().await;
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].0, format!("kafka_pull:{source_id}:t:0:waiting"));
    assert_eq!(seen[1].0, format!("kafka_pull:{source_id}:t:1:skipped:7-7"));
    let skipped = &seen[1].2;
    assert_eq!(
        (&skipped["topic"], &skipped["partition"], &skipped["first_skipped_offset"], &skipped["last_skipped_offset"]),
        (&json!("t"), &json!(1), &json!(7), &json!(7))
    );
    assert_eq!(cp.get_sync(source_id, "t:1"), Some(8));

    // A new run of the source that can read the batch closes the warning.
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_batch("t", 0, 0, 0, &[one_record(b"good".to_vec())], Compression::None);
    let broker = start_mock_broker(state, false).await;
    build(broker.port).poll_once().await.unwrap();
    let seen = events().await;
    assert_eq!((seen[0].1.as_str(), seen[1].1.as_str()), ("resolved", "active"));

    // Without a place to store the health event, nothing is skipped.
    let mut state = MockBrokerState::new(MockSaslAuth::None);
    state.append_raw_batch("t", 1, 8, 9, damaged_batch(8));
    let broker = start_mock_broker(state, false).await;
    let mut driver = build(broker.port);
    let closed = nanosiem_test_db::require_pg_pool(1).await;
    closed.close().await;
    driver = driver.with_auth_circuit_context(source_id, "fp".into(), closed);
    for _ in 0..5 {
        assert_eq!(driver.poll_once().await.unwrap().poison_batches_skipped, 0);
    }
    assert_eq!(cp.get_sync(source_id, "t:1"), Some(8));

    // A batch that a full response cut off opens none.
    sqlx::query("DELETE FROM system_health_events WHERE resource_id = $1")
        .bind(source_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let broker = start_mock_broker(busy_topic(), false).await;
    let mut run = FaultRun::with_config(broker.port, Duration::ZERO, small_limits);
    run.driver = run.driver.with_auth_circuit_context(source_id, "fp".into(), pool.clone());
    for _ in 0..200 {
        run.driver.poll_once().await.unwrap();
    }
    assert_busy_topic_delivered(&run);
    let opened: i64 = sqlx::query_scalar("SELECT count(*) FROM system_health_events WHERE resource_id = $1")
        .bind(run.source_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(opened, 0);

    // A request that fails for one batch opens the warning; an outage does not.
    for (fault, healthy, faulty, waiting) in
        [(FetchFault::Reset, 2, 3, true), (FetchFault::BrokerDies, 4, 5, false)]
    {
        sqlx::query("DELETE FROM system_health_events WHERE resource_id = $1")
            .bind(source_id.to_string())
            .execute(&pool)
            .await
            .unwrap();
        let broker = start_mock_broker(state_with_faults(&[healthy], &[faulty], fault), false).await;
        let mut driver = build(broker.port);
        driver.poll_once().await.unwrap();
        for _ in 0..2 {
            let _ = driver.poll_once().await;
        }
        let expected = waiting.then(|| (format!("kafka_pull:{source_id}:t:{faulty}:waiting"), "active".to_string()));
        let seen: Vec<_> = events().await.into_iter().map(|(key, status, _)| (key, status)).collect();
        assert_eq!(seen, Vec::from_iter(expected));
    }

    sqlx::query("DELETE FROM system_health_events WHERE resource_id = $1")
        .bind(source_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn one_poll_never_unpacks_more_than_the_response_budget() {
    const MIB: usize = 1024 * 1024;

    #[derive(Default)]
    struct CountingSink {
        bytes: AtomicUsize,
        partitions: Mutex<Vec<i32>>,
    }
    #[async_trait::async_trait]
    impl BatchSink for CountingSink {
        async fn emit_batch(&self, events: Vec<KafkaBatchEvent>) -> Result<(), SinkError> {
            for ev in events {
                self.bytes.fetch_add(ev.message.len(), Ordering::SeqCst);
                self.partitions.lock().unwrap().push(ev.partition);
            }
            Ok(())
        }
    }

    let mut state = MockBrokerState::new(MockSaslAuth::None);
    for partition in 0..5 {
        let record = one_record(vec![b'a'; 100 * MIB]);
        state.append_batch("t", partition, 0, 0, &[record], Compression::Zstd);
    }
    let broker = start_mock_broker(state, false).await;
    let sink = Arc::new(CountingSink::default());
    let mut driver = KafkaPullDriver::new(
        plain_config(Uuid::new_v4(), broker.port, "t"),
        Arc::new(MemoryCheckpointStore::new()),
        sink.clone(),
    )
    .unwrap();

    for _ in 0..5 {
        let before = sink.bytes.load(Ordering::SeqCst);
        let out = driver.poll_once().await.unwrap();
        assert_eq!(out.partition_decode_errors, 0, "waiting is not an error");
        assert!(sink.bytes.load(Ordering::SeqCst) - before <= 256 * MIB);
    }
    let mut partitions = sink.partitions.lock().unwrap().clone();
    partitions.sort_unstable();
    assert_eq!(partitions, vec![0, 1, 2, 3, 4], "each delivered exactly once");
}
