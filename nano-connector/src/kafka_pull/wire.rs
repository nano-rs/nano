// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust, zero-`unsafe`, bounded Kafka binary wire protocol client.
//!
//! Supports plaintext TCP and TLS (`rustls` + `webpki-roots` + optional custom
//! PEM CA), bounded frame sizing (`<= 64 MiB`), read/write timeouts (`30s`),
//! non-flexible header v0/v1 RPCs (`ApiVersions`, `SaslHandshake`,
//! `SaslAuthenticate`, `Metadata`, `ListOffsets`, `Fetch`), Kafka RecordBatch v2
//! (none + gzip compression, CRC32C verification, varint/zigzag decoding,
//! headers, control-batch skipping), and legacy MessageSet v0/v1.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::sasl::{
    SaslConfig, SaslError, ScramClient, ScramVariant, encode_oauthbearer_payload,
    encode_plain_payload,
};

/// Maximum response frame size accepted from a broker (`64 MiB`).
pub const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;

/// Maximum decompressed size of a single RecordBatch / MessageSet (`128 MiB`).
pub const MAX_DECOMPRESSED_BATCH_BYTES: usize = 128 * 1024 * 1024;

/// Bytes one Fetch response may decompress to, summed over every partition and
/// batch in it. The per-batch cap alone let a 64 MiB frame full of small
/// compressed batches expand to many GiB before anything was emitted. Batches
/// past this budget are left for the next poll, not dropped.
pub const MAX_DECOMPRESSED_RESPONSE_BYTES: usize = 256 * 1024 * 1024;

/// In-memory bookkeeping (record structs, topic names, header entries) one Fetch
/// response may need. A header costs 2 bytes on the wire and about 48 in memory,
/// so the byte budget above does not bound it. Room for a full batch of one
/// million records, even with the longest legal topic name.
pub const MAX_RESPONSE_RECORD_OVERHEAD_BYTES: usize = 384 * 1024 * 1024;

/// Default connect, TLS handshake, read, and write timeout (`30s`).
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Default Kafka client_id advertised in request headers.
pub const DEFAULT_CLIENT_ID: &str = "nano-connector";

// Kafka API keys
pub const API_KEY_FETCH: i16 = 1;
pub const API_KEY_LIST_OFFSETS: i16 = 2;
pub const API_KEY_METADATA: i16 = 3;
pub const API_KEY_SASL_HANDSHAKE: i16 = 17;
pub const API_KEY_API_VERSIONS: i16 = 18;
pub const API_KEY_SASL_AUTHENTICATE: i16 = 36;

// Common Kafka error codes
pub const ERR_NONE: i16 = 0;
pub const ERR_OFFSET_OUT_OF_RANGE: i16 = 1;
pub const ERR_UNKNOWN_TOPIC_OR_PARTITION: i16 = 3;
pub const ERR_NOT_LEADER_OR_FOLLOWER: i16 = 6;
pub const ERR_UNSUPPORTED_VERSION: i16 = 35;

/// Special `ListOffsets` timestamp requesting the latest (log-end) offset.
pub const OFFSET_LATEST: i64 = -1;
/// Special `ListOffsets` timestamp requesting the earliest offset.
pub const OFFSET_EARLIEST: i64 = -2;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("broker I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("broker operation timed out during {0}")]
    Timeout(&'static str),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),
    #[error("broker frame size {0} exceeds safe bounds (4..={MAX_FRAME_SIZE})")]
    FrameSizeOutOfBounds(i32),
    #[error("correlation_id mismatch: expected {expected}, got {actual}")]
    CorrelationMismatch { expected: i32, actual: i32 },
    #[error("protocol decode error: {0}")]
    Protocol(String),
    #[error("CRC32C mismatch in RecordBatch: expected {expected:#010x}, computed {actual:#010x}")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error("unsupported RecordBatch compression codec: {0}")]
    UnsupportedCompression(String),
    #[error("decompressed batch exceeds limit of {MAX_DECOMPRESSED_BATCH_BYTES} bytes")]
    DecompressedTooLarge,
    #[error(
        "record batch needs more than {MAX_RESPONSE_RECORD_OVERHEAD_BYTES} bytes to hold its records and headers"
    )]
    RecordOverheadTooLarge,
    /// The batch itself may be fine: earlier batches of the same Fetch response
    /// used up the shared budget. Internal to the decoder, which defers it.
    #[error("Fetch response decode budget is used up")]
    ResponseBudgetExhausted,
    #[error("record batch has {0}, more than the supported limit")]
    TooManyEntries(String),
    /// The response ends inside its first batch. The rest is still on the broker.
    #[error("record batch was cut off in the Fetch response")]
    CutOffBatch {
        /// Size of the whole batch, when its header arrived.
        needed: Option<usize>,
    },
    #[error("unsupported Kafka record magic byte: {0}")]
    UnsupportedMagic(i8),
    #[error("SASL error: {0}")]
    Sasl(#[from] SaslError),
    #[error("Kafka broker returned error code {code} for {context}")]
    BrokerError { context: &'static str, code: i16 },
}

/// Supported RecordBatch v2 compression codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Snappy,
    Lz4,
    Zstd,
}

impl Compression {
    const fn bits(self) -> i16 {
        match self {
            Self::None => 0,
            Self::Gzip => 1,
            Self::Snappy => 2,
            Self::Lz4 => 3,
            Self::Zstd => 4,
        }
    }
}

/// Underlying transport stream to a Kafka broker.
pub enum BrokerStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl BrokerStream {
    async fn write_all_framed(&mut self, payload: &[u8], io_timeout: Duration) -> Result<(), WireError> {
        let len = i32::try_from(payload.len())
            .map_err(|_| WireError::Protocol("outbound frame exceeds i32::MAX".into()))?;
        let header = len.to_be_bytes();
        let fut = async {
            match self {
                Self::Plain(s) => {
                    s.write_all(&header).await?;
                    s.write_all(payload).await?;
                    s.flush().await
                }
                Self::Tls(s) => {
                    s.write_all(&header).await?;
                    s.write_all(payload).await?;
                    s.flush().await
                }
            }
        };
        timeout(io_timeout, fut)
            .await
            .map_err(|_| WireError::Timeout("write"))??;
        Ok(())
    }

    async fn read_framed(&mut self, io_timeout: Duration) -> Result<Vec<u8>, WireError> {
        let fut = async {
            let mut len_buf = [0u8; 4];
            match self {
                Self::Plain(s) => s.read_exact(&mut len_buf).await?,
                Self::Tls(s) => s.read_exact(&mut len_buf).await?,
            };
            let size = i32::from_be_bytes(len_buf);
            if size < 4 || (size as usize) > MAX_FRAME_SIZE {
                return Err(WireError::FrameSizeOutOfBounds(size));
            }
            let mut body = vec![0u8; size as usize];
            match self {
                Self::Plain(s) => s.read_exact(&mut body).await?,
                Self::Tls(s) => s.read_exact(&mut body).await?,
            };
            Ok(body)
        };
        timeout(io_timeout, fut)
            .await
            .map_err(|_| WireError::Timeout("read"))?
    }

    /// Read a KIP-43 raw length-prefixed SASL frame (`[i32 len][sasl_bytes]`),
    /// where `len == 0` is a valid empty server challenge (e.g., SASL PLAIN or
    /// OAUTHBEARER success).
    async fn read_raw_sasl_frame(&mut self, io_timeout: Duration) -> Result<Vec<u8>, WireError> {
        let fut = async {
            let mut len_buf = [0u8; 4];
            match self {
                Self::Plain(s) => s.read_exact(&mut len_buf).await?,
                Self::Tls(s) => s.read_exact(&mut len_buf).await?,
            };
            let size = i32::from_be_bytes(len_buf);
            if size < 0 || (size as usize) > MAX_FRAME_SIZE {
                return Err(WireError::FrameSizeOutOfBounds(size));
            }
            if size == 0 {
                return Ok(Vec::new());
            }
            let mut body = vec![0u8; size as usize];
            match self {
                Self::Plain(s) => s.read_exact(&mut body).await?,
                Self::Tls(s) => s.read_exact(&mut body).await?,
            };
            Ok(body)
        };
        timeout(io_timeout, fut)
            .await
            .map_err(|_| WireError::Timeout("read_raw_sasl"))?
    }
}

/// Build a `rustls::ClientConfig` with `webpki-roots` plus an optional custom CA PEM bundle.
pub fn build_tls_config(tls_ca_cert: Option<&str>) -> Result<Arc<ClientConfig>, WireError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pem) = tls_ca_cert.map(str::trim).filter(|s| !s.is_empty()) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| WireError::TlsConfig(format!("failed to parse tls_ca_cert PEM: {e}")))?;
        if certs.is_empty() {
            return Err(WireError::TlsConfig(
                "tls_ca_cert PEM contained no certificates".into(),
            ));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| WireError::TlsConfig(format!("invalid CA certificate: {e}")))?;
        }
    }

    let provider = crate::tls::crypto_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| WireError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

/// Broker metadata returned by `Metadata` (key 3, v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerMetadata {
    pub node_id: i32,
    pub host: String,
    pub port: i32,
    pub rack: Option<String>,
}

/// Partition metadata returned by `Metadata` (key 3, v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionMetadata {
    pub error_code: i16,
    pub partition_id: i32,
    pub leader_id: i32,
    pub replicas: Vec<i32>,
    pub isr: Vec<i32>,
}

/// Topic metadata returned by `Metadata` (key 3, v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicMetadata {
    pub error_code: i16,
    pub name: String,
    pub is_internal: bool,
    pub partitions: Vec<PartitionMetadata>,
}

/// Complete `Metadata` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataResponse {
    pub brokers: Vec<BrokerMetadata>,
    pub controller_id: i32,
    pub topics: Vec<TopicMetadata>,
}

/// Single `ApiVersions` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiVersionRange {
    pub api_key: i16,
    pub min_version: i16,
    pub max_version: i16,
}

/// Result of a `ListOffsets` partition query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionOffset {
    pub topic: String,
    pub partition: i32,
    pub error_code: i16,
    pub timestamp: i64,
    pub offset: i64,
}

/// Decoded Kafka record (from RecordBatch v2 or legacy MessageSet v0/v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaRecord {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub timestamp_ms: i64,
    pub key: Option<Vec<u8>>,
    pub value: Vec<u8>,
    pub headers: Vec<(String, Vec<u8>)>,
}

/// Fetch request target for a single partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPartitionRequest {
    pub partition: i32,
    pub fetch_offset: i64,
    pub max_bytes: i32,
}

/// Why the batch at the head of a partition could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeFailure {
    pub error: String,
    pub kind: DecodeFailureKind,
}

/// What a consumer may do about an undecodable batch. Losing good logs is worse
/// than a waiting partition, so everything that is not listed as
/// [`Self::Unusable`] must be kept and tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeFailureKind {
    /// The whole batch arrived and is proven to be damaged, or it is over the
    /// hard size limit. No later try can read it.
    Unusable {
        /// Offset right after the batch.
        skip_to: i64,
    },
    /// Only a part of the batch arrived: fetch again with more room.
    CutOff { needed: Option<usize> },
    /// The batch may be fine, but this version cannot read it (unknown codec or
    /// record version), or reading failed for another reason.
    Unreadable,
}

/// Fetch response for a single partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPartitionResponse {
    pub topic: String,
    pub partition: i32,
    pub error_code: i16,
    pub high_watermark: i64,
    pub last_stable_offset: i64,
    pub records: Vec<KafkaRecord>,
    /// Next offset after the highest decoded batch/record (including control batches),
    /// or `None` if no batches were present in this response.
    pub next_offset: Option<i64>,
    /// Set when the batch at the requested offset could not be decoded.
    pub decode_failure: Option<DecodeFailure>,
}

/// Pure-Rust Kafka broker connection implementing core consumer RPCs.
pub struct KafkaBrokerClient {
    stream: BrokerStream,
    client_id: String,
    next_correlation_id: i32,
    io_timeout: Duration,
    api_versions: HashMap<i16, ApiVersionRange>,
}

impl KafkaBrokerClient {
    /// Open a TCP (and optionally TLS) connection to `host:port`.
    pub async fn connect(
        host: &str,
        port: u16,
        tls_config: Option<Arc<ClientConfig>>,
        io_timeout: Duration,
    ) -> Result<Self, WireError> {
        let tcp = timeout(io_timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| WireError::Timeout("tcp_connect"))??;
        Self::finish_connect(host, tcp, tls_config, io_timeout).await
    }

    /// Open a TCP (and optionally TLS) connection pinned to pre-validated
    /// `SocketAddr`s (eliminating DNS-rebinding TOCTOU while preserving TLS SNI
    /// verification against `host`, Pull P0-6).
    pub async fn connect_pinned(
        host: &str,
        addrs: &[SocketAddr],
        tls_config: Option<Arc<ClientConfig>>,
        io_timeout: Duration,
    ) -> Result<Self, WireError> {
        if addrs.is_empty() {
            return Err(WireError::Protocol(
                "no validated broker socket addresses provided".into(),
            ));
        }
        let tcp = timeout(io_timeout, TcpStream::connect(addrs))
            .await
            .map_err(|_| WireError::Timeout("tcp_connect"))??;
        Self::finish_connect(host, tcp, tls_config, io_timeout).await
    }

    async fn finish_connect(
        host: &str,
        tcp: TcpStream,
        tls_config: Option<Arc<ClientConfig>>,
        io_timeout: Duration,
    ) -> Result<Self, WireError> {
        let _ = tcp.set_nodelay(true);

        let stream = match tls_config {
            Some(cfg) => {
                let server_name = ServerName::try_from(host.to_string())
                    .map_err(|e| WireError::TlsConfig(format!("invalid TLS server name: {e}")))?;
                let connector = TlsConnector::from(cfg);
                let tls_stream = timeout(io_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| WireError::Timeout("tls_handshake"))?
                    .map_err(|e| WireError::TlsHandshake(e.to_string()))?;
                BrokerStream::Tls(Box::new(tls_stream))
            }
            None => BrokerStream::Plain(tcp),
        };

        Ok(Self {
            stream,
            client_id: DEFAULT_CLIENT_ID.to_string(),
            next_correlation_id: 1,
            io_timeout,
            api_versions: HashMap::new(),
        })
    }

    /// Connect, negotiate `ApiVersions`, and perform SASL authentication if configured.
    pub async fn connect_and_authenticate(
        host: &str,
        port: u16,
        tls_config: Option<Arc<ClientConfig>>,
        sasl: &SaslConfig,
        io_timeout: Duration,
    ) -> Result<Self, WireError> {
        let mut client = Self::connect(host, port, tls_config, io_timeout).await?;
        client.probe_and_authenticate(sasl).await?;
        Ok(client)
    }

    /// Connect to pre-validated pinned `SocketAddr`s, negotiate `ApiVersions`,
    /// and perform SASL authentication if configured.
    pub async fn connect_and_authenticate_pinned(
        host: &str,
        addrs: &[SocketAddr],
        tls_config: Option<Arc<ClientConfig>>,
        sasl: &SaslConfig,
        io_timeout: Duration,
    ) -> Result<Self, WireError> {
        let mut client = Self::connect_pinned(host, addrs, tls_config, io_timeout).await?;
        client.probe_and_authenticate(sasl).await?;
        Ok(client)
    }

    async fn probe_and_authenticate(&mut self, sasl: &SaslConfig) -> Result<(), WireError> {
        // Best-effort ApiVersions probe so we negotiate SaslHandshake v0 vs v1,
        // SaslAuthenticate v0/v1 vs KIP-43 raw SASL, and Metadata v4 vs v1.
        if let Ok(versions) = self.api_versions().await {
            for v in versions {
                self.api_versions.insert(v.api_key, v);
            }
        }
        self.authenticate(sasl).await
    }

    /// Returns `true` when the broker advertised both `SaslHandshake` v1 and
    /// `SaslAuthenticate` (key 36). Otherwise KIP-43 `SaslHandshake` v0 + raw
    /// length-prefixed SASL framing must be used (Pull P0-2).
    pub fn use_sasl_authenticate(&self) -> bool {
        let handshake_v1 = self
            .api_versions
            .get(&API_KEY_SASL_HANDSHAKE)
            .is_some_and(|r| r.min_version <= 1 && r.max_version >= 1);
        let has_sasl_auth = self
            .api_versions
            .get(&API_KEY_SASL_AUTHENTICATE)
            .is_some_and(|r| r.min_version <= 1 && r.max_version >= 0);
        handshake_v1 && has_sasl_auth
    }

    /// Negotiated `SaslHandshake` API version (`1` with `SaslAuthenticate`, or `0` for KIP-43 raw SASL).
    pub fn negotiated_sasl_handshake_version(&self) -> i16 {
        if self.use_sasl_authenticate() { 1 } else { 0 }
    }

    /// Negotiated `Metadata` API version: prefers `v4` (`allow_auto_topic_creation = false`,
    /// Kafka 4.0+ / KIP-896 compatible) and falls back cleanly to v3/v2/v1 for older brokers.
    pub fn negotiated_metadata_version(&self) -> i16 {
        if let Some(range) = self.api_versions.get(&API_KEY_METADATA) {
            if range.min_version <= 4 && range.max_version >= 4 {
                return 4;
            }
            if range.min_version <= 3 && range.max_version >= 3 {
                return 3;
            }
            if range.min_version <= 2 && range.max_version >= 2 {
                return 2;
            }
        }
        1
    }

    fn alloc_correlation_id(&mut self) -> i32 {
        let id = self.next_correlation_id;
        self.next_correlation_id = self.next_correlation_id.wrapping_add(1).max(1);
        id
    }

    async fn send_rpc(
        &mut self,
        api_key: i16,
        api_version: i16,
        body: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let corr_id = self.alloc_correlation_id();
        let mut req = WireWriter::with_capacity(16 + self.client_id.len() + body.len());
        req.write_i16(api_key);
        req.write_i16(api_version);
        req.write_i32(corr_id);
        req.write_nullable_string(Some(&self.client_id))?;
        req.write_raw(body);

        self.stream.write_all_framed(req.as_slice(), self.io_timeout).await?;
        let resp = self.stream.read_framed(self.io_timeout).await?;
        let mut reader = WireReader::new(&resp);
        let resp_corr = reader.read_i32()?;
        if resp_corr != corr_id {
            return Err(WireError::CorrelationMismatch {
                expected: corr_id,
                actual: resp_corr,
            });
        }
        Ok(resp[4..].to_vec())
    }

    /// Send `ApiVersions` (key 18, v1 with automatic fallback to v0).
    pub async fn api_versions(&mut self) -> Result<Vec<ApiVersionRange>, WireError> {
        let resp = self.send_rpc(API_KEY_API_VERSIONS, 1, &[]).await?;
        let mut r = WireReader::new(&resp);
        let err = r.read_i16()?;
        if err == ERR_UNSUPPORTED_VERSION {
            let resp0 = self.send_rpc(API_KEY_API_VERSIONS, 0, &[]).await?;
            return parse_api_versions_response(&resp0, 0);
        }
        parse_api_versions_response(&resp, 1)
    }

    /// Send `SaslHandshake` (key 17, negotiated v1 or v0 per `ApiVersions`).
    pub async fn sasl_handshake(&mut self, mechanism: &str) -> Result<Vec<String>, WireError> {
        let version = self.negotiated_sasl_handshake_version();
        let mut w = WireWriter::with_capacity(4 + mechanism.len());
        w.write_string(mechanism)?;
        let resp = self
            .send_rpc(API_KEY_SASL_HANDSHAKE, version, w.as_slice())
            .await?;
        let mut r = WireReader::new(&resp);
        let error_code = r.read_i16()?;
        let count = r.read_array_len()?;
        let mut mechanisms = Vec::with_capacity(count);
        for _ in 0..count {
            mechanisms.push(r.read_string()?);
        }
        if error_code != ERR_NONE {
            return Err(WireError::BrokerError {
                context: "SaslHandshake",
                code: error_code,
            });
        }
        Ok(mechanisms)
    }

    /// Send a single `SaslAuthenticate` round (key 36, negotiated v1 or v0).
    pub async fn sasl_authenticate(&mut self, auth_bytes: &[u8]) -> Result<Vec<u8>, WireError> {
        let version = self
            .api_versions
            .get(&API_KEY_SASL_AUTHENTICATE)
            .map(|r| {
                if r.min_version <= 1 && r.max_version >= 1 {
                    1
                } else {
                    0
                }
            })
            .unwrap_or(0);

        let mut w = WireWriter::with_capacity(4 + auth_bytes.len());
        w.write_bytes(auth_bytes)?;
        let resp = self
            .send_rpc(API_KEY_SASL_AUTHENTICATE, version, w.as_slice())
            .await?;
        let mut r = WireReader::new(&resp);
        let error_code = r.read_i16()?;
        let error_message = r.read_nullable_string()?;
        let server_auth_bytes = r.read_bytes()?;
        if version >= 1 && r.remaining() >= 8 {
            let _session_lifetime_ms = r.read_i64()?;
        }
        if error_code != ERR_NONE {
            // Never include raw credentials; sanitize broker error message length/chars.
            let safe_msg = error_message
                .unwrap_or_else(|| format!("error_code={error_code}"))
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(200)
                .collect::<String>();
            return Err(WireError::Sasl(SaslError::AuthenticationFailed(safe_msg)));
        }
        Ok(server_auth_bytes)
    }

    /// Send one SASL round via either `SaslAuthenticate` (v1 handshake) or
    /// KIP-43 raw length-prefixed framing (`[i32 len][sasl_bytes]`, v0 handshake).
    async fn sasl_exchange(
        &mut self,
        use_raw_sasl: bool,
        auth_bytes: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        if !use_raw_sasl {
            return self.sasl_authenticate(auth_bytes).await;
        }
        self.stream
            .write_all_framed(auth_bytes, self.io_timeout)
            .await?;
        self.stream
            .read_raw_sasl_frame(self.io_timeout)
            .await
            .map_err(|e| match e {
                WireError::Io(ref ioe)
                    if matches!(
                        ioe.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                    ) =>
                {
                    WireError::Sasl(SaslError::AuthenticationFailed(
                        "broker closed connection during raw SASL authentication".into(),
                    ))
                }
                other => other,
            })
    }

    /// Execute the full SASL handshake + authenticate sequence for `sasl`.
    pub async fn authenticate(&mut self, sasl: &SaslConfig) -> Result<(), WireError> {
        let Some(mechanism) = sasl.mechanism() else {
            return Ok(());
        };
        let use_raw_sasl = !self.use_sasl_authenticate();
        self.sasl_handshake(mechanism.as_kafka_name()).await?;
        match sasl {
            SaslConfig::None => Ok(()),
            SaslConfig::Plain { username, password } => {
                let payload = encode_plain_payload(username, password)?;
                let _ = self.sasl_exchange(use_raw_sasl, &payload).await?;
                Ok(())
            }
            SaslConfig::ScramSha256 { username, password } => {
                self.authenticate_scram(ScramVariant::Sha256, username, password, use_raw_sasl)
                    .await
            }
            SaslConfig::ScramSha512 { username, password } => {
                self.authenticate_scram(ScramVariant::Sha512, username, password, use_raw_sasl)
                    .await
            }
            SaslConfig::OAuthBearer {
                provider,
                extensions,
            } => {
                let token = provider.fetch_token().await?;
                let payload = encode_oauthbearer_payload(token.expose(), extensions)?;
                match self.sasl_exchange(use_raw_sasl, &payload).await {
                    Ok(challenge) => {
                        if !challenge.is_empty() {
                            // RFC 7628 §3.2.2: non-empty challenge is an error payload; send 0x01 to close.
                            let _ = self.sasl_exchange(use_raw_sasl, &[0x01]).await;
                            provider.invalidate().await;
                            return Err(WireError::Sasl(SaslError::AuthenticationFailed(
                                "broker returned OAUTHBEARER error challenge".into(),
                            )));
                        }
                        Ok(())
                    }
                    Err(err @ WireError::Sasl(SaslError::AuthenticationFailed(_))) => {
                        provider.invalidate().await;
                        Err(err)
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }

    async fn authenticate_scram(
        &mut self,
        variant: ScramVariant,
        username: &str,
        password: &str,
        use_raw_sasl: bool,
    ) -> Result<(), WireError> {
        let mut scram = ScramClient::new(variant, username, password)?;
        let client_first = scram.client_first_message();
        let server_first = self.sasl_exchange(use_raw_sasl, &client_first).await?;
        let client_final = scram.process_server_first(&server_first)?;
        let server_final = self.sasl_exchange(use_raw_sasl, &client_final).await?;
        scram.verify_server_final(&server_final)?;
        Ok(())
    }

    /// Query broker & partition leader metadata (`Metadata` key 3, negotiated v4..v1).
    ///
    /// When the broker advertises v4 (required on Kafka 4.0+ / Confluent Platform 8.0+
    /// per KIP-896), sends `Metadata` v4 with `allow_auto_topic_creation = false`
    /// so misconfigured topics never auto-create rogue topics on the cluster.
    pub async fn metadata(&mut self, topics: &[String]) -> Result<MetadataResponse, WireError> {
        let version = self.negotiated_metadata_version();
        let mut w = WireWriter::with_capacity(64);
        w.write_i32(i32::try_from(topics.len()).map_err(|_| {
            WireError::Protocol("topic list length exceeds i32::MAX".into())
        })?);
        for t in topics {
            w.write_string(t)?;
        }
        if version >= 4 {
            // allow_auto_topic_creation = false (BOOLEAN)
            w.write_i8(0);
        }

        let resp = self.send_rpc(API_KEY_METADATA, version, w.as_slice()).await?;
        let mut r = WireReader::new(&resp);

        if version >= 3 {
            let _throttle_time_ms = r.read_i32()?;
        }

        let broker_count = r.read_array_len()?;
        let mut brokers = Vec::with_capacity(broker_count);
        for _ in 0..broker_count {
            let node_id = r.read_i32()?;
            let host = r.read_string()?;
            let port = r.read_i32()?;
            let rack = r.read_nullable_string()?;
            brokers.push(BrokerMetadata {
                node_id,
                host,
                port,
                rack,
            });
        }
        if version >= 2 {
            let _cluster_id = r.read_nullable_string()?;
        }
        let controller_id = r.read_i32()?;

        let topic_count = r.read_array_len()?;
        let mut out_topics = Vec::with_capacity(topic_count);
        for _ in 0..topic_count {
            let error_code = r.read_i16()?;
            let name = r.read_string()?;
            let is_internal = r.read_i8()? != 0;
            let part_count = r.read_array_len()?;
            let mut partitions = Vec::with_capacity(part_count);
            for _ in 0..part_count {
                let p_err = r.read_i16()?;
                let partition_id = r.read_i32()?;
                let leader_id = r.read_i32()?;
                let replicas = r.read_i32_array()?;
                let isr = r.read_i32_array()?;
                partitions.push(PartitionMetadata {
                    error_code: p_err,
                    partition_id,
                    leader_id,
                    replicas,
                    isr,
                });
            }
            out_topics.push(TopicMetadata {
                error_code,
                name,
                is_internal,
                partitions,
            });
        }

        Ok(MetadataResponse {
            brokers,
            controller_id,
            topics: out_topics,
        })
    }

    /// Query earliest (`-2`), latest (`-1`), or timestamp offsets (`ListOffsets` key 2, v1).
    pub async fn list_offsets(
        &mut self,
        requests: &[(&str, &[(i32, i64)])],
    ) -> Result<Vec<PartitionOffset>, WireError> {
        let mut w = WireWriter::with_capacity(64);
        w.write_i32(-1); // replica_id = -1 for consumer
        w.write_i32(i32::try_from(requests.len()).map_err(|_| {
            WireError::Protocol("ListOffsets topic count exceeds i32::MAX".into())
        })?);
        for (topic, partitions) in requests {
            w.write_string(topic)?;
            w.write_i32(i32::try_from(partitions.len()).map_err(|_| {
                WireError::Protocol("ListOffsets partition count exceeds i32::MAX".into())
            })?);
            for &(partition, timestamp) in *partitions {
                w.write_i32(partition);
                w.write_i64(timestamp);
            }
        }

        let resp = self.send_rpc(API_KEY_LIST_OFFSETS, 1, w.as_slice()).await?;
        let mut r = WireReader::new(&resp);
        let topic_count = r.read_array_len()?;
        let mut out = Vec::new();
        for _ in 0..topic_count {
            let topic = r.read_string()?;
            let part_count = r.read_array_len()?;
            for _ in 0..part_count {
                let partition = r.read_i32()?;
                let error_code = r.read_i16()?;
                let timestamp = r.read_i64()?;
                let offset = r.read_i64()?;
                out.push(PartitionOffset {
                    topic: topic.clone(),
                    partition,
                    error_code,
                    timestamp,
                    offset,
                });
            }
        }
        Ok(out)
    }

    /// Fetch record batches (`Fetch` key 1, v4).
    pub async fn fetch(
        &mut self,
        max_wait_ms: i32,
        min_bytes: i32,
        max_bytes: i32,
        topics: &[(&str, &[FetchPartitionRequest])],
    ) -> Result<Vec<FetchPartitionResponse>, WireError> {
        // Track requested fetch_offset per (topic, partition) so we filter out
        // records with offset < requested_fetch_offset when brokers return an
        // entire batch starting earlier than the requested offset.
        let mut requested_offsets: HashMap<(&str, i32), i64> = HashMap::new();

        let mut w = WireWriter::with_capacity(128);
        w.write_i32(-1); // replica_id
        w.write_i32(max_wait_ms);
        w.write_i32(min_bytes);
        w.write_i32(max_bytes);
        w.write_i8(0); // isolation_level = READ_UNCOMMITTED
        w.write_i32(i32::try_from(topics.len()).map_err(|_| {
            WireError::Protocol("Fetch topic count exceeds i32::MAX".into())
        })?);
        for (topic, partitions) in topics {
            w.write_string(topic)?;
            w.write_i32(i32::try_from(partitions.len()).map_err(|_| {
                WireError::Protocol("Fetch partition count exceeds i32::MAX".into())
            })?);
            for p in *partitions {
                requested_offsets.insert((*topic, p.partition), p.fetch_offset);
                w.write_i32(p.partition);
                w.write_i64(p.fetch_offset);
                w.write_i32(p.max_bytes);
            }
        }

        let resp = self.send_rpc(API_KEY_FETCH, 4, w.as_slice()).await?;
        let mut r = WireReader::new(&resp);
        let _throttle_time_ms = r.read_i32()?;
        let topic_count = r.read_array_len()?;
        let mut parts: Vec<(FetchPartitionResponse, Vec<u8>)> = Vec::new();
        for _ in 0..topic_count {
            let topic = r.read_string()?;
            let part_count = r.read_array_len()?;
            for _ in 0..part_count {
                let partition = r.read_i32()?;
                let error_code = r.read_i16()?;
                let high_watermark = r.read_i64()?;
                let last_stable_offset = r.read_i64()?;
                // aborted_transactions (nullable array)
                let aborted_count = r.read_nullable_array_len()?;
                for _ in 0..aborted_count {
                    let _producer_id = r.read_i64()?;
                    let _first_offset = r.read_i64()?;
                }
                let raw_records = r.read_nullable_bytes()?.unwrap_or_default();
                parts.push((
                    FetchPartitionResponse {
                        topic: topic.clone(),
                        partition,
                        error_code,
                        high_watermark,
                        last_stable_offset,
                        records: Vec::new(),
                        next_offset: None,
                        decode_failure: None,
                    },
                    raw_records,
                ));
            }
        }
        drop(resp);

        // Decode in the order the caller asked for, whatever order the broker
        // answered in: the first partition always has the whole budget, so a
        // caller that rotates its request order starves no partition.
        let request_rank: HashMap<(&str, i32), usize> = topics
            .iter()
            .flat_map(|(topic, ps)| ps.iter().map(move |p| (*topic, p.partition)))
            .enumerate()
            .map(|(rank, key)| (key, rank))
            .collect();
        parts.sort_by_key(|(resp, _)| {
            request_rank
                .get(&(resp.topic.as_str(), resp.partition))
                .copied()
                .unwrap_or(usize::MAX)
        });

        let mut budget = DecodeBudget::for_response();
        let mut results = Vec::with_capacity(parts.len());
        for (mut part, raw_records) in parts {
            if part.error_code == ERR_NONE && !raw_records.is_empty() {
                let min_offset = requested_offsets
                    .get(&(part.topic.as_str(), part.partition))
                    .copied()
                    .unwrap_or(0);
                let decoded = decode_partition_records(
                    &part.topic,
                    part.partition,
                    &raw_records,
                    min_offset,
                    &mut budget,
                );
                part.records = decoded.records;
                part.next_offset = decoded.next_offset;
                part.decode_failure = decoded.failure;
            }
            results.push(part);
        }
        Ok(results)
    }
}

fn parse_api_versions_response(
    buf: &[u8],
    version: i16,
) -> Result<Vec<ApiVersionRange>, WireError> {
    let mut r = WireReader::new(buf);
    let error_code = r.read_i16()?;
    if error_code != ERR_NONE {
        return Err(WireError::BrokerError {
            context: "ApiVersions",
            code: error_code,
        });
    }
    let count = r.read_array_len()?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let api_key = r.read_i16()?;
        let min_version = r.read_i16()?;
        let max_version = r.read_i16()?;
        out.push(ApiVersionRange {
            api_key,
            min_version,
            max_version,
        });
    }
    if version >= 1 && r.remaining() >= 4 {
        let _throttle_time_ms = r.read_i32()?;
    }
    Ok(out)
}

// ============================================================================
// RecordBatch v2 & Legacy MessageSet v0/v1 Decoding + Encoding
// ============================================================================

/// Result of decoding a Fetch `records` buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBatchBuffer {
    pub records: Vec<KafkaRecord>,
    pub next_offset: Option<i64>,
}

/// Record input used by [`encode_record_batch_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInput {
    pub offset_delta: i32,
    pub timestamp_delta: i64,
    pub key: Option<Vec<u8>>,
    pub value: Vec<u8>,
    pub headers: Vec<(String, Vec<u8>)>,
}

/// Encode a spec-compliant Kafka RecordBatch v2 frame (`magic == 2`, CRC32C,
/// varint/zigzag records, optional gzip compression).
pub fn encode_record_batch_v2(
    base_offset: i64,
    base_timestamp: i64,
    records: &[RecordInput],
    compression: Compression,
) -> Result<Vec<u8>, WireError> {
    let mut encoded_records = Vec::new();
    let mut last_offset_delta: i32 = 0;
    let mut max_timestamp: i64 = base_timestamp;

    for rec in records {
        if rec.offset_delta > last_offset_delta {
            last_offset_delta = rec.offset_delta;
        }
        let ts = base_timestamp.saturating_add(rec.timestamp_delta);
        if ts > max_timestamp {
            max_timestamp = ts;
        }

        let mut body = Vec::new();
        body.push(0u8); // record attributes
        write_varlong(&mut body, rec.timestamp_delta);
        write_varint(&mut body, rec.offset_delta);
        match &rec.key {
            Some(k) => {
                let len = i32::try_from(k.len())
                    .map_err(|_| WireError::Protocol("record key too large".into()))?;
                write_varint(&mut body, len);
                body.extend_from_slice(k);
            }
            None => write_varint(&mut body, -1),
        }
        let vlen = i32::try_from(rec.value.len())
            .map_err(|_| WireError::Protocol("record value too large".into()))?;
        write_varint(&mut body, vlen);
        body.extend_from_slice(&rec.value);

        let hcount = i32::try_from(rec.headers.len())
            .map_err(|_| WireError::Protocol("header count too large".into()))?;
        write_varint(&mut body, hcount);
        for (hk, hv) in &rec.headers {
            let hk_len = i32::try_from(hk.len())
                .map_err(|_| WireError::Protocol("header key too large".into()))?;
            write_varint(&mut body, hk_len);
            body.extend_from_slice(hk.as_bytes());
            let hv_len = i32::try_from(hv.len())
                .map_err(|_| WireError::Protocol("header value too large".into()))?;
            write_varint(&mut body, hv_len);
            body.extend_from_slice(hv);
        }

        let rec_len = i32::try_from(body.len())
            .map_err(|_| WireError::Protocol("encoded record exceeds i32::MAX".into()))?;
        write_varint(&mut encoded_records, rec_len);
        encoded_records.extend_from_slice(&body);
    }

    let payload = match compression {
        Compression::None => encoded_records,
        Compression::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&encoded_records)?;
            enc.finish()?
        }
        Compression::Snappy => snappy_xerial_encode(&encoded_records)?,
        Compression::Lz4 => lz4_frame_encode(&encoded_records),
        Compression::Zstd => {
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
            enc.write_all(&encoded_records)?;
            enc.finish()?
        }
    };

    // Build everything from `attributes` onward so we can compute CRC32C.
    let mut crc_region = WireWriter::with_capacity(40 + payload.len());
    crc_region.write_i16(compression.bits()); // attributes
    crc_region.write_i32(last_offset_delta);
    crc_region.write_i64(base_timestamp);
    crc_region.write_i64(max_timestamp);
    crc_region.write_i64(-1); // producer_id
    crc_region.write_i16(-1); // producer_epoch
    crc_region.write_i32(-1); // base_sequence
    crc_region.write_i32(
        i32::try_from(records.len())
            .map_err(|_| WireError::Protocol("records_count exceeds i32::MAX".into()))?,
    );
    crc_region.write_raw(payload.as_slice());

    let crc = crc32c(crc_region.as_slice());
    let batch_length = i32::try_from(4 + 1 + 4 + crc_region.as_slice().len())
        .map_err(|_| WireError::Protocol("RecordBatch length exceeds i32::MAX".into()))?;

    let mut out = WireWriter::with_capacity(12 + batch_length as usize);
    out.write_i64(base_offset);
    out.write_i32(batch_length);
    out.write_i32(0); // partition_leader_epoch
    out.write_i8(2); // magic = 2
    out.write_u32(crc);
    out.write_raw(crc_region.as_slice());
    Ok(out.into_vec())
}

/// Maximum nesting depth for legacy compressed MessageSet v0/v1 wrappers.
const MAX_LEGACY_NESTING_DEPTH: u8 = 2;

/// Decode one or more consecutive RecordBatches (v2) or legacy MessageSets (v0/v1).
pub fn decode_records_buffer(
    topic: &str,
    partition: i32,
    buf: &[u8],
) -> Result<DecodedBatchBuffer, WireError> {
    let mut out = DecodedBatchBuffer {
        records: Vec::new(),
        next_offset: None,
    };
    decode_batches(topic, partition, buf, 0, &mut DecodeBudget::for_response(), &mut out)
        .map_err(|stop| stop.error)?;
    Ok(out)
}

/// What is left of the per-response decode limits.
#[derive(Clone, Copy)]
struct DecodeBudget {
    decompressed: usize,
    overhead: usize,
    untouched: bool,
}

impl DecodeBudget {
    fn for_response() -> Self {
        Self::new(
            MAX_DECOMPRESSED_RESPONSE_BYTES,
            MAX_RESPONSE_RECORD_OVERHEAD_BYTES,
        )
    }

    fn new(decompressed: usize, overhead: usize) -> Self {
        Self {
            decompressed,
            overhead,
            untouched: true,
        }
    }

    fn charge_overhead(&mut self, bytes: usize) -> Result<(), WireError> {
        self.untouched = false;
        self.overhead = self
            .overhead
            .checked_sub(bytes)
            .ok_or(WireError::ResponseBudgetExhausted)?;
        Ok(())
    }

    fn charge_record(&mut self, topic: &str) -> Result<(), WireError> {
        self.charge_overhead(std::mem::size_of::<KafkaRecord>() + topic.len())
    }

    fn decompress(&mut self, codec: u8, data: &[u8]) -> Result<Vec<u8>, WireError> {
        self.untouched = false;
        let limit = self.decompressed.min(MAX_DECOMPRESSED_BATCH_BYTES);
        let out = match codec {
            1 => gunzip_bounded(data, limit),
            2 => snappy_decompress_bounded(data, limit),
            3 => lz4_frame_decompress_bounded(data, limit),
            4 => zstd_decompress_bounded(data, limit),
            other => Err(WireError::UnsupportedCompression(format!(
                "unknown codec {other}"
            ))),
        }
        .map_err(|e| match e {
            WireError::DecompressedTooLarge if limit < MAX_DECOMPRESSED_BATCH_BYTES => {
                WireError::ResponseBudgetExhausted
            }
            e => e,
        })?;
        self.decompressed -= out.len();
        Ok(out)
    }
}

/// Why [`decode_batches`] stopped, and where the batch it stopped at sits.
struct DecodeStop {
    error: WireError,
    /// No budget had been used when the batch was tried, so it cannot be decoded
    /// at all, however often it is fetched.
    had_full_budget: bool,
    /// Offset after the batch, when its (or the following batch's) header says so.
    skip_to: Option<i64>,
}

impl WireError {
    /// True only for an error that proves a complete batch is damaged or over a
    /// hard size limit. Everything else, also a new kind of error, is kept.
    fn proves_batch_unusable(&self) -> bool {
        matches!(
            self,
            Self::Protocol(_)
                | Self::CrcMismatch { .. }
                | Self::DecompressedTooLarge
                | Self::RecordOverheadTooLarge
                | Self::TooManyEntries(_)
        )
    }
}

struct DecodedPartition {
    records: Vec<KafkaRecord>,
    next_offset: Option<i64>,
    failure: Option<DecodeFailure>,
}

/// Decode one partition of a Fetch response starting at `min_offset`.
///
/// Good batches ahead of a bad one are returned, so the bad batch is at the head
/// of the next fetch. `failure` is set only when the bad batch IS at the head.
/// A batch that merely ran into the shared response budget is left for the next
/// poll without an error.
fn decode_partition_records(
    topic: &str,
    partition: i32,
    buf: &[u8],
    min_offset: i64,
    budget: &mut DecodeBudget,
) -> DecodedPartition {
    let mut out = DecodedBatchBuffer {
        records: Vec::new(),
        next_offset: None,
    };
    let stop = decode_batches(topic, partition, buf, 0, budget, &mut out).err();
    out.records.retain(|rec| rec.offset >= min_offset);
    let progressed = out.next_offset.is_some_and(|next| next > min_offset);
    let failure = stop.filter(|_| !progressed).and_then(|stop| {
        let error = match stop.error {
            WireError::ResponseBudgetExhausted if !stop.had_full_budget => return None,
            WireError::ResponseBudgetExhausted => WireError::RecordOverheadTooLarge,
            other => other,
        };
        let kind = match &error {
            WireError::CutOffBatch { needed } => DecodeFailureKind::CutOff { needed: *needed },
            e if e.proves_batch_unusable() => DecodeFailureKind::Unusable {
                skip_to: stop
                    .skip_to
                    .filter(|&to| to > min_offset)
                    .unwrap_or_else(|| min_offset.saturating_add(1)),
            },
            _ => DecodeFailureKind::Unreadable,
        };
        Some(DecodeFailure {
            error: error.to_string(),
            kind,
        })
    });
    DecodedPartition {
        records: out.records,
        next_offset: out.next_offset,
        failure,
    }
}

/// Offset right after the batch at `pos`. A damaged header must not make us skip
/// good data, so it is taken from the first of these that can be trusted:
/// the next batch when that one is intact, the batch's own header when its
/// checksum is right, else the smaller of the two counts in its header.
fn offset_after_batch(buf: &[u8], pos: usize) -> Option<i64> {
    let i64_at = |at: usize| Some(i64::from_be_bytes(buf.get(at..at + 8)?.try_into().ok()?));
    let i32_at = |at: usize| Some(i32::from_be_bytes(buf.get(at..at + 4)?.try_into().ok()?));
    let end_of = |at: usize| {
        let len = usize::try_from(i32_at(at + 8)?).ok()?;
        at.checked_add(12)?.checked_add(len).filter(|&end| end <= buf.len())
    };
    // Magic 2, at least a full header, and the right CRC-32C.
    let intact = |at: usize, end: usize| {
        end - at >= 61
            && buf[at + 16] == 2
            && i32_at(at + 17).is_some_and(|crc| crc as u32 == crc32c(&buf[at + 21..end]))
    };
    let base = i64_at(pos)?;
    let end = end_of(pos)?;
    if end_of(end).is_some_and(|next_end| intact(end, next_end)) {
        if let Some(next_base) = i64_at(end).filter(|&next| next > base) {
            return Some(next_base);
        }
    }
    if *buf.get(pos + 16)? != 2 {
        return base.checked_add(1);
    }
    let offsets = i64::from(i32_at(pos + 23)?).checked_add(1)?;
    let offsets = if intact(pos, end) {
        offsets
    } else {
        // Same bound as `records_count`.
        offsets.min(i64::from(i32_at(pos + 57)?)).min(1_000_000)
    };
    base.checked_add(offsets.max(1))
}

/// Decode consecutive batches into `out`. On error `out` keeps every batch
/// before the failing one and nothing of the failing one.
fn decode_batches(
    topic: &str,
    partition: i32,
    buf: &[u8],
    depth: u8,
    budget: &mut DecodeBudget,
    out: &mut DecodedBatchBuffer,
) -> Result<(), DecodeStop> {
    let mut pos = 0usize;
    let mut batches_seen = 0usize;
    while pos < buf.len() {
        let had_full_budget = budget.untouched;
        let before = *budget;
        let kept = out.records.len();
        match decode_batch_at(topic, partition, buf, pos, depth, batches_seen, budget, &mut out.records) {
            Ok(Some((batch_next, len))) => {
                out.next_offset = Some(out.next_offset.map_or(batch_next, |p| p.max(batch_next)));
                pos += len;
                batches_seen += 1;
            }
            // Trailing partial batch.
            Ok(None) => break,
            Err(error) => {
                out.records.truncate(kept);
                // The failed batch's memory is freed again. An exhausted budget
                // stays exhausted, so the rest of the response is not
                // decompressed for nothing.
                if !matches!(error, WireError::ResponseBudgetExhausted) {
                    *budget = before;
                }
                return Err(DecodeStop {
                    error,
                    had_full_budget,
                    skip_to: offset_after_batch(buf, pos),
                });
            }
        }
    }
    Ok(())
}

/// Only the Fetch response itself can be cut off. Inside a compressed wrapper,
/// which arrived whole, missing bytes are damage.
fn cut_off(depth: u8, needed: Option<usize>) -> WireError {
    if depth == 0 {
        WireError::CutOffBatch { needed }
    } else {
        WireError::Protocol("truncated message inside a compressed MessageSet".into())
    }
}

/// Decode the batch at `pos`; returns its next offset and encoded length, or
/// `None` for the trailing partial batch Kafka may append after a complete one.
#[allow(clippy::too_many_arguments)]
fn decode_batch_at(
    topic: &str,
    partition: i32,
    buf: &[u8],
    pos: usize,
    depth: u8,
    batches_seen: usize,
    budget: &mut DecodeBudget,
    records: &mut Vec<KafkaRecord>,
) -> Result<Option<(i64, usize)>, WireError> {
    if depth > MAX_LEGACY_NESTING_DEPTH {
        return Err(WireError::UnsupportedCompression(
            "compressed legacy MessageSet nesting depth exceeded".into(),
        ));
    }
    let remaining = buf.len() - pos;
    if remaining < 12 {
        // Trailing partial record header allowed by Kafka Fetch framing
        // after at least one complete batch has been decoded.
        if batches_seen > 0 {
            return Ok(None);
        }
        return Err(cut_off(depth, None));
    }

    let base_offset = i64::from_be_bytes(buf[pos..pos + 8].try_into().expect("8 bytes"));
    let batch_len_i32 = i32::from_be_bytes(buf[pos + 8..pos + 12].try_into().expect("4 bytes"));
    if batch_len_i32 < 0 {
        return Err(WireError::Protocol(format!(
            "negative record batch length {batch_len_i32}"
        )));
    }
    let batch_len = batch_len_i32 as usize;
    let total_len = 12usize
        .checked_add(batch_len)
        .ok_or_else(|| WireError::Protocol("batch length overflow".into()))?;

    if total_len > remaining {
        if batches_seen > 0 {
            return Ok(None);
        }
        return Err(cut_off(depth, Some(total_len)));
    }
    if batch_len < 5 {
        return Err(WireError::Protocol(
            "record batch too short to hold magic byte".into(),
        ));
    }

    // Both RecordBatch v2 (offset(8)+len(4)+epoch(4)+magic(1)) and
    // MessageSet v0/v1 (offset(8)+len(4)+crc(4)+magic(1)) store `magic` at pos + 16.
    let magic = buf[pos + 16] as i8;
    let entry = &buf[pos..pos + total_len];
    let next_offset = match magic {
        2 => decode_record_batch_v2(topic, partition, entry, budget, records)?,
        0 | 1 => decode_legacy_message(
            topic,
            partition,
            base_offset,
            &entry[12..],
            depth,
            budget,
            records,
        )?,
        other => return Err(WireError::UnsupportedMagic(other)),
    };
    Ok(Some((next_offset, total_len)))
}

fn decode_record_batch_v2(
    topic: &str,
    partition: i32,
    entry: &[u8],
    budget: &mut DecodeBudget,
    out: &mut Vec<KafkaRecord>,
) -> Result<i64, WireError> {
    // 12 (base_offset + batch_length) + 49 (header fields) = 61 bytes minimum.
    if entry.len() < 61 {
        return Err(WireError::Protocol(
            "RecordBatch v2 shorter than 61-byte header".into(),
        ));
    }
    let mut r = WireReader::new(entry);
    let base_offset = r.read_i64()?;
    let _batch_length = r.read_i32()?;
    let _partition_leader_epoch = r.read_i32()?;
    let magic = r.read_i8()?;
    if magic != 2 {
        return Err(WireError::UnsupportedMagic(magic));
    }
    let expected_crc = r.read_u32()?;
    let crc_start = r.position();
    let actual_crc = crc32c(&entry[crc_start..]);
    if actual_crc != expected_crc {
        return Err(WireError::CrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let attributes = r.read_i16()?;
    let last_offset_delta = r.read_i32()?;
    let base_timestamp = r.read_i64()?;
    let _max_timestamp = r.read_i64()?;
    let _producer_id = r.read_i64()?;
    let _producer_epoch = r.read_i16()?;
    let _base_sequence = r.read_i32()?;
    let records_count = r.read_i32()?;

    if records_count < 0 {
        return Err(WireError::Protocol(format!(
            "RecordBatch v2 invalid records_count {records_count}"
        )));
    }
    if records_count > 1_000_000 {
        return Err(WireError::TooManyEntries(format!("{records_count} records")));
    }

    let next_offset = base_offset
        .saturating_add(i64::from(last_offset_delta.max(0)))
        .saturating_add(1);

    // Bit 5 (0x20) marks a transactional control batch (commit/abort marker).
    // Do not emit control records to downstream SIEM sinks, but still advance next_offset.
    if (attributes & 0x20) != 0 {
        return Ok(next_offset);
    }

    let compressed_payload = &entry[r.position()..];
    let raw_records: Vec<u8>;
    let records_slice: &[u8] = match (attributes & 0x07) as u8 {
        0 => compressed_payload,
        codec => {
            raw_records = budget.decompress(codec, compressed_payload)?;
            &raw_records
        }
    };

    let mut rr = WireReader::new(records_slice);
    for _ in 0..records_count {
        budget.charge_record(topic)?;
        let rec_len = rr.read_varint()?;
        if rec_len < 0 {
            return Err(WireError::Protocol(
                "negative record length in RecordBatch v2".into(),
            ));
        }
        let rec_slice = rr.read_exact_slice(rec_len as usize)?;
        let mut rec_r = WireReader::new(rec_slice);
        let _rec_attrs = rec_r.read_i8()?;
        let ts_delta = rec_r.read_varlong()?;
        let offset_delta = rec_r.read_varint()?;

        let key_len = rec_r.read_varint()?;
        let key = if key_len < 0 {
            None
        } else {
            Some(rec_r.read_exact_slice(key_len as usize)?.to_vec())
        };

        let val_len = rec_r.read_varint()?;
        let value = if val_len < 0 {
            Vec::new()
        } else {
            rec_r.read_exact_slice(val_len as usize)?.to_vec()
        };

        let header_count = rec_r.read_varint()?;
        if header_count < 0 {
            return Err(WireError::Protocol(format!(
                "invalid Record v2 header count {header_count}"
            )));
        }
        if header_count > 10_000 {
            return Err(WireError::TooManyEntries(format!(
                "{header_count} headers on one record"
            )));
        }
        budget.charge_overhead(
            header_count as usize * std::mem::size_of::<(String, Vec<u8>)>(),
        )?;
        let mut headers = Vec::with_capacity(header_count as usize);
        for _ in 0..header_count {
            let hk_len = rec_r.read_varint()?;
            if hk_len < 0 {
                return Err(WireError::Protocol("negative header key length".into()));
            }
            let hk_bytes = rec_r.read_exact_slice(hk_len as usize)?;
            let hk = String::from_utf8_lossy(hk_bytes).into_owned();
            let hv_len = rec_r.read_varint()?;
            let hv = if hv_len < 0 {
                Vec::new()
            } else {
                rec_r.read_exact_slice(hv_len as usize)?.to_vec()
            };
            headers.push((hk, hv));
        }

        out.push(KafkaRecord {
            topic: topic.to_string(),
            partition,
            offset: base_offset.saturating_add(i64::from(offset_delta)),
            timestamp_ms: base_timestamp.saturating_add(ts_delta),
            key,
            value,
            headers,
        });
    }

    Ok(next_offset)
}

fn decode_legacy_message(
    topic: &str,
    partition: i32,
    offset: i64,
    body: &[u8],
    depth: u8,
    budget: &mut DecodeBudget,
    out: &mut Vec<KafkaRecord>,
) -> Result<i64, WireError> {
    let mut r = WireReader::new(body);
    let _crc = r.read_u32()?;
    let magic = r.read_i8()?;
    let attributes = r.read_i8()?;
    let timestamp_ms = if magic == 1 { r.read_i64()? } else { 0 };
    let key = r.read_nullable_bytes()?;
    let value = r.read_nullable_bytes()?.unwrap_or_default();

    let compression = attributes & 0x07;
    match compression {
        0 => {
            budget.charge_record(topic)?;
            out.push(KafkaRecord {
                topic: topic.to_string(),
                partition,
                offset,
                timestamp_ms,
                key,
                value,
                headers: Vec::new(),
            });
            Ok(offset.saturating_add(1))
        }
        1..=4 => {
            let decompressed = budget.decompress(compression as u8, &value)?;
            let mut inner = DecodedBatchBuffer {
                records: Vec::new(),
                next_offset: None,
            };
            decode_batches(topic, partition, &decompressed, depth + 1, budget, &mut inner)
                .map_err(|stop| stop.error)?;
            // For magic == 1 compressed wrapper messages, Kafka stores relative
            // inner offsets where the last inner message maps to `offset`.
            if magic == 1 && !inner.records.is_empty() {
                let last_inner_offset = inner.records.last().map(|rec| rec.offset).unwrap_or(0);
                let base = offset.saturating_sub(last_inner_offset);
                for mut rec in inner.records {
                    rec.offset = base.saturating_add(rec.offset);
                    out.push(rec);
                }
            } else {
                out.extend(inner.records);
            }
            Ok(offset.saturating_add(1))
        }
        other => Err(WireError::UnsupportedCompression(format!(
            "legacy codec {other}"
        ))),
    }
}

/// Xerial `snappy-java` Kafka framing magic header (`\x82SNAPPY\x00`).
const XERIAL_SNAPPY_MAGIC: &[u8; 8] = b"\x82SNAPPY\x00";

/// Standard LZ4 Frame Format magic (little-endian `0x184D2204`).
const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;

/// Maximum Zstd decompression window log (`2^23 = 8 MiB`) to prevent crafted
/// frame headers from allocating excessive memory per batch.
const MAX_ZSTD_WINDOW_LOG: u32 = 23;

fn gunzip_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, WireError> {
    let decoder = MultiGzDecoder::new(data);
    let mut limited = decoder.take((limit as u64) + 1);
    let mut out = Vec::new();
    limited.read_to_end(&mut out).map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::UnexpectedEof => WireError::Protocol(format!("corrupt gzip data: {e}")),
        _ => WireError::Io(e),
    })?;
    if out.len() > limit {
        return Err(WireError::DecompressedTooLarge);
    }
    Ok(out)
}

/// zstd reports every failure as text. Only these say that the data is damaged;
/// the others (an unsupported frame, a window that is too large, no memory) may
/// come from a good batch.
fn zstd_error(e: std::io::Error) -> WireError {
    const DAMAGED: &[&str] = &[
        "Data corruption detected",
        "Restored data doesn't match checksum",
        "Src size is incorrect",
    ];
    let text = e.to_string();
    if e.kind() == std::io::ErrorKind::UnexpectedEof || DAMAGED.iter().any(|d| text.contains(d)) {
        WireError::Protocol(format!("corrupt zstd data: {text}"))
    } else {
        WireError::UnsupportedCompression(format!("zstd: {text}"))
    }
}

fn zstd_decompress_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, WireError> {
    let mut decoder = zstd::stream::read::Decoder::new(data)?;
    decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
    let mut limited = decoder.take((limit as u64) + 1);
    let mut out = Vec::new();
    limited.read_to_end(&mut out).map_err(zstd_error)?;
    if out.len() > limit {
        return Err(WireError::DecompressedTooLarge);
    }
    Ok(out)
}

/// Decode both Xerial Kafka Snappy framing (`\x82SNAPPY\x00` + version/compat +
/// `[i32 chunk_len][snappy_block]` chunks) and raw Snappy blocks, enforcing
/// `limit` BEFORE allocating per-chunk output buffers.
fn snappy_decompress_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, WireError> {
    let mut decoder = snap::raw::Decoder::new();
    if data.starts_with(XERIAL_SNAPPY_MAGIC) {
        if data.len() < 16 {
            return Err(WireError::Protocol(
                "truncated Xerial Snappy header (expected >= 16 bytes)".into(),
            ));
        }
        let mut pos = 16usize;
        let mut out = Vec::new();
        while pos < data.len() {
            if pos + 4 > data.len() {
                return Err(WireError::Protocol(
                    "truncated Xerial Snappy chunk length".into(),
                ));
            }
            let chunk_len_i32 =
                i32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            if chunk_len_i32 <= 0 {
                return Err(WireError::Protocol(format!(
                    "invalid Xerial Snappy chunk length {chunk_len_i32}"
                )));
            }
            let chunk_len = chunk_len_i32 as usize;
            let end = pos
                .checked_add(chunk_len)
                .ok_or_else(|| WireError::Protocol("Xerial Snappy chunk length overflow".into()))?;
            if end > data.len() {
                return Err(WireError::Protocol(
                    "truncated Xerial Snappy chunk payload".into(),
                ));
            }
            let chunk = &data[pos..end];
            pos = end;

            let uncompressed_len = snap::raw::decompress_len(chunk)
                .map_err(|e| WireError::Protocol(format!("invalid Snappy chunk header: {e}")))?;
            let new_len = out
                .len()
                .checked_add(uncompressed_len)
                .ok_or(WireError::DecompressedTooLarge)?;
            if new_len > limit {
                return Err(WireError::DecompressedTooLarge);
            }
            let start = out.len();
            out.resize(new_len, 0);
            let written = decoder
                .decompress(chunk, &mut out[start..])
                .map_err(|e| WireError::Protocol(format!("Snappy chunk decompress failed: {e}")))?;
            out.truncate(start + written);
        }
        return Ok(out);
    }

    // Raw Snappy block (non-Xerial producers / legacy frames).
    let uncompressed_len = snap::raw::decompress_len(data)
        .map_err(|e| WireError::Protocol(format!("invalid raw Snappy header: {e}")))?;
    if uncompressed_len > limit {
        return Err(WireError::DecompressedTooLarge);
    }
    let mut out = vec![0u8; uncompressed_len];
    let written = decoder
        .decompress(data, &mut out)
        .map_err(|e| WireError::Protocol(format!("raw Snappy decompress failed: {e}")))?;
    out.truncate(written);
    Ok(out)
}

/// Encode bytes into standard Kafka Xerial Snappy framing (`\x82SNAPPY\x00`).
fn snappy_xerial_encode(data: &[u8]) -> Result<Vec<u8>, WireError> {
    const CHUNK_SIZE: usize = 32 * 1024;
    let mut out = Vec::with_capacity(16 + data.len());
    out.extend_from_slice(XERIAL_SNAPPY_MAGIC);
    out.extend_from_slice(&1u32.to_be_bytes()); // version
    out.extend_from_slice(&1u32.to_be_bytes()); // minimum compatible version
    let mut enc = snap::raw::Encoder::new();
    for chunk in data.chunks(CHUNK_SIZE) {
        let compressed = enc
            .compress_vec(chunk)
            .map_err(|e| WireError::Protocol(format!("Snappy compress failed: {e}")))?;
        let len = i32::try_from(compressed.len())
            .map_err(|_| WireError::Protocol("Snappy chunk exceeds i32::MAX".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&compressed);
    }
    Ok(out)
}

/// Pure-Rust, zero-`unsafe` xxHash32 (used by LZ4 Frame header/block/content checksums).
fn xxh32(input: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    let len = input.len();
    let mut pos = 0usize;
    let mut h32: u32;

    if len >= 16 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);

        while pos + 16 <= len {
            let k1 = u32::from_le_bytes([
                input[pos],
                input[pos + 1],
                input[pos + 2],
                input[pos + 3],
            ]);
            let k2 = u32::from_le_bytes([
                input[pos + 4],
                input[pos + 5],
                input[pos + 6],
                input[pos + 7],
            ]);
            let k3 = u32::from_le_bytes([
                input[pos + 8],
                input[pos + 9],
                input[pos + 10],
                input[pos + 11],
            ]);
            let k4 = u32::from_le_bytes([
                input[pos + 12],
                input[pos + 13],
                input[pos + 14],
                input[pos + 15],
            ]);
            v1 = v1.wrapping_add(k1.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v2 = v2.wrapping_add(k2.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v3 = v3.wrapping_add(k3.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v4 = v4.wrapping_add(k4.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            pos += 16;
        }

        h32 = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        h32 = seed.wrapping_add(P5);
    }

    h32 = h32.wrapping_add(len as u32);

    while pos + 4 <= len {
        let k = u32::from_le_bytes([
            input[pos],
            input[pos + 1],
            input[pos + 2],
            input[pos + 3],
        ]);
        h32 = h32
            .wrapping_add(k.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        pos += 4;
    }

    while pos < len {
        h32 = h32
            .wrapping_add(u32::from(input[pos]).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        pos += 1;
    }

    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(P2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(P3);
    h32 ^= h32 >> 16;
    h32
}

/// Pure-Rust, zero-`unsafe` LZ4 Frame Format decoder (`0x184D2204` magic)
/// enforcing [`MAX_DECOMPRESSED_BATCH_BYTES`] and bounds checks on every
/// literal/match offset & length, plus support for the legacy Kafka LZ4 broken
/// header-checksum quirk (KAFKA-3160).
fn lz4_frame_decompress_bounded(data: &[u8], limit: usize) -> Result<Vec<u8>, WireError> {
    if data.is_empty() {
        return Err(WireError::Protocol("empty LZ4 frame".into()));
    }
    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < data.len() {
        let frame_start = pos;
        if pos + 4 > data.len() {
            return Err(WireError::Protocol("truncated LZ4 frame magic".into()));
        }
        let magic = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;

        // Skippable frames (0x184D2A50..=0x184D2A5F).
        if (0x184D_2A50..=0x184D_2A5F).contains(&magic) {
            if pos + 4 > data.len() {
                return Err(WireError::Protocol(
                    "truncated LZ4 skippable frame length".into(),
                ));
            }
            let skip_len =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                    as usize;
            pos += 4;
            let end = pos
                .checked_add(skip_len)
                .ok_or_else(|| WireError::Protocol("LZ4 skippable frame overflow".into()))?;
            if end > data.len() {
                return Err(WireError::Protocol(
                    "truncated LZ4 skippable frame payload".into(),
                ));
            }
            pos = end;
            continue;
        }

        if magic != LZ4_FRAME_MAGIC {
            return Err(WireError::Protocol(format!(
                "invalid LZ4 frame magic {magic:#010x}"
            )));
        }

        if pos + 2 > data.len() {
            return Err(WireError::Protocol("truncated LZ4 frame descriptor".into()));
        }
        let desc_start = pos;
        let flg = data[pos];
        let bd = data[pos + 1];
        pos += 2;

        // FLG layout: [Version(2)][B.Indep(1)][B.Checksum(1)][C.Size(1)][C.Checksum(1)][Reserved(1)][DictID(1)]
        if (flg >> 6) != 0b01 {
            return Err(WireError::UnsupportedCompression(format!(
                "unsupported LZ4 frame version {}",
                flg >> 6
            )));
        }
        if (flg & 0x02) != 0 {
            return Err(WireError::UnsupportedCompression(
                "LZ4 FLG reserved bit must be zero".into(),
            ));
        }
        let block_independent = (flg & 0x20) != 0;
        let has_block_checksum = (flg & 0x10) != 0;
        let has_content_size = (flg & 0x08) != 0;
        let has_content_checksum = (flg & 0x04) != 0;
        let has_dict_id = (flg & 0x01) != 0;

        if has_dict_id {
            return Err(WireError::UnsupportedCompression(
                "LZ4 preset dictionary frames are not supported".into(),
            ));
        }

        // BD layout: [0][Block MaxSize(3)][0000]
        if (bd & 0x8F) != 0 {
            return Err(WireError::UnsupportedCompression(format!(
                "invalid LZ4 BD reserved bits {bd:#04x}"
            )));
        }
        let block_max_size: usize = match (bd >> 4) & 0x07 {
            4 => 64 * 1024,
            5 => 256 * 1024,
            6 => 1024 * 1024,
            7 => 4 * 1024 * 1024,
            other => {
                return Err(WireError::UnsupportedCompression(format!(
                    "invalid LZ4 block max size code {other}"
                )));
            }
        };

        let expected_content_size = if has_content_size {
            if pos + 8 > data.len() {
                return Err(WireError::Protocol("truncated LZ4 content size".into()));
            }
            let sz = u64::from_le_bytes(data[pos..pos + 8].try_into().expect("8 bytes"));
            pos += 8;
            if sz > limit as u64 {
                return Err(WireError::DecompressedTooLarge);
            }
            Some(sz as usize)
        } else {
            None
        };

        if pos >= data.len() {
            return Err(WireError::Protocol("truncated LZ4 header checksum".into()));
        }
        let hc_actual = data[pos];
        let hc_standard = ((xxh32(&data[desc_start..pos], 0) >> 8) & 0xFF) as u8;
        // KAFKA-3160: legacy Kafka 0.8/0.9 LZ4 producer accidentally hashed the
        // 4-byte magic prefix along with the descriptor when computing HC.
        let hc_legacy_kafka = ((xxh32(&data[frame_start..pos], 0) >> 8) & 0xFF) as u8;
        if hc_actual != hc_standard && hc_actual != hc_legacy_kafka {
            return Err(WireError::Protocol(format!(
                "LZ4 header checksum mismatch: got {hc_actual:#04x}, expected {hc_standard:#04x}"
            )));
        }
        pos += 1;

        let frame_out_start = out.len();
        let mut saw_end_mark = false;

        while pos + 4 <= data.len() {
            let block_header =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            if block_header == 0 {
                saw_end_mark = true;
                break;
            }
            let is_uncompressed = (block_header & 0x8000_0000) != 0;
            let block_size = (block_header & 0x7FFF_FFFF) as usize;
            if block_size > block_max_size {
                return Err(WireError::Protocol(format!(
                    "LZ4 block size {block_size} exceeds BD max {block_max_size}"
                )));
            }
            let block_end = pos
                .checked_add(block_size)
                .ok_or_else(|| WireError::Protocol("LZ4 block size overflow".into()))?;
            if block_end > data.len() {
                return Err(WireError::Protocol("truncated LZ4 data block".into()));
            }
            let block_bytes = &data[pos..block_end];
            pos = block_end;

            if has_block_checksum {
                if pos + 4 > data.len() {
                    return Err(WireError::Protocol("truncated LZ4 block checksum".into()));
                }
                let expected_bchk =
                    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                let actual_bchk = xxh32(block_bytes, 0);
                if actual_bchk != expected_bchk {
                    return Err(WireError::Protocol(format!(
                        "LZ4 block checksum mismatch: expected {expected_bchk:#010x}, got {actual_bchk:#010x}"
                    )));
                }
            }

            if is_uncompressed {
                let new_len = out
                    .len()
                    .checked_add(block_bytes.len())
                    .ok_or(WireError::DecompressedTooLarge)?;
                if new_len > limit {
                    return Err(WireError::DecompressedTooLarge);
                }
                out.extend_from_slice(block_bytes);
            } else {
                lz4_decompress_block_bounded(
                    block_bytes,
                    block_independent,
                    frame_out_start,
                    limit,
                    &mut out,
                )?;
            }
        }

        if !saw_end_mark {
            return Err(WireError::Protocol("LZ4 frame missing EndMark".into()));
        }

        if has_content_checksum {
            if pos + 4 > data.len() {
                return Err(WireError::Protocol(
                    "truncated LZ4 content checksum".into(),
                ));
            }
            let expected_cchk =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            let actual_cchk = xxh32(&out[frame_out_start..], 0);
            if actual_cchk != expected_cchk {
                return Err(WireError::Protocol(format!(
                    "LZ4 content checksum mismatch: expected {expected_cchk:#010x}, got {actual_cchk:#010x}"
                )));
            }
        }

        if let Some(expected_sz) = expected_content_size {
            let actual_sz = out.len() - frame_out_start;
            if actual_sz != expected_sz {
                return Err(WireError::Protocol(format!(
                    "LZ4 content size mismatch: header declared {expected_sz}, decoded {actual_sz}"
                )));
            }
        }
    }

    Ok(out)
}

fn lz4_decompress_block_bounded(
    block: &[u8],
    block_independent: bool,
    frame_out_start: usize,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let block_out_start = out.len();
    let mut bp = 0usize;

    while bp < block.len() {
        let token = block[bp];
        bp += 1;

        // 1. Literal length
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                if bp >= block.len() {
                    return Err(WireError::Protocol(
                        "LZ4 truncated literal length extension".into(),
                    ));
                }
                let extra = block[bp];
                bp += 1;
                lit_len = lit_len
                    .checked_add(usize::from(extra))
                    .ok_or_else(|| WireError::Protocol("LZ4 literal length overflow".into()))?;
                if lit_len > limit {
                    return Err(WireError::DecompressedTooLarge);
                }
                if extra != 255 {
                    break;
                }
            }
        }

        let lit_end = bp
            .checked_add(lit_len)
            .ok_or_else(|| WireError::Protocol("LZ4 literal slice overflow".into()))?;
        if lit_end > block.len() {
            return Err(WireError::Protocol(
                "LZ4 literal extends past end of block".into(),
            ));
        }
        let after_lit = out
            .len()
            .checked_add(lit_len)
            .ok_or(WireError::DecompressedTooLarge)?;
        if after_lit > limit {
            return Err(WireError::DecompressedTooLarge);
        }
        out.extend_from_slice(&block[bp..lit_end]);
        bp = lit_end;

        // The final sequence in a valid LZ4 block ends right after literals.
        if bp == block.len() {
            break;
        }

        // 2. Match offset (u16 little-endian, 1..=65535)
        if bp + 2 > block.len() {
            return Err(WireError::Protocol("LZ4 truncated match offset".into()));
        }
        let offset = usize::from(u16::from_le_bytes([block[bp], block[bp + 1]]));
        bp += 2;
        if offset == 0 {
            return Err(WireError::Protocol("LZ4 zero match offset".into()));
        }
        let history_start = if block_independent {
            block_out_start
        } else {
            frame_out_start
        };
        let available = out.len().saturating_sub(history_start);
        if offset > available {
            return Err(WireError::Protocol(format!(
                "LZ4 match offset {offset} exceeds available history {available}"
            )));
        }

        // 3. Match length (4 + low nibble + extension bytes)
        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                if bp >= block.len() {
                    return Err(WireError::Protocol(
                        "LZ4 truncated match length extension".into(),
                    ));
                }
                let extra = block[bp];
                bp += 1;
                match_len = match_len
                    .checked_add(usize::from(extra))
                    .ok_or_else(|| WireError::Protocol("LZ4 match length overflow".into()))?;
                if match_len > limit {
                    return Err(WireError::DecompressedTooLarge);
                }
                if extra != 255 {
                    break;
                }
            }
        }

        let after_match = out
            .len()
            .checked_add(match_len)
            .ok_or(WireError::DecompressedTooLarge)?;
        if after_match > limit {
            return Err(WireError::DecompressedTooLarge);
        }

        // Byte-by-byte match copy naturally handles overlapping RLE copies (offset < match_len).
        let mut src = out.len() - offset;
        out.reserve(match_len);
        for _ in 0..match_len {
            let b = out[src];
            out.push(b);
            src += 1;
        }
    }

    Ok(())
}

/// Pure-Rust LZ4 Frame Format encoder (`0x184D2204`, B.Indep=1, C.Checksum=1, 64 KiB blocks).
fn lz4_frame_encode(data: &[u8]) -> Vec<u8> {
    const BLOCK_MAX: usize = 64 * 1024;
    let flg: u8 = 0x64; // version=01, B.Indep=1, C.Checksum=1
    let bd: u8 = 0x40; // 64 KiB max block size
    let hc = ((xxh32(&[flg, bd], 0) >> 8) & 0xFF) as u8;

    let mut out = Vec::with_capacity(15 + data.len());
    out.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
    out.push(flg);
    out.push(bd);
    out.push(hc);

    for chunk in data.chunks(BLOCK_MAX) {
        let compressed = lz4_compress_block(chunk);
        if compressed.len() < chunk.len() {
            out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&compressed);
        } else {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }

    out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
    out.extend_from_slice(&xxh32(data, 0).to_le_bytes()); // Content Checksum
    out
}

fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    const HASH_LOG: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_LOG;
    let mut table = [usize::MAX; HASH_SIZE];
    let mut out = Vec::with_capacity(input.len());

    let mut anchor = 0usize;
    let mut ip = 0usize;
    // Per LZ4 block format, the final 5 bytes must be literals and matches need 4 bytes.
    let mflimit = input.len().saturating_sub(12);
    let match_limit = input.len().saturating_sub(5);

    while ip <= mflimit && input.len() >= 13 {
        let seq = u32::from_le_bytes([input[ip], input[ip + 1], input[ip + 2], input[ip + 3]]);
        let h = ((seq.wrapping_mul(2_654_435_761u32)) >> (32 - HASH_LOG)) as usize;
        let candidate = table[h];
        table[h] = ip;

        if candidate != usize::MAX
            && ip > candidate
            && (ip - candidate) <= 65_535
            && input[candidate..candidate + 4] == input[ip..ip + 4]
        {
            let mut match_len = 4usize;
            while ip + match_len < match_limit
                && input[candidate + match_len] == input[ip + match_len]
            {
                match_len += 1;
            }

            let lit_len = ip - anchor;
            let ml_code = match_len - 4;
            let token = ((lit_len.min(15) as u8) << 4) | (ml_code.min(15) as u8);
            out.push(token);
            if lit_len >= 15 {
                let mut rem = lit_len - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }
            out.extend_from_slice(&input[anchor..ip]);
            let offset = (ip - candidate) as u16;
            out.extend_from_slice(&offset.to_le_bytes());
            if ml_code >= 15 {
                let mut rem = ml_code - 15;
                while rem >= 255 {
                    out.push(255);
                    rem -= 255;
                }
                out.push(rem as u8);
            }

            ip += match_len;
            anchor = ip;
        } else {
            ip += 1;
        }
    }

    // Emit final literals sequence (no match offset).
    let last_lit = input.len() - anchor;
    let token = (last_lit.min(15) as u8) << 4;
    out.push(token);
    if last_lit >= 15 {
        let mut rem = last_lit - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(&input[anchor..]);
    out
}

// ============================================================================
// Pure-Rust CRC32C (Castagnoli, reflected polynomial 0x82F63B78)
// ============================================================================

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Compute CRC32C (Castagnoli) checksum used by Kafka RecordBatch v2.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

// ============================================================================
// Wire Primitives (Big-Endian + ZigZag LEB128 Varints)
// ============================================================================

fn write_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = ((value << 1) ^ (value >> 31)) as u32;
    while (v & !0x7F) != 0 {
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn write_varlong(out: &mut Vec<u8>, value: i64) {
    let mut v = ((value << 1) ^ (value >> 63)) as u64;
    while (v & !0x7F) != 0 {
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_string(&mut self, s: &str) -> Result<(), WireError> {
        let len = i16::try_from(s.len())
            .map_err(|_| WireError::Protocol("Kafka STRING exceeds i16::MAX".into()))?;
        self.write_i16(len);
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn write_nullable_string(&mut self, s: Option<&str>) -> Result<(), WireError> {
        match s {
            Some(v) => self.write_string(v),
            None => {
                self.write_i16(-1);
                Ok(())
            }
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let len = i32::try_from(bytes.len())
            .map_err(|_| WireError::Protocol("Kafka BYTES exceeds i32::MAX".into()))?;
        self.write_i32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact_slice(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WireError::Protocol("buffer index overflow".into()))?;
        if end > self.buf.len() {
            return Err(WireError::Protocol(format!(
                "unexpected EOF: needed {len} bytes, only {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_i8(&mut self) -> Result<i8, WireError> {
        Ok(self.read_exact_slice(1)?[0] as i8)
    }

    fn read_i16(&mut self) -> Result<i16, WireError> {
        let s = self.read_exact_slice(2)?;
        Ok(i16::from_be_bytes([s[0], s[1]]))
    }

    fn read_i32(&mut self) -> Result<i32, WireError> {
        let s = self.read_exact_slice(4)?;
        Ok(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u32(&mut self) -> Result<u32, WireError> {
        let s = self.read_exact_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i64(&mut self) -> Result<i64, WireError> {
        let s = self.read_exact_slice(8)?;
        Ok(i64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_array_len(&mut self) -> Result<usize, WireError> {
        let len = self.read_i32()?;
        if len < 0 {
            return Err(WireError::Protocol(format!("negative array length {len}")));
        }
        let count = len as usize;
        // Sanity check against OOM pre-allocation: every element occupies at least 1 byte.
        if count > self.remaining() {
            return Err(WireError::Protocol(format!(
                "declared array length {count} exceeds remaining {} bytes",
                self.remaining()
            )));
        }
        Ok(count)
    }

    fn read_nullable_array_len(&mut self) -> Result<usize, WireError> {
        let len = self.read_i32()?;
        if len <= 0 {
            return Ok(0);
        }
        let count = len as usize;
        if count > self.remaining() {
            return Err(WireError::Protocol(format!(
                "declared nullable array length {count} exceeds remaining {} bytes",
                self.remaining()
            )));
        }
        Ok(count)
    }

    fn read_i32_array(&mut self) -> Result<Vec<i32>, WireError> {
        let count = self.read_array_len()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_i32()?);
        }
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String, WireError> {
        let len = self.read_i16()?;
        if len < 0 {
            return Err(WireError::Protocol(format!(
                "unexpected negative STRING length {len}"
            )));
        }
        let bytes = self.read_exact_slice(len as usize)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| WireError::Protocol("Kafka STRING is not valid UTF-8".into()))
    }

    fn read_nullable_string(&mut self) -> Result<Option<String>, WireError> {
        let len = self.read_i16()?;
        if len < 0 {
            return Ok(None);
        }
        let bytes = self.read_exact_slice(len as usize)?;
        let s = String::from_utf8(bytes.to_vec())
            .map_err(|_| WireError::Protocol("Kafka NULLABLE_STRING is not valid UTF-8".into()))?;
        Ok(Some(s))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, WireError> {
        let len = self.read_i32()?;
        if len < 0 {
            return Ok(Vec::new());
        }
        Ok(self.read_exact_slice(len as usize)?.to_vec())
    }

    fn read_nullable_bytes(&mut self) -> Result<Option<Vec<u8>>, WireError> {
        let len = self.read_i32()?;
        if len < 0 {
            return Ok(None);
        }
        Ok(Some(self.read_exact_slice(len as usize)?.to_vec()))
    }

    fn read_varint(&mut self) -> Result<i32, WireError> {
        let mut value: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let b = self.read_exact_slice(1)?[0];
            value |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(((value >> 1) as i32) ^ -((value & 1) as i32));
            }
            shift += 7;
        }
        Err(WireError::Protocol("varint exceeded 5 bytes".into()))
    }

    fn read_varlong(&mut self) -> Result<i64, WireError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..10 {
            let b = self.read_exact_slice(1)?[0];
            value |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(((value >> 1) as i64) ^ -((value & 1) as i64));
            }
            shift += 7;
        }
        Err(WireError::Protocol("varlong exceeded 10 bytes".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_iscsi_standard_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn record_batch_v2_round_trip_uncompressed_and_gzip() {
        let inputs = vec![
            RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: Some(b"k0".to_vec()),
                value: b"{\"msg\":\"hello\"}".to_vec(),
                headers: vec![("source_type".into(), b"syslog".to_vec())],
            },
            RecordInput {
                offset_delta: 1,
                timestamp_delta: 250,
                key: None,
                value: b"{\"msg\":\"world\"}".to_vec(),
                headers: vec![
                    ("tenant".into(), b"acme".to_vec()),
                    ("empty".into(), Vec::new()),
                ],
            },
        ];

        for compression in [
            Compression::None,
            Compression::Gzip,
            Compression::Snappy,
            Compression::Lz4,
            Compression::Zstd,
        ] {
            let encoded = encode_record_batch_v2(42, 1_700_000_000_000, &inputs, compression)
                .unwrap();
            let decoded = decode_records_buffer("security-logs", 3, &encoded).unwrap();
            assert_eq!(decoded.next_offset, Some(44), "codec={compression:?}");
            assert_eq!(decoded.records.len(), 2, "codec={compression:?}");
            assert_eq!(decoded.records[0].offset, 42);
            assert_eq!(decoded.records[0].timestamp_ms, 1_700_000_000_000);
            assert_eq!(decoded.records[0].key.as_deref(), Some(b"k0".as_slice()));
            assert_eq!(decoded.records[0].value, b"{\"msg\":\"hello\"}");
            assert_eq!(
                decoded.records[0].headers,
                vec![("source_type".to_string(), b"syslog".to_vec())]
            );
            assert_eq!(decoded.records[1].offset, 43);
            assert_eq!(decoded.records[1].timestamp_ms, 1_700_000_000_250);
            assert_eq!(decoded.records[1].key, None);
            assert_eq!(decoded.records[1].value, b"{\"msg\":\"world\"}");
            assert_eq!(decoded.records[1].headers.len(), 2);
        }
    }

    #[test]
    fn snappy_raw_and_xerial_and_zip_bomb_cap() {
        // 1. Raw Snappy block (without Xerial header) inside RecordBatch v2.
        let inner = encode_record_batch_v2(
            0,
            1_700_000_000_000,
            &[RecordInput {
                offset_delta: 0,
                timestamp_delta: 0,
                key: Some(b"k".to_vec()),
                value: b"raw-snappy-payload-repeated-repeated-repeated".to_vec(),
                headers: vec![("h".into(), b"v".to_vec())],
            }],
            Compression::None,
        )
        .unwrap();
        // Extract raw encoded records slice after the 61-byte RecordBatch v2 header.
        let raw_records_bytes = &inner[61..];
        let raw_snappy = snap::raw::Encoder::new()
            .compress_vec(raw_records_bytes)
            .unwrap();
        assert!(!raw_snappy.starts_with(XERIAL_SNAPPY_MAGIC));
        assert_eq!(snappy_decompress_bounded(&raw_snappy, MAX_DECOMPRESSED_BATCH_BYTES).unwrap(), raw_records_bytes);

        // Xerial framing round-trip.
        let xerial = snappy_xerial_encode(raw_records_bytes).unwrap();
        assert!(xerial.starts_with(XERIAL_SNAPPY_MAGIC));
        assert_eq!(snappy_decompress_bounded(&xerial, MAX_DECOMPRESSED_BATCH_BYTES).unwrap(), raw_records_bytes);

        // 2. Zip-bomb cap rejection: crafted raw Snappy varint claiming 200 MiB uncompressed.
        let claimed: usize = MAX_DECOMPRESSED_BATCH_BYTES + 1024;
        let mut bomb_raw = Vec::new();
        let mut v = claimed;
        while v >= 0x80 {
            bomb_raw.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        bomb_raw.push(v as u8);
        assert!(matches!(
            snappy_decompress_bounded(&bomb_raw, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::DecompressedTooLarge)
        ));

        // Same bomb wrapped in Xerial framing rejected before allocation.
        let mut bomb_xerial = Vec::new();
        bomb_xerial.extend_from_slice(XERIAL_SNAPPY_MAGIC);
        bomb_xerial.extend_from_slice(&1u32.to_be_bytes());
        bomb_xerial.extend_from_slice(&1u32.to_be_bytes());
        bomb_xerial.extend_from_slice(&(bomb_raw.len() as u32).to_be_bytes());
        bomb_xerial.extend_from_slice(&bomb_raw);
        assert!(matches!(
            snappy_decompress_bounded(&bomb_xerial, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::DecompressedTooLarge)
        ));
    }

    #[test]
    fn lz4_frame_standard_legacy_kafka_hc_rle_dependent_and_zip_bomb() {
        // Verify xxHash32 reference vectors and official LZ4 header checksums.
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(((xxh32(&[0x60, 0x40], 0) >> 8) & 0xFF) as u8, 0x82);
        assert_eq!(((xxh32(&[0x64, 0x40], 0) >> 8) & 0xFF) as u8, 0xA7);

        // 1. Repetitive payload round-trip (exercises LZ4 match-copy + RLE path).
        let repetitive = b"{\"category\":\"SignInLogs\",\"user\":\"alice@contoso.com\"}\n".repeat(400);
        let encoded = lz4_frame_encode(&repetitive);
        assert!(encoded.len() < repetitive.len() / 5, "expected real LZ4 compression");
        assert_eq!(lz4_frame_decompress_bounded(&encoded, MAX_DECOMPRESSED_BATCH_BYTES).unwrap(), repetitive);

        // 2. Legacy Kafka LZ4 broken header checksum (KAFKA-3160: HC hashed magic + descriptor).
        let mut legacy = encoded.clone();
        legacy[6] = ((xxh32(&legacy[0..6], 0) >> 8) & 0xFF) as u8;
        assert_ne!(legacy[6], encoded[6]);
        assert_eq!(lz4_frame_decompress_bounded(&legacy, MAX_DECOMPRESSED_BATCH_BYTES).unwrap(), repetitive);

        // 3. Dependent blocks (B.Indep = 0) + overlapping RLE match (offset = 1) + block checksum.
        let mut dep_frame = Vec::new();
        dep_frame.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
        let flg = 0x54u8; // version=01, B.Indep=0, B.Checksum=1, C.Checksum=1
        let bd = 0x40u8;
        dep_frame.push(flg);
        dep_frame.push(bd);
        dep_frame.push(((xxh32(&[flg, bd], 0) >> 8) & 0xFF) as u8);
        // Block 1 (uncompressed): "ABCD"
        let blk1 = b"ABCD";
        dep_frame.extend_from_slice(&((blk1.len() as u32) | 0x8000_0000).to_le_bytes());
        dep_frame.extend_from_slice(blk1);
        dep_frame.extend_from_slice(&xxh32(blk1, 0).to_le_bytes());
        // Block 2 (compressed, references "ABCD" from Block 1 via offset=4, match_len=8 => "ABCDABCD", then literal "Z")
        let blk2 = [0x04u8, 0x04, 0x00, 0x10, b'Z'];
        dep_frame.extend_from_slice(&(blk2.len() as u32).to_le_bytes());
        dep_frame.extend_from_slice(&blk2);
        dep_frame.extend_from_slice(&xxh32(&blk2, 0).to_le_bytes());
        dep_frame.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        let expected_dep = b"ABCDABCDABCDZ";
        dep_frame.extend_from_slice(&xxh32(expected_dep, 0).to_le_bytes());
        assert_eq!(lz4_frame_decompress_bounded(&dep_frame, MAX_DECOMPRESSED_BATCH_BYTES).unwrap(), expected_dep);

        // 4. Zip-bomb cap rejection: tiny LZ4 block declaring match_len > 128 MiB rejected immediately!
        let mut bomb_block = vec![0x1Fu8, b'A', 0x01, 0x00]; // 1 literal 'A', offset=1, match_len=19 + ...
        // 530_000 * 255 = ~135 MiB; even with a huge BD=4MiB we trip MAX_DECOMPRESSED_BATCH_BYTES
        // directly in the match-length extension loop!
        // Instead of emitting 530k bytes in test, test via C.Size header cap AND multi-block RLE!
        let mut csize_bomb = Vec::new();
        csize_bomb.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
        let bflg = 0x68u8; // version=01, B.Indep=1, C.Size=1
        let bbd = 0x40u8;
        csize_bomb.push(bflg);
        csize_bomb.push(bbd);
        csize_bomb.extend_from_slice(&((MAX_DECOMPRESSED_BATCH_BYTES as u64) + 1).to_le_bytes());
        csize_bomb.push(((xxh32(&csize_bomb[4..14], 0) >> 8) & 0xFF) as u8);
        assert!(matches!(
            lz4_frame_decompress_bounded(&csize_bomb, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::DecompressedTooLarge)
        ));

        // Multi-block RLE bomb without C.Size (each block expands 16 KiB -> 64 KiB, 2050 blocks -> >128 MiB).
        bomb_block.clear();
        bomb_block.push(0x1F); // 1 literal, 15+4 match
        bomb_block.push(b'X');
        bomb_block.extend_from_slice(&1u16.to_le_bytes()); // offset 1
        // 256 * 255 = 65_280 bytes decompressed from ~260 bytes compressed!
        bomb_block.extend(std::iter::repeat_n(255u8, 256));
        bomb_block.push(0);
        let mut rle_bomb = Vec::new();
        rle_bomb.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
        rle_bomb.push(0x60); // B.Indep=1, no C.Size
        rle_bomb.push(0x40); // 64 KiB block max
        rle_bomb.push(0x82);
        for _ in 0..2_060 {
            rle_bomb.extend_from_slice(&(bomb_block.len() as u32).to_le_bytes());
            rle_bomb.extend_from_slice(&bomb_block);
        }
        rle_bomb.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            lz4_frame_decompress_bounded(&rle_bomb, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::DecompressedTooLarge)
        ));

        // 5. Out-of-bounds match offset rejected cleanly.
        let mut bad_offset = Vec::new();
        bad_offset.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
        bad_offset.push(0x60);
        bad_offset.push(0x40);
        bad_offset.push(0x82);
        let bad_blk = [0x10u8, b'A', 0x05, 0x00]; // only 1 byte history, offset=5!
        bad_offset.extend_from_slice(&(bad_blk.len() as u32).to_le_bytes());
        bad_offset.extend_from_slice(&bad_blk);
        bad_offset.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            lz4_frame_decompress_bounded(&bad_offset, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::Protocol(_))
        ));
    }

    #[test]
    fn zstd_zip_bomb_cap_rejects_oversized_stream() {
        // Compress 130 MiB of zeroes via streaming Zstd (~20 KiB compressed!) and verify cap rejects it.
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..130 {
            enc.write_all(&chunk).unwrap();
        }
        let compressed = enc.finish().unwrap();
        assert!(compressed.len() < 128 * 1024);
        assert!(matches!(
            zstd_decompress_bounded(&compressed, MAX_DECOMPRESSED_BATCH_BYTES),
            Err(WireError::DecompressedTooLarge)
        ));
    }

    #[test]
    fn record_batch_v2_detects_corrupted_crc() {
        let inputs = vec![RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: b"payload".to_vec(),
            headers: Vec::new(),
        }];
        let mut encoded =
            encode_record_batch_v2(10, 1_700_000_000_000, &inputs, Compression::None).unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 0xFF;
        assert!(matches!(
            decode_records_buffer("t", 0, &encoded),
            Err(WireError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn legacy_message_set_v0_and_v1_decode() {
        // Build a MessageSet v1 frame (magic = 1, uncompressed).
        let mut msg = WireWriter::with_capacity(64);
        msg.write_u32(0); // crc
        msg.write_i8(1); // magic = 1
        msg.write_i8(0); // attributes = uncompressed
        msg.write_i64(1_700_000_123_456); // timestamp
        msg.write_bytes(b"legacy-key").unwrap();
        msg.write_bytes(b"legacy-value").unwrap();

        let mut frame = WireWriter::with_capacity(80);
        frame.write_i64(77); // offset
        frame.write_i32(msg.as_slice().len() as i32);
        frame.write_raw(msg.as_slice());

        let decoded = decode_records_buffer("legacy-topic", 1, frame.as_slice()).unwrap();
        assert_eq!(decoded.next_offset, Some(78));
        assert_eq!(decoded.records.len(), 1);
        assert_eq!(decoded.records[0].offset, 77);
        assert_eq!(decoded.records[0].timestamp_ms, 1_700_000_123_456);
        assert_eq!(decoded.records[0].key.as_deref(), Some(b"legacy-key".as_slice()));
        assert_eq!(decoded.records[0].value, b"legacy-value");
    }

    fn batch(base: i64, values: &[Vec<u8>], codec: Compression) -> Vec<u8> {
        let records: Vec<RecordInput> = values
            .iter()
            .enumerate()
            .map(|(i, value)| RecordInput {
                offset_delta: i as i32,
                timestamp_delta: 0,
                key: None,
                value: value.clone(),
                headers: Vec::new(),
            })
            .collect();
        encode_record_batch_v2(base, 0, &records, codec).unwrap()
    }

    #[test]
    fn response_budget_defers_later_batches_without_an_error() {
        let one = batch(0, &[vec![b'a'; 6_000]], Compression::Gzip);
        let two = [
            batch(0, &[vec![b'b'; 6_000]], Compression::Zstd),
            batch(1, &[vec![b'c'; 6_000]], Compression::Lz4),
        ]
        .concat();
        let mut budget = DecodeBudget::new(10_000, 10_000);

        let first = decode_partition_records("t", 0, &one, 0, &mut budget);
        assert_eq!(first.records.len(), 1);
        assert!(first.failure.is_none());

        // The budget is used up: nothing decoded, no error, no offset to move to.
        let second = decode_partition_records("t", 1, &two, 0, &mut budget);
        assert!(second.records.is_empty());
        assert!(second.next_offset.is_none());
        assert!(second.failure.is_none());

        // With a fresh budget it gets as far as it can and keeps the rest.
        let retry =
            decode_partition_records("t", 1, &two, 0, &mut DecodeBudget::new(10_000, 10_000));
        assert_eq!(retry.records.len(), 1);
        assert_eq!(retry.next_offset, Some(1));
        assert!(retry.failure.is_none());
    }

    #[test]
    fn header_bomb_is_refused_even_though_its_bytes_are_few() {
        let record = RecordInput {
            offset_delta: 0,
            timestamp_delta: 0,
            key: None,
            value: b"x".to_vec(),
            headers: vec![(String::new(), Vec::new()); 10_000],
        };
        let bomb = encode_record_batch_v2(7, 0, &[record], Compression::Gzip).unwrap();
        let mut budget = DecodeBudget::new(1_000_000, 100_000);
        let decoded = decode_partition_records("t", 0, &bomb, 7, &mut budget);
        let bad = decoded.failure.expect("cannot fit even alone");
        assert_eq!(bad.error, WireError::RecordOverheadTooLarge.to_string());
        assert_eq!(bad.kind, DecodeFailureKind::Unusable { skip_to: 8 });
    }

    #[test]
    fn large_normal_batches_fit_the_real_limits() {
        // 120 MiB in one batch, then a million small records in another.
        let big = batch(0, &[vec![b'a'; 120 * 1024 * 1024]], Compression::Zstd);
        let many = batch(1, &vec![b"{}".to_vec(); 1_000_000], Compression::Zstd);
        let decoded = decode_records_buffer("t", 0, &[big, many].concat()).unwrap();
        assert_eq!(decoded.records.len(), 1_000_001);
        assert_eq!(decoded.next_offset, Some(1_000_001));
    }

    #[test]
    fn bad_batch_after_good_ones_keeps_the_good_ones_then_reports_where_to_skip() {
        let good = batch(0, &[b"a".to_vec(), b"b".to_vec()], Compression::None);
        let mut bad = batch(2, &[b"c".to_vec(), b"d".to_vec()], Compression::None);
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        // Offsets 4..9 were compacted away.
        let after = batch(9, &[b"e".to_vec()], Compression::None);

        let mut budget = DecodeBudget::for_response();
        let buf = [good, bad.clone(), after.clone()].concat();
        let decoded = decode_partition_records("t", 0, &buf, 0, &mut budget);
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(decoded.next_offset, Some(2));
        assert!(decoded.failure.is_none());

        let buf = [bad.clone(), after].concat();
        let decoded = decode_partition_records("t", 0, &buf, 2, &mut budget);
        assert!(decoded.records.is_empty());
        let err = decoded.failure.unwrap();
        assert!(err.error.starts_with("CRC32C mismatch"), "{}", err.error);
        assert_eq!(
            err.kind,
            DecodeFailureKind::Unusable { skip_to: 9 },
            "the next batch says where the bad one ends"
        );

        // Alone, its own header has to do. When that is damaged as well, the
        // smaller of its two counts wins, so that no good data is skipped.
        assert_eq!(failure_kind(&bad, 2), DecodeFailureKind::Unusable { skip_to: 4 });
        bad[23..27].copy_from_slice(&900_000i32.to_be_bytes());
        assert_eq!(failure_kind(&bad, 2), DecodeFailureKind::Unusable { skip_to: 4 });
        bad[57..61].copy_from_slice(&(-1i32).to_be_bytes());
        assert_eq!(failure_kind(&bad, 2), DecodeFailureKind::Unusable { skip_to: 3 });

        // A damaged length points into the middle of the next batch: what is
        // there is not an offset to jump to.
        let mut wrong_length = batch(2, &[b"c".to_vec(), b"d".to_vec()], Compression::None);
        let len = i32::from_be_bytes(wrong_length[8..12].try_into().unwrap());
        wrong_length[8..12].copy_from_slice(&(len + 3).to_be_bytes());
        let buf = [wrong_length, batch(4, &[b"e".to_vec()], Compression::None)].concat();
        assert_eq!(failure_kind(&buf, 2), DecodeFailureKind::Unusable { skip_to: 4 });
    }

    fn failure_kind(buf: &[u8], min_offset: i64) -> DecodeFailureKind {
        let mut budget = DecodeBudget::for_response();
        decode_partition_records("t", 0, buf, min_offset, &mut budget)
            .failure
            .expect("must fail")
            .kind
    }

    /// Give `batch` other bytes from `at` on, and the checksum that fits them.
    fn patched(mut batch: Vec<u8>, at: usize, bytes: &[u8]) -> Vec<u8> {
        batch[at..at + bytes.len()].copy_from_slice(bytes);
        let crc = crc32c(&batch[21..]);
        batch[17..21].copy_from_slice(&crc.to_be_bytes());
        batch
    }

    /// Only proven damage of a whole batch, or a batch over the size limit, may
    /// be skipped. Everything else could be good logs.
    #[test]
    fn only_proven_damage_and_oversized_batches_are_unusable() {
        let value = b"some log line some log line some log line".to_vec();
        let whole = |c| batch(5, &[value.clone()], c);
        let unusable = DecodeFailureKind::Unusable { skip_to: 6 };

        for codec in [Compression::Gzip, Compression::Snappy, Compression::Lz4, Compression::Zstd] {
            let good = whole(codec);
            // Right checksum, so the producer sent this damaged data.
            let end = good.len();
            let cut = patched(
                [&good[..8], &((end - 12 - 6) as i32).to_be_bytes(), &good[12..end - 6]].concat(),
                16,
                &[2],
            );
            assert_eq!(failure_kind(&cut, 5), unusable, "{codec:?}: compressed data ends early");
        }
        assert_eq!(
            failure_kind(&patched(whole(Compression::None), 57, &2_000_000i32.to_be_bytes()), 5),
            unusable,
            "too many records"
        );

        // Attributes: codec 5 does not exist yet. Byte 16: record version 3.
        let new_codec = patched(whole(Compression::Zstd), 21, &5i16.to_be_bytes());
        let mut new_version = whole(Compression::None);
        new_version[16] = 3;
        // A zstd frame that needs a 64 MiB window: fine data, over our limit.
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(26).unwrap();
        std::io::Write::write_all(&mut enc, &vec![b'a'; 32 * 1024 * 1024]).unwrap();
        let frame = enc.finish().unwrap();
        let mut wide_window = whole(Compression::Zstd);
        wide_window.truncate(61);
        wide_window.extend_from_slice(&frame);
        let len = (wide_window.len() - 12) as i32;
        wide_window[8..12].copy_from_slice(&len.to_be_bytes());
        let wide_window = patched(wide_window, 16, &[2]);
        for (name, buf) in [
            ("codec", new_codec),
            ("version", new_version),
            ("window", wide_window),
        ] {
            assert_eq!(failure_kind(&buf, 5), DecodeFailureKind::Unreadable, "{name}");
        }
        let io = WireError::Io(std::io::Error::from(std::io::ErrorKind::OutOfMemory));
        assert!(!io.proves_batch_unusable());

        let good = whole(Compression::None);
        for end in 1..good.len() {
            let needed = (end >= 12).then_some(good.len());
            assert_eq!(failure_kind(&good[..end], 5), DecodeFailureKind::CutOff { needed }, "{end}");
        }
    }
}
